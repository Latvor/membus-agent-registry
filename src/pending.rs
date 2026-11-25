//! Exact in-memory publication attempts for already observed native deaths.
//! Unknown sends are read-reconciled, never automatically replayed.
use super::*;
use membus::client::{Attempt, Error};

pub(super) struct Publication {
    pub identity: (u32, u64),
    pub id: String,
    pub record: J,
    pub bytes: Vec<u8>,
    pub base: u64,
    epoch: u64,
    envelope_key: String,
    envelope: Attempt,
    head: Attempt,
    envelope_done: bool,
    envelope_unknown: bool,
    head_unknown: bool,
    blocked: Option<u16>,
    pub charge: usize,
}
pub(super) enum Progress {
    Complete,
    Rebase,
    Pending(u16),
}
fn applies(record: &J, identity: (u32, u64)) -> bool {
    record
        .get("registrations")
        .a()
        .iter()
        .any(|v| ident(v.get("process")) == identity && v.get("state").s() == "up")
}
fn remaining(until: Instant) -> Result<u32, u16> {
    let ms = until.saturating_duration_since(Instant::now()).as_millis();
    if ms == 0 {
        Err(5)
    } else {
        Ok(ms.min(u32::MAX as u128) as u32)
    }
}
impl Publication {
    #[cfg(feature = "m3-test-hooks")]
    pub fn evidence(&self) -> J {
        // Test projection only: never a full invocation or request map.
        obj(vec![
            ("pid", num(self.identity.0)),
            ("id", st(&self.id)),
            ("base", num(self.base)),
            ("epoch", num(self.epoch)),
            ("envelope_key", st(&self.envelope_key)),
            ("envelope_id", st(&self.envelope.request().operation_id)),
            ("head_id", st(&self.head.request().operation_id)),
            ("value_bytes", num(self.bytes.len())),
            ("envelope_done", J::Bool(self.envelope_done)),
            ("envelope_unknown", J::Bool(self.envelope_unknown)),
            ("head_unknown", J::Bool(self.head_unknown)),
            ("blocked", num(self.blocked.unwrap_or(0))),
            ("charge", num(self.charge)),
        ])
    }
    pub fn new(
        r: &Registry,
        s: &State,
        id: &str,
        identity: (u32, u64),
        until: Instant,
    ) -> Result<(Self, backend::Kv), u16> {
        let (base, old) = s.records.get(id).ok_or(1004u16)?;
        let mut record = old.clone();
        let mut values = record.get("registrations").a().to_vec();
        let basis = s
            .pending_basis
            .get(&(identity, id.to_owned()))
            .copied()
            .ok_or(1004u16)?;
        for value in &mut values {
            if ident(value.get("process")) == identity && value.get("state").s() == "up" {
                value.put("state", st("down"));
                value.put("down_basis", st(basis));
            }
        }
        record.put("state", st(membership_state(&values)));
        record.put("registrations", arr(values));
        if ident(old.get("process")) == identity {
            record.put("process_state", st("down"));
            record.put("down_basis", st(basis));
        } else if !matches!(
            record.get("down_basis").s(),
            "kernel_wait_exact_identity"
                | "kernel_creation_time_mismatch"
                | "kernel_process_absent"
        ) {
            // Contribution retirement supplies no native proof about the primary.
            if let J::Obj(ref mut fields) = record {
                fields.remove("down_basis");
            }
        }
        let kind = if ident(old.get("process")) == identity && old.get("state").s() != "pending" {
            "agent-down"
        } else {
            "registration-down"
        };
        // A changed base is a distinct conditional attempt, justified only after
        // a validated intervening head; refusal/uncertainty alone cannot rebase.
        let opid = format!(
            "kernel-down:{}:{}:{}:{}:{}:{}",
            r.epoch,
            identity.0,
            identity.1,
            number(old, "generation"),
            base,
            key(id)
        );
        let record = r.prepare_record(s, id, record, kind, &opid, true)?;
        let bytes = record.encode().into_bytes();
        let envelope_key = format!(
            "revision/{}/{:020}/{}",
            key(id),
            number(&record, "revision"),
            &sha256_hex(&bytes)[..16]
        );
        let kv = backend::Kv::connect(&r.kv_pipe, remaining(until)?).map_err(kv_code)?;
        let envelope = kv
            .prepare_cas(
                &r.namespace,
                &envelope_key,
                &bytes,
                0,
                &format!("{opid}:envelope"),
            )
            .map_err(|_| 7u16)?;
        let head = kv
            .prepare_cas(
                &r.namespace,
                &format!("head/{}", key(id)),
                &bytes,
                *base,
                &format!("{opid}:head"),
            )
            .map_err(|_| 7u16)?;
        let charge = bytes
            .len()
            .saturating_mul(4)
            .saturating_add(envelope_key.len() + opid.len() + id.len() + 4096);
        let epoch = kv.epoch();
        Ok((
            Self {
                identity,
                id: id.into(),
                record,
                bytes,
                base: *base,
                epoch,
                envelope_key,
                envelope,
                head,
                envelope_done: false,
                envelope_unknown: false,
                head_unknown: false,
                blocked: None,
                charge,
            },
            kv,
        ))
    }
    fn send(
        kv: &mut backend::Kv,
        attempt: &mut Attempt,
        s: &mut State,
        bytes: usize,
        until: Instant,
    ) -> Result<u64, Error> {
        if s.logical_bytes.saturating_add(bytes as u64) > 128 * 1024 * 1024 {
            return Err(Error::Invalid("logical capacity"));
        }
        let timeout = remaining(until).map_err(|_| Error::Invalid("publication deadline"))?;
        let result = kv.mutate(attempt, timeout);
        if !matches!(
            &result,
            Err(Error::Invalid(_) | Error::EpochChanged { .. } | Error::RetryWindowExpired)
        ) {
            s.logical_bytes = s.logical_bytes.saturating_add(bytes as u64);
        }
        result
    }
    fn failure(&mut self, error: Error, envelope: bool) -> Progress {
        if matches!(&error, Error::Uncertain { .. }) {
            if envelope {
                self.envelope_unknown = true;
            } else {
                self.head_unknown = true;
            }
        }
        let code = match error {
            Error::Invalid("publication deadline") => 5,
            Error::Invalid("logical capacity") => 7,
            Error::RetryWindowExpired => 13,
            e => kv_code(e),
        };
        if matches!(code, 13 | 14) {
            self.blocked = Some(code);
        }
        Progress::Pending(code)
    }
    pub fn drive(
        &mut self,
        r: &Registry,
        s: &mut State,
        kv: Option<backend::Kv>,
        until: Instant,
    ) -> Result<Progress, u16> {
        let mut kv = match kv {
            Some(existing) => existing,
            None => backend::Kv::connect(&r.kv_pipe, remaining(until)?).map_err(kv_code)?,
        };
        let current = kv
            .get(
                &r.namespace,
                &format!("head/{}", key(&self.id)),
                remaining(until)?,
            )
            .map_err(kv_code)?;
        let Some((version, value)) = current else {
            s.records.remove(&self.id);
            retire_watch_id(s, &self.id);
            return Ok(Progress::Complete);
        };
        let record = json::parse_record(std::str::from_utf8(&value).map_err(|_| 1004u16)?)
            .map_err(|_| 1004u16)?;
        m3::validate(&self.id, &record)?;
        m3::representation(&self.id, &r.namespace, &record).map_err(|_| 1004u16)?;
        s.records.insert(self.id.clone(), (version, record.clone()));
        if value == self.bytes || !applies(&record, self.identity) {
            return Ok(Progress::Complete);
        }
        if kv.epoch() != self.epoch {
            return Ok(Progress::Pending(1004));
        }
        if !self.envelope_done {
            if let Some((_, stored)) = kv
                .get(&r.namespace, &self.envelope_key, remaining(until)?)
                .map_err(kv_code)?
            {
                if stored != self.bytes {
                    self.blocked = Some(14);
                    return Ok(Progress::Pending(14));
                }
                self.envelope_done = true;
                self.envelope_unknown = false;
            }
        }
        if version != self.base && !self.envelope_unknown {
            return Ok(Progress::Rebase);
        }
        if let Some(code) = self.blocked {
            return Ok(Progress::Pending(code));
        }
        if !self.envelope_done {
            if self.envelope_unknown {
                return Ok(Progress::Pending(16));
            }
            match Self::send(&mut kv, &mut self.envelope, s, self.bytes.len(), until) {
                Ok(_) => self.envelope_done = true,
                Err(e) => return Ok(self.failure(e, true)),
            }
            r.m3_seam(&format!("after_envelope:{}:{}", self.id, self.identity.0))?;
        }
        if self.head_unknown {
            return Ok(Progress::Pending(16));
        }
        r.m3_seam(&format!("before_head:{}:{}", self.id, self.identity.0))?;
        match Self::send(&mut kv, &mut self.head, s, self.bytes.len(), until) {
            Ok(version) => {
                s.records
                    .insert(self.id.clone(), (version, self.record.clone()));
                let _ = r.m3_seam(&format!("after_head:{}:{}", self.id, self.identity.0));
                Ok(Progress::Complete)
            }
            Err(e) => Ok(self.failure(e, false)),
        }
    }
}
impl Registry {
    pub(super) fn discharge(
        &self,
        s: &mut State,
        identity: (u32, u64),
        id: &str,
    ) -> Result<Progress, u16> {
        if !s.records.contains_key(id) {
            self.fresh_head(s, id, Instant::now() + Duration::from_millis(250))?;
        }
        let key = (identity, id.to_owned());
        if s.records
            .get(id)
            .is_none_or(|(_, record)| !applies(record, identity))
        {
            s.pending_attempts.remove(&key);
            return Ok(Progress::Complete);
        }
        self.m3_seam(&format!("before_down:{id}"))?;
        self.m3_seam(&format!("before_down:{id}:{}", identity.0))?;
        let until = Instant::now() + Duration::from_millis(500);
        let (mut publication, kv) = if let Some(p) = s.pending_attempts.remove(&key) {
            (p, None)
        } else {
            let (p, kv) = Publication::new(self, s, id, identity, until)?;
            if s.pending_attempts
                .values()
                .map(|p| p.charge)
                .sum::<usize>()
                .saturating_add(p.charge)
                > 32 * 1024 * 1024
            {
                return Err(7);
            }
            (p, Some(kv))
        };
        let outcome = publication.drive(self, s, kv, until);
        if !matches!(&outcome, Ok(Progress::Complete | Progress::Rebase)) {
            s.pending_attempts.insert(key, publication);
        }
        outcome
    }
}
