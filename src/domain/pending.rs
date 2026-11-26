//! Exact in-memory publication attempts for already observed native deaths.
//! Unknown sends are read-reconciled, never automatically replayed.
use super::{ident, key, membership_state, number, retire_watch_id, views, Registry, State};
use crate::{
    boundaries::backend::{self, kv_code},
    protocol::{
        json::{self, arr, st, J},
        sha256_hex, ERR_CAPACITY, ERR_DEADLINE, ERR_INCOMPLETE, ERR_IO_FAILED_UNCERTAIN,
        ERR_OP_ID_MISMATCH, ERR_RETRY_WINDOW_EXPIRED,
    },
};
#[cfg(feature = "m3-test-hooks")]
use crate::protocol::json::{num, obj};
use membus::client::{Attempt, Error};
use std::time::{Duration, Instant};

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
        Err(ERR_DEADLINE)
    } else {
        Ok(ms.min(u32::MAX as u128) as u32)
    }
}
struct PublicationSpec {
    identity: (u32, u64),
    id: String,
    record: J,
    bytes: Vec<u8>,
    base: u64,
    opid: String,
    envelope_key: String,
    charge: usize,
}
impl PublicationSpec {
    fn prepare(r: &Registry, s: &State, id: &str, identity: (u32, u64)) -> Result<Self, u16> {
        let (base, old) = s.records.get(id).ok_or(ERR_INCOMPLETE)?;
        let mut record = old.clone();
        let mut values = record.get("registrations").a().to_vec();
        let basis = s
            .pending_basis
            .get(&(identity, id.to_owned()))
            .copied()
            .ok_or(ERR_INCOMPLETE)?;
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
        let charge = bytes
            .len()
            .saturating_mul(4)
            .saturating_add(envelope_key.len() + opid.len() + id.len() + 4096);
        if s.pending_attempts
            .values()
            .map(|p| p.charge)
            .sum::<usize>()
            .saturating_add(charge)
            > 32 * 1024 * 1024
        {
            return Err(ERR_CAPACITY);
        }
        Ok(Self {
            identity,
            id: id.into(),
            record,
            bytes,
            base: *base,
            opid,
            envelope_key,
            charge,
        })
    }
    fn connect(self, r: &Registry, until: Instant) -> Result<(Publication, backend::Kv), u16> {
        let kv = backend::Kv::connect(&r.kv_pipe, remaining(until)?).map_err(kv_code)?;
        let envelope = kv
            .prepare_cas(
                &r.namespace,
                &self.envelope_key,
                &self.bytes,
                0,
                &format!("{}:envelope", self.opid),
            )
            .map_err(|_| ERR_CAPACITY)?;
        let head = kv
            .prepare_cas(
                &r.namespace,
                &format!("head/{}", key(&self.id)),
                &self.bytes,
                self.base,
                &format!("{}:head", self.opid),
            )
            .map_err(|_| ERR_CAPACITY)?;
        let epoch = kv.epoch();
        Ok((
            Publication {
                identity: self.identity,
                id: self.id,
                record: self.record,
                bytes: self.bytes,
                base: self.base,
                epoch,
                envelope_key: self.envelope_key,
                envelope,
                head,
                envelope_done: false,
                envelope_unknown: false,
                head_unknown: false,
                blocked: None,
                charge: self.charge,
            },
            kv,
        ))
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
    fn send(
        kv: &mut backend::Kv,
        attempt: &mut Attempt,
        r: &Registry,
        bytes: usize,
        until: Instant,
    ) -> Result<u64, Error> {
        {
            let s = r.state.lock().unwrap();
            if s.logical_bytes.saturating_add(bytes as u64) > 128 * 1024 * 1024 {
                return Err(Error::Invalid("logical capacity"));
            }
        }
        let timeout = remaining(until).map_err(|_| Error::Invalid("publication deadline"))?;
        let result = kv.mutate(attempt, timeout);
        if !matches!(
            &result,
            Err(Error::Invalid(_) | Error::EpochChanged { .. } | Error::RetryWindowExpired)
        ) {
            let mut s = r.state.lock().unwrap();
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
            Error::Invalid("publication deadline") => ERR_DEADLINE,
            Error::Invalid("logical capacity") => ERR_CAPACITY,
            Error::RetryWindowExpired => ERR_RETRY_WINDOW_EXPIRED,
            e => kv_code(e),
        };
        if matches!(code, ERR_RETRY_WINDOW_EXPIRED | ERR_OP_ID_MISMATCH) {
            self.blocked = Some(code);
        }
        Progress::Pending(code)
    }
    fn cache_record(r: &Registry, id: &str, version: u64, record: &J) {
        let mut s = r.state.lock().unwrap();
        let should_update = s.records.get(id).is_none_or(|(existing_ver, existing)| {
            *existing_ver == version || number(existing, "revision") <= number(record, "revision")
        });
        if should_update {
            s.records.insert(id.to_string(), (version, record.clone()));
            s.generation = s.generation.wrapping_add(1);
        }
    }
    pub fn drive(
        &mut self,
        r: &Registry,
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
            let mut s = r.state.lock().unwrap();
            s.records.remove(&self.id);
            retire_watch_id(&mut s, &self.id);
            s.generation = s.generation.wrapping_add(1);
            return Ok(Progress::Complete);
        };
        let record = json::parse_record(std::str::from_utf8(&value).map_err(|_| ERR_INCOMPLETE)?)
            .map_err(|_| ERR_INCOMPLETE)?;
        views::validate(&self.id, &record)?;
        views::representation(&self.id, &r.namespace, &record).map_err(|_| ERR_INCOMPLETE)?;
        Self::cache_record(r, &self.id, version, &record);
        if value == self.bytes || !applies(&record, self.identity) {
            return Ok(Progress::Complete);
        }
        if kv.epoch() != self.epoch {
            return Ok(Progress::Pending(ERR_INCOMPLETE));
        }
        if !self.envelope_done {
            if let Some((_, stored)) = kv
                .get(&r.namespace, &self.envelope_key, remaining(until)?)
                .map_err(kv_code)?
            {
                if stored != self.bytes {
                    self.blocked = Some(ERR_OP_ID_MISMATCH);
                    return Ok(Progress::Pending(ERR_OP_ID_MISMATCH));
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
                return Ok(Progress::Pending(ERR_IO_FAILED_UNCERTAIN));
            }
            match Self::send(&mut kv, &mut self.envelope, r, self.bytes.len(), until) {
                Ok(_) => self.envelope_done = true,
                Err(e) => return Ok(self.failure(e, true)),
            }
            r.m3_seam(&format!("after_envelope:{}:{}", self.id, self.identity.0))?;
        }
        if self.head_unknown {
            return Ok(Progress::Pending(ERR_IO_FAILED_UNCERTAIN));
        }
        r.m3_seam(&format!("before_head:{}:{}", self.id, self.identity.0))?;
        match Self::send(&mut kv, &mut self.head, r, self.bytes.len(), until) {
            Ok(version) => {
                Self::cache_record(r, &self.id, version, &self.record);
                let _ = r.m3_seam(&format!("after_head:{}:{}", self.id, self.identity.0));
                Ok(Progress::Complete)
            }
            Err(e) => Ok(self.failure(e, false)),
        }
    }
}
impl Registry {
    pub(super) fn discharge_unlocked(
        &self,
        identity: (u32, u64),
        id: &str,
    ) -> Result<Progress, u16> {
        let missing = {
            let s = self.state.lock().unwrap();
            !s.records.contains_key(id)
        };
        if missing {
            let (_, entry) = views::fetch_head_entry(
                &self.kv_pipe,
                &self.namespace,
                id,
                Instant::now() + Duration::from_millis(250),
            )?;
            let mut s = self.state.lock().unwrap();
            if !s.records.contains_key(id) {
                self.apply_head_entry(&mut s, id, entry)?;
            }
        }
        let key = (identity, id.to_owned());
        {
            let mut s = self.state.lock().unwrap();
            if s.records
                .get(id)
                .is_none_or(|(_, record)| !applies(record, identity))
            {
                s.pending_attempts.remove(&key);
                return Ok(Progress::Complete);
            }
        }
        self.m3_seam(&format!("before_down:{id}"))?;
        self.m3_seam(&format!("before_down:{id}:{}", identity.0))?;
        let until = Instant::now() + Duration::from_millis(500);
        enum ExistingOrSpec {
            Existing(Box<Publication>),
            New(PublicationSpec),
        }
        let existing_or_spec = {
            let mut s = self.state.lock().unwrap();
            if let Some(p) = s.pending_attempts.remove(&key) {
                Ok(ExistingOrSpec::Existing(Box::new(p)))
            } else {
                PublicationSpec::prepare(self, &s, id, identity).map(ExistingOrSpec::New)
            }
        };
        let (mut publication, kv) = match existing_or_spec {
            Err(code) => return Err(code),
            Ok(ExistingOrSpec::Existing(p)) => (*p, None),
            Ok(ExistingOrSpec::New(spec)) => {
                let (p, kv) = spec.connect(self, until)?;
                (p, Some(kv))
            }
        };
        let outcome = publication.drive(self, kv, until);
        if !matches!(&outcome, Ok(Progress::Complete | Progress::Rebase)) {
            let mut s = self.state.lock().unwrap();
            s.pending_attempts.insert(key, publication);
        }
        outcome
    }
}
