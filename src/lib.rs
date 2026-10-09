pub mod client;
pub mod json;
mod kv;
pub mod native;
mod pipe_io;
use json::{arr, num, obj, parse, st, J};
use native::Process;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub const MAX_FRAME: usize = 256 * 1024;
pub const MAX_TAGS: usize = 65536;
pub fn frame(op: u8, id: u64, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    b.extend(1u16.to_le_bytes());
    b.extend(0u16.to_le_bytes());
    b.push(op);
    b.extend(id.to_le_bytes());
    b.extend(payload);
    let mut out = (b.len() as u32).to_le_bytes().to_vec();
    out.extend(b);
    out
}
pub fn reply(op: u8, id: u64, code: u16, payload: &J) -> Vec<u8> {
    let mut p = code.to_le_bytes().to_vec();
    p.extend(payload.encode().as_bytes());
    frame(op | 128, id, &p)
}
fn key(id: &str) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn put(j: &mut J, k: &str, v: J) {
    j.put(k, v)
}
fn number(j: &J, k: &str) -> u64 {
    j.get(k).n().unwrap_or(0)
}
fn pid(j: &J) -> u32 {
    number(j, "pid") as u32
}
fn ident(j: &J) -> (u32, u64) {
    (pid(j), number(j, "creation_filetime"))
}
fn error(code: u16, text: &str) -> (u16, J) {
    (code, obj(vec![("error", st(text))]))
}
#[derive(Clone)]
struct Saved {
    fingerprint: String,
    reply: J,
    at: Instant,
}
struct Watch {
    process: Process,
    ids: Vec<String>,
}
struct State {
    records: HashMap<String, (u64, J)>,
    watch: HashMap<(u32, u64), Watch>,
    pending_down: HashMap<(u32, u64), Vec<String>>,
    dedup: HashMap<String, Saved>,
    logical_bytes: u64,
    closed_handles: u64,
}
pub struct Registry {
    kv_pipe: String,
    namespace: String,
    state: Mutex<State>,
    pub epoch: u64,
}
impl Registry {
    pub fn new(kv_pipe: String, namespace: String) -> Arc<Self> {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let r = Arc::new(Self {
            kv_pipe,
            namespace,
            epoch: (ms << 16) ^ std::process::id() as u64,
            state: Mutex::new(State {
                records: HashMap::new(),
                watch: HashMap::new(),
                pending_down: HashMap::new(),
                dedup: HashMap::new(),
                logical_bytes: 0,
                closed_handles: 0,
            }),
        });
        let watch = r.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(20));
            watch.poll();
        });
        r
    }
    fn load(&self, s: &mut State, id: &str, timeout: u32) -> Result<(), u16> {
        if s.records.contains_key(id) {
            return Ok(());
        }
        let mut kv = kv::Kv::connect(&self.kv_pipe, timeout).map_err(|_| 22u16)?;
        if let Some((version, bytes)) = kv
            .get(&self.namespace, &format!("head/{}", key(id)), timeout)
            .map_err(|_| 22u16)?
        {
            let raw = std::str::from_utf8(&bytes).map_err(|_| 23u16)?;
            let record = parse(raw).map_err(|_| 23u16)?;
            if s.records.len() >= 2000
                || s.records
                    .values()
                    .map(|(_, v)| v.encode().len())
                    .sum::<usize>()
                    + raw.len()
                    > 32 * 1024 * 1024
            {
                return Err(7);
            }
            s.records.insert(id.to_string(), (version, record));
        }
        Ok(())
    }
    fn commit(
        &self,
        s: &mut State,
        id: &str,
        mut record: J,
        kind: &str,
        opid: &str,
        timeout: u32,
    ) -> Result<J, u16> {
        let revision = s
            .records
            .get(id)
            .map(|(_, r)| number(r, "revision") + 1)
            .unwrap_or(1);
        put(&mut record, "revision", num(revision));
        put(&mut record, "epoch", num(self.epoch));
        put(
            &mut record,
            "event",
            obj(vec![
                ("kind", st(kind)),
                ("delivery", st("persisted_record; membus signals deferred")),
                ("revision", num(revision)),
            ]),
        );
        let bytes = record.encode();
        if bytes.len() > MAX_FRAME - 128
            || s.logical_bytes + 2 * bytes.len() as u64 > 128 * 1024 * 1024
        {
            return Err(7);
        }
        let cached: usize = s
            .records
            .iter()
            .filter(|(k, _)| k.as_str() != id)
            .map(|(_, (_, v))| v.encode().len())
            .sum();
        if cached + bytes.len() > 32 * 1024 * 1024 {
            return Err(7);
        }
        let until = Instant::now() + Duration::from_millis(timeout as u64);
        let remaining = || -> Result<u32, u16> {
            let n = until.saturating_duration_since(Instant::now()).as_millis();
            if n == 0 {
                Err(5)
            } else {
                Ok(n.min(u32::MAX as u128) as u32)
            }
        };
        let mut kv = kv::Kv::connect(&self.kv_pipe, remaining()?).map_err(|_| 22u16)?;
        // Immutable revision envelope is prepared before the conditional head publication.
        // Readers resolve committed events through the head; an orphan envelope is pending.
        let envelope = format!("revision/{}/{:020}", key(id), revision);
        let existing = kv
            .get(&self.namespace, &envelope, remaining()?)
            .map_err(|_| 22u16)?;
        if let Some((_, value)) = existing {
            if value != bytes.as_bytes() {
                return Err(12);
            }
        } else {
            // Charge attempted logical writes, including failed/uncertain publication.
            s.logical_bytes += bytes.len() as u64;
            kv.cas(
                &self.namespace,
                &envelope,
                bytes.as_bytes(),
                0,
                &format!("{opid}:envelope"),
                remaining()?,
            )
            .map_err(|e| {
                if e.to_string().contains("12") {
                    12u16
                } else {
                    22u16
                }
            })?;
        }
        s.logical_bytes += bytes.len() as u64;
        let old = s.records.get(id).map(|(v, _)| *v).unwrap_or(0);
        let version = kv
            .cas(
                &self.namespace,
                &format!("head/{}", key(id)),
                bytes.as_bytes(),
                old,
                &format!("{opid}:head"),
                remaining()?,
            )
            .map_err(|e| {
                if e.to_string().contains("12") {
                    12u16
                } else {
                    22u16
                }
            })?;
        s.records.insert(id.to_string(), (version, record.clone()));
        Ok(obj(vec![
            ("record", record),
            ("revision", num(revision)),
            ("achieved_ack", st("os")),
        ]))
    }
    fn attach(s: &mut State, id: &str, process: Process) {
        let identity = (process.pid, process.created);
        if let Some(w) = s.watch.get_mut(&identity) {
            if !w.ids.iter().any(|x| x == id) {
                w.ids.push(id.to_string())
            }
        } else {
            s.watch.insert(
                identity,
                Watch {
                    process,
                    ids: vec![id.to_string()],
                },
            );
        }
    }
    fn poll(&self) {
        let Ok(mut s) = self.state.lock() else { return };
        let ended: Vec<_> = s
            .watch
            .iter()
            .filter_map(|(identity, w)| match w.process.ended() {
                Ok(true) => Some(*identity),
                _ => None,
            })
            .collect();
        for identity in ended {
            let watcher = s.watch.remove(&identity).unwrap();
            let ids = watcher.ids.clone();
            drop(watcher);
            s.closed_handles += 1;
            s.pending_down.insert(identity, ids);
        }
        let pending: Vec<_> = s
            .pending_down
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (identity, ids) in pending {
            let mut all = true;
            for id in ids {
                let Some((_, record)) = s.records.get(&id) else {
                    continue;
                };
                let mut next = record.clone();
                let mut values = next.get("registrations").a().to_vec();
                let mut matched = false;
                for r in &mut values {
                    if ident(r.get("process")) == identity {
                        put(r, "state", st("down"));
                        put(r, "down_basis", st("kernel_wait_exact_identity"));
                        matched = true;
                    }
                }
                if !matched {
                    continue;
                }
                put(&mut next, "registrations", arr(values));
                if ident(record.get("process")) == identity {
                    put(&mut next, "state", st("down"));
                    put(&mut next, "process_state", st("down"));
                    put(&mut next, "down_basis", st("kernel_wait_exact_identity"));
                }
                let opid = format!(
                    "kernel-down:{}:{}:{}:{}",
                    identity.0,
                    identity.1,
                    number(&next, "generation"),
                    key(&id)
                );
                let event_kind = if ident(record.get("process")) == identity
                    && record.get("state").s() != "pending"
                {
                    "agent-down"
                } else {
                    "registration-down"
                };
                if self
                    .commit(&mut s, &id, next, event_kind, &opid, 500)
                    .is_err()
                {
                    all = false;
                }
            }
            if all {
                s.pending_down.remove(&identity);
            }
        }
    }
    pub fn dispatch(&self, opcode: u8, raw: &[u8]) -> (u16, J) {
        let started = Instant::now();
        let request = match std::str::from_utf8(raw).ok().and_then(|x| parse(x).ok()) {
            Some(J::Obj(o)) => J::Obj(o),
            _ => return error(3, "malformed"),
        };
        if opcode == 1 {
            if request.get("protocol").s() != "membus.registry/1" {
                return error(1, "incompatible_version");
            }
            return (
                0,
                obj(vec![
                    ("protocol", st("membus.registry/1")),
                    ("epoch", num(self.epoch)),
                    ("max_frame", num(MAX_FRAME)),
                    ("max_tags", num(MAX_TAGS)),
                    ("retry_ms", num(600000)),
                    ("coverage", st("registered_only")),
                    (
                        "operations",
                        arr(vec![
                            st("register"),
                            st("unregister"),
                            st("register_launcher"),
                            st("get"),
                            st("health"),
                        ]),
                    ),
                ]),
            );
        }
        let op = request.get("op").s();
        for field in ["creation_filetime", "expected_revision"] {
            if !request.get(field).is_null() && request.get(field).n().is_none() {
                return error(3, "integer_field_type");
            }
        }
        let expected = match op {
            "register" => 2,
            "unregister" => 3,
            "register_launcher" => 4,
            "get" => 5,
            "health" => 6,
            _ => return error(2, "unsupported"),
        };
        if opcode != expected {
            return error(3, "opcode_mismatch");
        }
        let budget = match request.get("deadline_ms").n() {
            Some(n) if n > 0 && n <= 30000 => n,
            _ => return error(5, "deadline"),
        };
        let mut s = match self.state.lock() {
            Ok(s) => s,
            Err(_) => return error(22, "unavailable"),
        };
        if started.elapsed().as_millis() >= budget as u128 {
            return error(5, "deadline");
        }
        let timeout = (budget as u32)
            .saturating_sub(started.elapsed().as_millis() as u32)
            .max(1);
        if op == "health" {
            return (
                0,
                obj(vec![
                    ("watcher_handles", num(s.watch.len())),
                    ("native_handle_count", num(native::handles())),
                    ("closed_watcher_handles", num(s.closed_handles)),
                    ("records", num(s.records.len())),
                    ("logical_persisted_bytes", num(s.logical_bytes)),
                    ("epoch", num(self.epoch)),
                    ("coverage", st("registered_only")),
                    ("restart_reconciliation", st("M3 deferred")),
                ]),
            );
        }
        let id = request.get("id").s();
        if id.is_empty() || id.len() > 384 {
            return error(3, "invalid_id");
        }
        if let Err(code) = self.load(&mut s, id, timeout) {
            return error(code, "unavailable_or_incomplete");
        }
        if op == "get" {
            let Some((_, record)) = s.records.get(id) else {
                return error(20, "not_registered");
            };
            if request
                .get("expected_revision")
                .n()
                .is_some_and(|n| n != number(record, "revision"))
            {
                return error(12, "revision_conflict");
            }
            let mut answer = record.clone();
            let identity = ident(record.get("process"));
            if identity.0 != 0 && record.get("down_basis").s() != "kernel_wait_exact_identity" {
                let state =
                    match Process::open(identity.0, Some(identity.1)).and_then(|p| p.ended()) {
                        Ok(false) => "up",
                        Ok(true) => "down",
                        Err(_) => "unknown",
                    };
                put(&mut answer, "process_state", st(state));
            }
            return (
                0,
                obj(vec![
                    ("record", answer),
                    ("coverage", st("registered_only")),
                ]),
            );
        }
        let opid = request.get("op_id").s();
        if opid.is_empty() || opid.len() > 128 {
            return error(3, "invalid_op_id");
        }
        let mut fp = request.clone();
        if let J::Obj(ref mut fields) = fp {
            fields.remove("deadline_ms");
            fields.remove("op_id");
        }
        let fingerprint = fp.encode();
        s.dedup
            .retain(|_, v| v.at.elapsed() < Duration::from_secs(600));
        if let Some(saved) = s.dedup.get(opid) {
            return if saved.fingerprint == fingerprint {
                (0, saved.reply.clone())
            } else {
                error(14, "op_id_mismatch")
            };
        }
        if s.dedup.len() >= 8192
            || s.dedup
                .values()
                .map(|v| v.fingerprint.len() + v.reply.encode().len())
                .sum::<usize>()
                + 2 * MAX_FRAME
                > 32 * 1024 * 1024
        {
            return error(18, "dedup_full");
        }
        let req_pid = number(&request, "pid");
        if req_pid == 0 || req_pid > u32::MAX as u64 {
            return error(21, "process_unknown");
        }
        let asserted = request.get("creation_filetime").n();
        let process = match Process::open(req_pid as u32, asserted) {
            Ok(p) => p,
            Err(_) => return error(21, "process_unknown_or_creation_mismatch"),
        };
        if !matches!(process.ended(), Ok(false)) {
            return error(21, "process_not_live");
        }
        let identity = (process.pid, process.created);
        let registration = request.get("registration_id").s();
        let registration = if registration.is_empty() {
            "caller"
        } else {
            registration
        };
        if registration.len() > 128 {
            return error(3, "registration_id");
        }
        let prior = s.records.get(id).map(|(_, r)| r.clone());
        if request
            .get("expected_revision")
            .n()
            .is_some_and(|x| x != prior.as_ref().map(|r| number(r, "revision")).unwrap_or(0))
        {
            return error(12, "revision_conflict");
        }
        let mut record = prior.clone().unwrap_or_else(|| {
            obj(vec![
                ("id", st(id)),
                ("generation", num(1)),
                ("registrations", arr(vec![])),
            ])
        });
        let old_identity = ident(record.get("process"));
        if op == "unregister" {
            if prior.is_none() {
                return error(12, "identity_conflict");
            }
            let mut contributions = record.get("registrations").a().to_vec();
            let Some(contribution) = contributions
                .iter_mut()
                .find(|x| x.get("registration_id").s() == registration)
            else {
                return error(20, "not_registered");
            };
            if ident(contribution.get("process")) != identity {
                return error(12, "identity_conflict");
            }
            if contribution.get("state").s() == "down" {
                let answer = obj(vec![
                    ("record", record),
                    (
                        "revision",
                        num(prior.as_ref().map(|r| number(r, "revision")).unwrap()),
                    ),
                    ("achieved_ack", st("os")),
                ]);
                s.dedup.insert(
                    opid.into(),
                    Saved {
                        fingerprint,
                        reply: answer.clone(),
                        at: Instant::now(),
                    },
                );
                return (0, answer);
            }
            put(contribution, "state", st("down"));
            put(contribution, "down_basis", st("caller_reported"));
            let any_up = contributions
                .iter()
                .any(|r| r.get("state").s() == "up" && r.get("kind").s() == "host");
            let pending = contributions
                .iter()
                .any(|r| r.get("state").s() == "up" && r.get("kind").s() == "launcher");
            put(&mut record, "registrations", arr(contributions));
            put(
                &mut record,
                "state",
                st(if any_up {
                    "up"
                } else if pending {
                    "pending"
                } else {
                    "down"
                }),
            );
            put(
                &mut record,
                "down_basis",
                st("caller_reported; process lifetime independent"),
            );
        } else {
            let tags = match request.get("tags_bytes") {
                J::Null => "{}",
                J::Str(s) => s.as_str(),
                _ => return error(3, "tags_bytes_type"),
            };
            if tags.len() > MAX_TAGS {
                return error(4, "too_large");
            }
            let parsed = match parse(tags) {
                Ok(J::Obj(v)) => J::Obj(v),
                _ => return error(3, "tags_not_unambiguous_json_object"),
            };
            let socket = request.get("socket").clone();
            if !socket.is_null() && (socket.s().is_empty() || socket.s().len() > 4096) {
                return error(3, "socket");
            }
            if prior.is_none() && s.records.len() >= 2000 {
                return error(7, "capacity");
            }
            if op == "register"
                && old_identity.0 != 0
                && old_identity != identity
                && record.get("state").s() != "pending"
            {
                if record.get("state").s() == "up"
                    && Process::open(old_identity.0, Some(old_identity.1))
                        .and_then(|p| p.ended())
                        .map(|v| !v)
                        .unwrap_or(true)
                {
                    return error(12, "live_host_conflict");
                }
                let next_generation = number(&record, "generation") + 1;
                put(&mut record, "generation", num(next_generation));
                put(&mut record, "registrations", arr(vec![]));
            }
            if let J::Obj(ref mut fields) = record {
                fields.remove("down_basis");
            }
            let mut contributions = record.get("registrations").a().to_vec();
            if let Some(old) = contributions
                .iter()
                .find(|x| x.get("registration_id").s() == registration)
            {
                if ident(old.get("process")) == identity
                    && old.get("tags_bytes").s() == tags
                    && old.get("state").s() == "up"
                    && record.get("socket") == &socket
                    && record.get("codec_id") == request.get("codec_id")
                {
                    let answer = obj(vec![
                        ("record", record.clone()),
                        ("revision", num(number(&record, "revision"))),
                        ("achieved_ack", st("os")),
                    ]);
                    s.dedup.insert(
                        opid.into(),
                        Saved {
                            fingerprint,
                            reply: answer.clone(),
                            at: Instant::now(),
                        },
                    );
                    return (0, answer);
                }
                if request.get("expected_revision").n().is_none() {
                    return error(12, "registration_conflict");
                }
                contributions.retain(|r| r.get("registration_id").s() != registration);
            }
            contributions.push(obj(vec![
                ("registration_id", st(registration)),
                ("tags_bytes", st(tags)),
                ("tags", parsed),
                ("state", st("up")),
                (
                    "process",
                    obj(vec![
                        ("pid", num(process.pid)),
                        ("creation_filetime", num(process.created)),
                    ]),
                ),
                (
                    "kind",
                    st(if op == "register_launcher" {
                        "launcher"
                    } else {
                        "host"
                    }),
                ),
            ]));
            put(&mut record, "registrations", arr(contributions));
            if op == "register" || record.get("state").s() != "up" {
                put(
                    &mut record,
                    "process",
                    obj(vec![
                        ("pid", num(process.pid)),
                        ("creation_filetime", num(process.created)),
                    ]),
                );
                put(&mut record, "socket", socket);
                put(&mut record, "codec_id", request.get("codec_id").clone());
                put(
                    &mut record,
                    "state",
                    st(if op == "register_launcher" {
                        "pending"
                    } else {
                        "up"
                    }),
                );
                put(&mut record, "process_state", st("up"));
                put(&mut record, "native_parent", J::Null);
            }
            put(
                &mut record,
                "parent_basis",
                st("unknown; caller may supply relationship in opaque tags"),
            );
        }
        if started.elapsed().as_millis() >= budget as u128 {
            return error(5, "deadline");
        }
        let result = self.commit(
            &mut s,
            id,
            record,
            if op == "unregister" {
                "registration-down"
            } else if op == "register_launcher" {
                "launcher-pending"
            } else {
                "agent-up"
            },
            opid,
            (budget as u32)
                .saturating_sub(started.elapsed().as_millis() as u32)
                .max(1),
        );
        match result {
            Ok(answer) => {
                if op != "unregister" {
                    Self::attach(&mut s, id, process);
                }
                s.dedup.insert(
                    opid.into(),
                    Saved {
                        fingerprint,
                        reply: answer.clone(),
                        at: Instant::now(),
                    },
                );
                (0, answer)
            }
            Err(code) => error(code, "publication_failed_or_uncertain"),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_shape() {
        assert_eq!(
            frame(2, 7, b"{}"),
            [15, 0, 0, 0, 1, 0, 0, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 123, 125]
        );
    }
    #[test]
    fn tags_duplicate_keys_refused() {
        assert!(parse("{\"a\":1,\"a\":2}").is_err());
    }
    #[test]
    fn tags_preserve_number_spelling() {
        let j = parse("{\"x\":1.00e2,\"nested\":[true,null,\"λ\"]}").unwrap();
        assert!(j.encode().contains("1.00e2"));
    }
}
