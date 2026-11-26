//! Core registry business logic: head lifecycle, registration state, watchers, and dispatch.
pub(crate) mod pending;
pub(crate) mod views;

use crate::{
    boundaries::{
        backend::{self, kv_code},
        native::{self, Process},
    },
    protocol::{
        json::{self, arr, num, obj, parse, st, J},
        sha256_hex, ERR_CAPACITY, ERR_CONFLICT, ERR_DEADLINE, ERR_DEDUP_FULL, ERR_INCOMPLETE,
        ERR_MALFORMED, ERR_NOT_REGISTERED, ERR_OP_ID_MISMATCH, ERR_PROCESS_UNKNOWN, ERR_TOO_LARGE,
        ERR_UNAVAILABLE, ERR_UNSUPPORTED, ERR_VERSION, MAX_FRAME, MAX_TAGS, OP_BY_PROCESS,
        OP_COUNTS, OP_GET, OP_HEALTH, OP_HELLO, OP_LIST, OP_REGISTER, OP_REGISTER_LAUNCHER,
        OP_SUBSCRIBE, OP_UNREGISTER, OP_UNSUBSCRIBE,
    },
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) fn key(id: &str) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
pub(super) fn put(j: &mut J, k: &str, v: J) {
    j.put(k, v)
}
pub(super) fn number(j: &J, k: &str) -> u64 {
    j.get(k).n().unwrap_or(0)
}
pub(super) fn pid(j: &J) -> u32 {
    number(j, "pid") as u32
}
pub(super) fn ident(j: &J) -> (u32, u64) {
    (pid(j), number(j, "creation_filetime"))
}
pub(super) fn membership_state(contributions: &[J]) -> &'static str {
    if contributions
        .iter()
        .any(|v| v.get("state").s() == "up" && v.get("kind").s() == "host")
    {
        "up"
    } else if contributions
        .iter()
        .any(|v| v.get("state").s() == "up" && v.get("kind").s() == "launcher")
    {
        "pending"
    } else {
        "down"
    }
}
pub fn default_registration_id<'a>(op: &str, provided: &'a str) -> &'a str {
    if !provided.is_empty() {
        provided
    } else if op == "register_launcher" {
        "launcher"
    } else {
        "caller"
    }
}
fn error(code: u16, text: &str) -> (u16, J) {
    (code, obj(vec![("error", st(text))]))
}
pub(super) fn physical(identity: (u32, u64)) -> &'static str {
    match Process::open(identity.0, None) {
        Ok(p) if p.created != identity.1 => "down",
        Ok(p) => match p.ended() {
            Ok(true) => "down",
            Ok(false) => "up",
            Err(_) => "unknown",
        },
        Err(e) if e.raw_os_error() == Some(87) => "down",
        Err(_) => "unknown",
    }
}
const OBSERVATION_IDS: usize = 2000;
const OBSERVATION_BYTES: usize = 128 * 1024 * 1024;
fn observation_pairs(s: &State) -> impl Iterator<Item = ((u32, u64), &str)> {
    s.watch
        .iter()
        .flat_map(|(identity, w)| w.ids.iter().map(move |id| (*identity, id.as_str())))
        .chain(
            s.pending_down
                .iter()
                .flat_map(|(identity, ids)| ids.iter().map(move |id| (*identity, id.as_str()))),
        )
}
fn observation_usage<'a>(
    pairs: impl IntoIterator<Item = ((u32, u64), &'a str)>,
) -> (usize, usize, usize) {
    let pairs: std::collections::HashSet<_> = pairs.into_iter().collect();
    let ids: std::collections::HashSet<_> = pairs.iter().map(|(_, id)| *id).collect();
    let identities: std::collections::HashSet<_> =
        pairs.iter().map(|(identity, _)| *identity).collect();
    let bytes = identities
        .len()
        .saturating_mul(128)
        .saturating_add(pairs.iter().map(|(_, id)| 32 + id.len()).sum::<usize>());
    (ids.len(), pairs.len(), bytes)
}
pub(super) fn check_observations<'a>(
    pairs: impl IntoIterator<Item = ((u32, u64), &'a str)>,
) -> Result<(), u16> {
    let (ids, _, bytes) = observation_usage(pairs);
    if ids > OBSERVATION_IDS || bytes > OBSERVATION_BYTES {
        Err(ERR_CAPACITY)
    } else {
        Ok(())
    }
}
fn can_attach(s: &State, id: &str, identity: (u32, u64)) -> Result<(), u16> {
    check_observations(observation_pairs(s).chain(std::iter::once((identity, id))))
}
pub(super) fn retire_watch_id(s: &mut State, id: &str) {
    s.watch.retain(|_, w| {
        w.ids.retain(|v| v != id);
        !w.ids.is_empty()
    });
}
pub(super) fn prune(s: &mut State, complete: bool) {
    let records = &s.records;
    s.watch.retain(|identity, w| {
        w.ids.retain(|id| {
            records.get(id).map_or(!complete, |(_, r)| {
                r.get("registrations")
                    .a()
                    .iter()
                    .any(|x| ident(x.get("process")) == *identity && x.get("state").s() == "up")
            })
        });
        !w.ids.is_empty()
    });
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
pub(super) struct State {
    m3: views::M3State,
    records: HashMap<String, (u64, J)>,
    generation: u64,
    watch: HashMap<(u32, u64), Watch>,
    pending_down: HashMap<(u32, u64), Vec<String>>,
    pending_basis: HashMap<((u32, u64), String), &'static str>,
    pending_attempts: HashMap<((u32, u64), String), pending::Publication>,
    dedup: HashMap<String, Saved>,
    logical_bytes: u64,
    closed_handles: u64,
    wait_errors: u64,
    retry_after: Instant,
}
#[cfg(feature = "m3-test-hooks")]
pub type M3TestHook = Arc<dyn Fn(&str) -> Result<(), u16> + Send + Sync>;

pub struct Registry {
    #[cfg(feature = "m3-test-hooks")]
    m3_hook: Mutex<Option<M3TestHook>>,
    kv_pipe: String,
    namespace: String,
    poll_lock: Mutex<()>,
    state: Mutex<State>,
    pub epoch: u64,
}
fn persisted_replay(s: &State, id: &str, opid: &str, fingerprint: &str) -> Option<(u16, J)> {
    let (_, record) = s.records.get(id)?;
    if record.get("last_op_id").s() != opid {
        return None;
    }
    if record.get("last_request_fingerprint").is_null() {
        return Some(error(
            ERR_INCOMPLETE,
            "legacy_operation_fingerprint_unavailable",
        ));
    }
    if record.get("last_request_fingerprint").s() != fingerprint {
        return Some(error(ERR_OP_ID_MISMATCH, "op_id_mismatch"));
    }
    Some((
        0,
        obj(vec![
            ("record", record.clone()),
            ("revision", num(number(record, "revision"))),
            ("achieved_ack", st("os")),
        ]),
    ))
}
/// Owns a known token until the transport completes its reply write.
/// A completed write is not proof of receipt or semantic uptake.
pub struct SubscriptionReply {
    registry: Arc<Registry>,
    token: [u8; 16],
    sent: bool,
}
impl SubscriptionReply {
    pub fn sent(mut self) {
        self.sent = true;
        if let Ok(mut s) = self.registry.state.lock() {
            s.m3.subscriptions.complete_handoff(&self.token);
        }
        let _ = self.registry.m3_seam("after_subscription_handoff");
    }
}
impl Drop for SubscriptionReply {
    fn drop(&mut self) {
        if !self.sent {
            if let Ok(mut s) = self.registry.state.lock() {
                s.m3.subscriptions.abort_handoff(&self.token);
            }
        }
    }
}
impl Registry {
    #[doc(hidden)]
    pub fn m3_reply_ready(&self) -> std::io::Result<()> {
        self.m3_seam("before_subscription_reply")
            .map_err(|_| std::io::Error::other("subscription reply interrupted"))
    }
    #[doc(hidden)]
    pub fn m3_reply_written(&self) -> std::io::Result<()> {
        self.m3_seam("after_subscription_reply_write")
            .map_err(|_| std::io::Error::other("subscription handoff interrupted"))
    }
    pub(super) fn m3_seam(&self, phase: &str) -> Result<(), u16> {
        #[cfg(feature = "m3-test-hooks")]
        {
            let hook = self.m3_hook.lock().unwrap().clone();
            if let Some(hook) = hook {
                return hook(phase);
            }
        }
        let _ = phase;
        Ok(())
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn set_m3_test_hook(&self, hook: M3TestHook) {
        *self.m3_hook.lock().unwrap() = Some(hook);
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_tick(&self) {
        {
            let mut s = self.state.lock().unwrap();
            s.retry_after = Instant::now();
            s.m3.subscriptions.cleanup_after = Instant::now();
        }
        self.poll_sync();
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_tokens(&self) -> Vec<[u8; 16]> {
        self.state.lock().unwrap().m3.subscriptions.tokens()
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_evict(&self, id: &str) {
        let mut s = self.state.lock().unwrap();
        s.records.remove(id);
        s.generation = s.generation.wrapping_add(1);
        s.m3.rebuild.refresh_after = Instant::now() + Duration::from_secs(60);
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_cached_revision(&self, id: &str) -> Option<u64> {
        self.state
            .lock()
            .unwrap()
            .records
            .get(id)
            .map(|(_, record)| number(record, "revision"))
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_cached_matches(&self, id: &str, version: u64, record: &J) -> bool {
        self.state
            .lock()
            .unwrap()
            .records
            .get(id)
            .is_some_and(|(v, r)| *v == version && r == record)
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_observes(&self, id: &str, pid: u32, created: u64) -> bool {
        let s = self.state.lock().unwrap();
        s.watch
            .get(&(pid, created))
            .is_some_and(|w| w.ids.iter().any(|v| v == id))
    }
    #[cfg(feature = "m3-test-hooks")]
    pub fn m3_test_attempts(&self) -> Vec<J> {
        self.state
            .lock()
            .unwrap()
            .pending_attempts
            .values()
            .map(|p| p.evidence())
            .collect()
    }
    pub fn new(kv_pipe: String, namespace: String) -> Arc<Self> {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let r = Arc::new(Self {
            #[cfg(feature = "m3-test-hooks")]
            m3_hook: Mutex::new(None),
            kv_pipe,
            namespace,
            poll_lock: Mutex::new(()),
            epoch: (ms << 16) ^ std::process::id() as u64,
            state: Mutex::new(State {
                m3: views::M3State::default(),
                records: HashMap::new(),
                generation: 0,
                watch: HashMap::new(),
                pending_down: HashMap::new(),
                pending_basis: HashMap::new(),
                pending_attempts: HashMap::new(),
                dedup: HashMap::new(),
                logical_bytes: 0,
                closed_handles: 0,
                wait_errors: 0,
                retry_after: Instant::now(),
            }),
        });
        let watch = Arc::downgrade(&r);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(20));
            let Some(watch) = watch.upgrade() else {
                break;
            };
            watch.poll_background();
        });
        r
    }
    fn load(&self, s: &mut State, id: &str, timeout: u32) -> Result<(), u16> {
        if let Some((_, record)) = s.records.get(id) {
            views::validate(id, record)?;
            views::representation(id, &self.namespace, record).map_err(|_| ERR_INCOMPLETE)?;
            return Ok(());
        }
        let mut kv = backend::Kv::connect(&self.kv_pipe, timeout).map_err(kv_code)?;
        if let Some((version, bytes)) = kv
            .get(&self.namespace, &format!("head/{}", key(id)), timeout)
            .map_err(kv_code)?
        {
            let raw = std::str::from_utf8(&bytes).map_err(|_| ERR_INCOMPLETE)?;
            let record = json::parse_record(raw).map_err(|_| ERR_INCOMPLETE)?;
            views::validate(id, &record)?;
            views::representation(id, &self.namespace, &record).map_err(|_| ERR_INCOMPLETE)?;
            if s.records.len() >= 2000
                || s.records
                    .values()
                    .map(|(_, v)| v.encode().len())
                    .sum::<usize>()
                    + raw.len()
                    > 32 * 1024 * 1024
            {
                return Err(ERR_CAPACITY);
            }
            s.records.insert(id.to_string(), (version, record));
            s.generation = s.generation.wrapping_add(1);
        } else {
            retire_watch_id(s, id);
        }
        Ok(())
    }
    pub(super) fn prepare_record(
        &self,
        s: &State,
        id: &str,
        mut record: J,
        kind: &str,
        opid: &str,
        internal: bool,
    ) -> Result<J, u16> {
        let revision = s
            .records
            .get(id)
            .map(|(_, r)| number(r, "revision"))
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ERR_CAPACITY)?;
        record.put("revision", num(revision));
        record.put("epoch", num(self.epoch));
        record.put(
            "event",
            obj(vec![
                ("kind", st(kind)),
                (
                    "delivery",
                    st("committed_head_hint; socket_delivery_not_receipt"),
                ),
                ("revision", num(revision)),
            ]),
        );
        record.put("last_op_id", st(opid));
        if internal {
            if let J::Obj(ref mut fields) = record {
                fields.remove("last_request_fingerprint");
            }
        }
        views::validate(id, &record)?;
        views::representation(id, &self.namespace, &record)?;
        let size = record.encode().len();
        let retained: usize = s
            .records
            .iter()
            .filter(|(name, _)| name.as_str() != id)
            .map(|(_, (_, r))| r.encode().len())
            .sum();
        if retained + size > 32 * 1024 * 1024
            || s.logical_bytes + 2 * size as u64 > 128 * 1024 * 1024
        {
            return Err(ERR_CAPACITY);
        }
        Ok(record)
    }
    fn commit(
        &self,
        s: &mut State,
        id: &str,
        record: J,
        kind: &str,
        opid: &str,
        timeout: u32,
    ) -> Result<J, u16> {
        let record = self.prepare_record(s, id, record, kind, opid, false)?;
        let revision = number(&record, "revision");
        let bytes = record.encode();
        let until = Instant::now() + Duration::from_millis(timeout as u64);
        let remaining = || -> Result<u32, u16> {
            let n = until.saturating_duration_since(Instant::now()).as_millis();
            if n == 0 {
                Err(ERR_DEADLINE)
            } else {
                Ok(n.min(u32::MAX as u128) as u32)
            }
        };
        let mut kv = backend::Kv::connect(&self.kv_pipe, remaining()?).map_err(kv_code)?;
        // Immutable revision envelope is prepared before the conditional head publication.
        // Readers resolve committed events through the head; an orphan envelope is pending.
        let envelope = format!(
            "revision/{}/{:020}/{}",
            key(id),
            revision,
            &sha256_hex(bytes.as_bytes())[..16]
        );
        // The shared encoder checks both complete requests before either write.
        kv.prepare_cas(
            &self.namespace,
            &envelope,
            bytes.as_bytes(),
            0,
            &format!("{opid}:envelope"),
        )
        .map_err(|_| ERR_CAPACITY)?;
        kv.prepare_cas(
            &self.namespace,
            &format!("head/{}", key(id)),
            bytes.as_bytes(),
            s.records.get(id).map(|(v, _)| *v).unwrap_or(0),
            &format!("{opid}:head"),
        )
        .map_err(|_| ERR_CAPACITY)?;
        let existing = kv
            .get(&self.namespace, &envelope, remaining()?)
            .map_err(kv_code)?;
        if let Some((_, value)) = existing {
            if value != bytes.as_bytes() {
                return Err(ERR_CONFLICT);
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
            .map_err(kv_code)?;
        }
        s.logical_bytes += bytes.len() as u64;
        let old = s.records.get(id).map(|(v, _)| *v).unwrap_or(0);
        self.m3_seam("before_caller_head")?;
        let publication = kv.cas(
            &self.namespace,
            &format!("head/{}", key(id)),
            bytes.as_bytes(),
            old,
            &format!("{opid}:head"),
            remaining()?,
        );
        let version = match publication {
            Ok(v) => v,
            Err(e) => {
                let code = kv_code(e);
                // An uncertain/malformed exchange poisons its connection. A fresh
                // connection is used only for this explicit application-owned GET
                // reconciliation, never to replay the conditional mutation.
                let reconcile = if kv.is_usable() {
                    kv.get(
                        &self.namespace,
                        &format!("head/{}", key(id)),
                        remaining().unwrap_or(1),
                    )
                } else {
                    backend::Kv::connect(&self.kv_pipe, remaining().unwrap_or(1)).and_then(
                        |mut next| {
                            next.get(
                                &self.namespace,
                                &format!("head/{}", key(id)),
                                remaining().unwrap_or(1),
                            )
                        },
                    )
                };
                let confirmed_missing = matches!(&reconcile, Ok(None));
                if let Ok(Some((v, data))) = reconcile {
                    if data == bytes.as_bytes() {
                        s.records.insert(id.to_string(), (v, record.clone()));
                        s.generation = s.generation.wrapping_add(1);
                        return Ok(obj(vec![
                            ("record", record),
                            ("revision", num(revision)),
                            ("achieved_ack", st("os")),
                        ]));
                    }
                    let imported = std::str::from_utf8(&data)
                        .ok()
                        .and_then(|raw| json::parse_record(raw).ok())
                        .filter(|current| {
                            views::validate(id, current).is_ok()
                                && views::representation(id, &self.namespace, current).is_ok()
                        });
                    if let Some(current) = imported {
                        s.records.insert(id.to_string(), (v, current));
                        s.generation = s.generation.wrapping_add(1);
                    } else {
                        s.records.remove(id);
                        s.generation = s.generation.wrapping_add(1);
                        return Err(ERR_INCOMPLETE);
                    }
                } else {
                    s.records.remove(id);
                    s.generation = s.generation.wrapping_add(1);
                    if confirmed_missing {
                        retire_watch_id(s, id);
                    }
                }
                return Err(code);
            }
        };
        s.records.insert(id.to_string(), (version, record.clone()));
        s.generation = s.generation.wrapping_add(1);
        Ok(obj(vec![
            ("record", record),
            ("revision", num(revision)),
            ("achieved_ack", st("os")),
        ]))
    }
    pub(super) fn attach(s: &mut State, id: &str, process: Process) {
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
    fn poll_background(&self) {
        let Ok(_guard) = self.poll_lock.try_lock() else {
            return;
        };
        self.poll_locked();
    }
    pub(super) fn poll_sync(&self) {
        let _guard = self.poll_lock.lock().unwrap();
        self.poll_locked();
    }
    fn poll_locked(&self) {
        let need_rebuild = {
            let s = self.state.lock().unwrap();
            if Instant::now() >= s.m3.rebuild.refresh_after {
                Some(s.generation)
            } else {
                None
            }
        };
        if let Some(start_gen) = need_rebuild {
            let fetched = views::fetch_heads(
                &self.kv_pipe,
                &self.namespace,
                Instant::now() + Duration::from_secs(2),
            );
            let mut s = self.state.lock().unwrap();
            if s.generation == start_gen {
                if let Err(code) = fetched
                    .and_then(|(epoch, records)| self.apply_rebuild(&mut s, epoch, records))
                {
                    s.m3.rebuild.record_background_failure(code);
                }
            }
        }
        self.cleanup_subscriptions_unlocked();
        let pending = {
            let mut s = self.state.lock().unwrap();
            let errors = s
                .watch
                .values()
                .filter(|w| w.process.ended().is_err())
                .count() as u64;
            s.wait_errors = s.wait_errors.saturating_add(errors);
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
                for id in &ids {
                    s.pending_basis
                        .entry((identity, id.clone()))
                        .or_insert("kernel_wait_exact_identity");
                }
                let pending = s.pending_down.entry(identity).or_default();
                pending.extend(ids);
                pending.sort();
                pending.dedup();
            }
            if Instant::now() < s.retry_after {
                return;
            }
            s.pending_down
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect::<Vec<_>>()
        };
        'pending: for (identity, mut ids) in pending {
            ids.sort();
            ids.dedup();
            for id in ids {
                match self.discharge_unlocked(identity, &id) {
                    Ok(pending::Progress::Complete) => {
                        let mut s = self.state.lock().unwrap();
                        if let Some(list) = s.pending_down.get_mut(&identity) {
                            list.retain(|entry| entry != &id);
                            if list.is_empty() {
                                s.pending_down.remove(&identity);
                            }
                        }
                        s.pending_basis.remove(&(identity, id.clone()));
                        s.pending_attempts.remove(&(identity, id));
                    }
                    Ok(pending::Progress::Rebase) => {}
                    Ok(pending::Progress::Pending(code)) | Err(code) => {
                        let mut s = self.state.lock().unwrap();
                        s.m3.rebuild.down_error = code;
                        s.retry_after = Instant::now() + Duration::from_secs(1);
                        // On backend-wide timeout or store unavailability, stop the batch
                        // immediately instead of spinning N * 500ms against an unreachable store.
                        // Per-record errors (6/1004/14/16/etc.) allow healthy siblings to settle.
                        if matches!(code, ERR_DEADLINE | ERR_UNAVAILABLE) {
                            break 'pending;
                        }
                    }
                }
            }
        }
        let mut s = self.state.lock().unwrap();
        let active: std::collections::HashSet<_> = s
            .pending_down
            .iter()
            .flat_map(|(identity, ids)| ids.iter().map(move |id| (*identity, id.clone())))
            .collect();
        s.pending_attempts.retain(|key, _| active.contains(key));
        s.pending_basis.retain(|key, _| active.contains(key));
    }
    pub fn dispatch(&self, opcode: u8, raw: &[u8]) -> (u16, J) {
        self.dispatch_inner(opcode, raw, false)
    }
    pub fn dispatch_for_transport(
        self: &Arc<Self>,
        opcode: u8,
        raw: &[u8],
    ) -> (u16, J, Option<SubscriptionReply>) {
        let (code, value) = self.dispatch_inner(opcode, raw, true);
        let guard = if opcode == OP_SUBSCRIBE && code == 0 {
            views::reply_token(&value)
                .ok()
                .map(|token| SubscriptionReply {
                    registry: self.clone(),
                    token,
                    sent: false,
                })
        } else {
            None
        };
        (code, value, guard)
    }
    fn dispatch_inner(&self, opcode: u8, raw: &[u8], transport: bool) -> (u16, J) {
        let started = Instant::now();
        let mut request = match std::str::from_utf8(raw).ok().and_then(|x| parse(x).ok()) {
            Some(J::Obj(o)) => J::Obj(o),
            _ => return error(ERR_MALFORMED, "malformed"),
        };
        if opcode == OP_HELLO {
            if request.get("protocol").s() != "membus.registry/1" {
                return error(ERR_VERSION, "incompatible_version");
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
                            st("inspect_host"),
                            st("by_process"),
                            st("list"),
                            st("counts"),
                            st("subscribe"),
                            st("unsubscribe"),
                        ]),
                    ),
                ]),
            );
        }
        let op_name = request.get("op").s().to_string();
        let op = op_name.as_str();
        for field in ["creation_filetime", "expected_revision"] {
            if !request.get(field).is_null() && request.get(field).n().is_none() {
                return error(ERR_MALFORMED, "integer_field_type");
            }
        }
        let expected = match op {
            "register" => OP_REGISTER,
            "unregister" => OP_UNREGISTER,
            "register_launcher" => OP_REGISTER_LAUNCHER,
            "get" => OP_GET,
            "health" => OP_HEALTH,
            "inspect_host" => OP_GET,
            "by_process" => OP_BY_PROCESS,
            "list" => OP_LIST,
            "counts" => OP_COUNTS,
            "subscribe" => OP_SUBSCRIBE,
            "unsubscribe" => OP_UNSUBSCRIBE,
            _ => return error(ERR_UNSUPPORTED, "unsupported"),
        };
        if opcode != expected {
            return error(ERR_MALFORMED, "opcode_mismatch");
        }
        let budget = match request.get("deadline_ms").n() {
            Some(n) if n > 0 && n <= 30000 => n,
            _ => return error(ERR_DEADLINE, "deadline"),
        };
        let mut s = loop {
            match self.state.try_lock() {
                Ok(s) => break s,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return error(ERR_UNAVAILABLE, "unavailable")
                }
                Err(_) => {
                    if started.elapsed().as_millis() >= budget as u128 {
                        return error(ERR_DEADLINE, "deadline");
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        };
        if started.elapsed().as_millis() >= budget as u128 {
            return error(ERR_DEADLINE, "deadline");
        }
        let timeout = (budget as u32)
            .saturating_sub(started.elapsed().as_millis() as u32)
            .max(1);
        if op == "health" {
            let (observed_ids, observed_pairs, observation_bytes) =
                observation_usage(observation_pairs(&s));
            let (tracked_subscriptions, subscription_cleanup_owed) = s.m3.subscriptions.health();
            return (
                0,
                obj(vec![
                    ("watcher_handles", num(s.watch.len())),
                    ("observation_ids", num(observed_ids)),
                    ("observation_memberships", num(observed_pairs)),
                    ("observation_logical_bytes", num(observation_bytes)),
                    ("native_handle_count", num(native::handles())),
                    ("closed_watcher_handles", num(s.closed_handles)),
                    ("native_wait_errors", num(s.wait_errors)),
                    ("records", num(s.records.len())),
                    ("logical_persisted_bytes", num(s.logical_bytes)),
                    ("epoch", num(self.epoch)),
                    ("coverage", st("registered_only")),
                    (
                        "restart_reconciliation",
                        st(if s.m3.rebuild.complete {
                            "complete"
                        } else {
                            "incomplete"
                        }),
                    ),
                    ("reconciliation_error", num(s.m3.rebuild.last_error)),
                    (
                        "pending_down_records",
                        num(s.pending_down.values().map(Vec::len).sum::<usize>()),
                    ),
                    ("last_down_error", num(s.m3.rebuild.down_error)),
                    (
                        "pending_publication_attempts",
                        num(s.pending_attempts.len()),
                    ),
                    (
                        "pending_publication_bytes",
                        num(s.pending_attempts.values().map(|p| p.charge).sum::<usize>()),
                    ),
                    ("tracked_subscriptions", num(tracked_subscriptions)),
                    ("subscription_cleanup_owed", num(subscription_cleanup_owed)),
                ]),
            );
        }
        if let Some(m3_op) = views::M3Op::from_opcode(opcode) {
            return match self.m3_dispatch(
                &mut s,
                m3_op,
                &request,
                started + Duration::from_millis(budget),
            ) {
                Ok(v) => {
                    if m3_op == views::M3Op::Subscribe && transport {
                        views::arm_handoff(&mut s, &v);
                    }
                    (0, v)
                }
                Err(code) => error(code, "m3_unavailable_or_incomplete"),
            };
        }
        let id_name = request.get("id").s().to_string();
        let id = id_name.as_str();
        if id.is_empty() || id.len() > 384 {
            return error(ERR_MALFORMED, "invalid_id");
        }
        let mut store_epoch = 0;
        let was_cached = s.records.contains_key(id);
        let loaded = if opcode == OP_GET {
            self.fresh_head(&mut s, id, started + Duration::from_millis(budget))
                .map(|epoch| store_epoch = epoch)
        } else {
            self.load(&mut s, id, timeout)
        };
        if let Err(code) = loaded {
            return error(code, "unavailable_or_incomplete");
        }
        if op == "get" || op == "inspect_host" {
            let Some((kv_version, record)) = s.records.get(id) else {
                return error(ERR_NOT_REGISTERED, "not_registered");
            };
            if request
                .get("expected_revision")
                .n()
                .is_some_and(|n| n != number(record, "revision"))
            {
                return error(ERR_CONFLICT, "revision_conflict");
            }
            let mut answer = record.clone();
            let identity = ident(record.get("process"));
            if identity.0 != 0
                && !matches!(
                    record.get("down_basis").s(),
                    "kernel_wait_exact_identity"
                        | "kernel_creation_time_mismatch"
                        | "kernel_process_absent"
                )
            {
                let state = physical(identity);
                put(&mut answer, "process_state", st(state));
            }
            return (
                0,
                obj(vec![
                    ("record", answer),
                    ("epoch", num(self.epoch)),
                    ("kv_version", num(kv_version)),
                    ("store_epoch", num(store_epoch)),
                    ("coverage", st("registered_only")),
                ]),
            );
        }
        let req_pid = number(&request, "pid");
        if req_pid == 0 || req_pid > u32::MAX as u64 {
            return error(ERR_PROCESS_UNKNOWN, "process_unknown");
        }
        if (op == "register" || op == "register_launcher")
            && request.get("creation_filetime").is_null()
        {
            match Process::open(req_pid as u32, None) {
                Ok(p) => {
                    put(&mut request, "creation_filetime", num(p.created));
                }
                Err(_) => return error(ERR_PROCESS_UNKNOWN, "process_unknown"),
            }
        }
        let opid = request.get("op_id").s();
        if opid.is_empty() || opid.len() > 128 {
            return error(ERR_MALFORMED, "invalid_op_id");
        }
        let mut fp = request.clone();
        if let J::Obj(ref mut fields) = fp {
            fields.remove("deadline_ms");
            fields.remove("op_id");
        }
        let fingerprint = fp.encode();
        if let Some(answer) = persisted_replay(&s, id, opid, &fingerprint) {
            return answer;
        }
        s.dedup
            .retain(|_, v| v.at.elapsed() < Duration::from_secs(600));
        if let Some(saved) = s.dedup.get(opid) {
            return if saved.fingerprint == fingerprint {
                (0, saved.reply.clone())
            } else {
                error(ERR_OP_ID_MISMATCH, "op_id_mismatch")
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
            return error(ERR_DEDUP_FULL, "dedup_full");
        }
        // Unrecognized operations need a current validated base, including no-ops.
        // Recognized historical outcomes above deliberately retain their revision.
        if was_cached {
            if let Err(code) = self.fresh_head(&mut s, id, started + Duration::from_millis(budget))
            {
                return error(code, "current_head_unavailable_or_incomplete");
            }
            if let Some(answer) = persisted_replay(&s, id, opid, &fingerprint) {
                return answer;
            }
        }
        let req_pid = number(&request, "pid");
        if req_pid == 0 || req_pid > u32::MAX as u64 {
            return error(ERR_PROCESS_UNKNOWN, "process_unknown");
        }
        let asserted = request.get("creation_filetime").n();
        let process = if op == "unregister" {
            None
        } else {
            match Process::open(req_pid as u32, asserted) {
                Ok(p) if matches!(p.ended(), Ok(false)) => Some(p),
                _ => return error(ERR_PROCESS_UNKNOWN, "process_unknown_or_not_live"),
            }
        };
        let identity = if let Some(ref p) = process {
            (p.pid, p.created)
        } else if let Some(t) = asserted {
            (req_pid as u32, t)
        } else {
            match Process::open(req_pid as u32, None) {
                Ok(p) => (p.pid, p.created),
                Err(_) => return error(ERR_PROCESS_UNKNOWN, "process_unknown"),
            }
        };
        if !request.get("registration_id").is_null()
            && !matches!(request.get("registration_id"), J::Str(_))
        {
            return error(ERR_MALFORMED, "registration_id_type");
        }
        if !request.get("codec_id").is_null()
            && (!matches!(request.get("codec_id"), J::Str(_))
                || request.get("codec_id").s().len() > 4096)
        {
            return error(ERR_MALFORMED, "codec_id_type_or_size");
        }
        let registration = default_registration_id(op, request.get("registration_id").s());
        if registration.len() > 128 {
            return error(ERR_MALFORMED, "registration_id");
        }
        let prior = s.records.get(id).map(|(_, r)| r.clone());
        if request
            .get("expected_revision")
            .n()
            .is_some_and(|x| x != prior.as_ref().map(|r| number(r, "revision")).unwrap_or(0))
        {
            return error(ERR_CONFLICT, "revision_conflict");
        }
        let mut record = prior.clone().unwrap_or_else(|| {
            obj(vec![
                ("id", st(id)),
                ("generation", num(1)),
                ("registrations", arr(vec![])),
            ])
        });
        if op != "unregister" {
            if let Err(code) = can_attach(&s, id, identity) {
                return error(code, "observation_capacity");
            }
        }
        let old_identity = ident(record.get("process"));
        if op == "unregister" {
            if prior.is_none() {
                return error(ERR_NOT_REGISTERED, "not_registered");
            }
            let mut contributions = record.get("registrations").a().to_vec();
            let Some(contribution) = contributions
                .iter_mut()
                .find(|x| x.get("registration_id").s() == registration)
            else {
                return error(ERR_NOT_REGISTERED, "not_registered");
            };
            if ident(contribution.get("process")) != identity {
                return error(ERR_CONFLICT, "identity_conflict");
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
            let next_state = membership_state(&contributions);
            put(&mut record, "registrations", arr(contributions));
            put(&mut record, "state", st(next_state));
            let kernel_basis = matches!(
                record.get("down_basis").s(),
                "kernel_wait_exact_identity"
                    | "kernel_creation_time_mismatch"
                    | "kernel_process_absent"
            );
            if next_state == "up" {
                if let J::Obj(ref mut fields) = record {
                    fields.remove("down_basis");
                }
            } else if next_state == "down" {
                if !kernel_basis {
                    put(
                        &mut record,
                        "down_basis",
                        st("caller_reported; process lifetime independent"),
                    );
                }
            } else if !kernel_basis {
                if let J::Obj(ref mut fields) = record {
                    fields.remove("down_basis");
                }
            }
        } else {
            let tags = match request.get("tags_bytes") {
                J::Null => "{}",
                J::Str(s) => s.as_str(),
                _ => return error(ERR_MALFORMED, "tags_bytes_type"),
            };
            if tags.len() > MAX_TAGS {
                return error(ERR_TOO_LARGE, "too_large");
            }
            let parsed = match parse(tags) {
                Ok(J::Obj(v)) => J::Obj(v),
                _ => return error(ERR_MALFORMED, "tags_not_unambiguous_json_object"),
            };
            let socket = request.get("socket").clone();
            if !socket.is_null() && (socket.s().is_empty() || socket.s().len() > 4096) {
                return error(ERR_MALFORMED, "socket");
            }
            if prior.is_none() && s.records.len() >= 2000 {
                return error(ERR_CAPACITY, "capacity");
            }
            let former_hosts: std::collections::BTreeSet<_> = record
                .get("registrations")
                .a()
                .iter()
                .filter(|v| v.get("kind").s() == "host")
                .map(|v| ident(v.get("process")))
                .filter(|v| *v != identity)
                .collect();
            // Launcher-backed pending membership can still contain an ended host.
            // A first host join has no former host identity to supersede.
            if op == "register" && !former_hosts.is_empty() {
                if former_hosts.iter().any(|v| physical(*v) != "down") {
                    return error(ERR_CONFLICT, "live_or_unknown_host_conflict");
                }
                let Some(next_generation) = number(&record, "generation").checked_add(1) else {
                    return error(ERR_CAPACITY, "generation_capacity");
                };
                put(&mut record, "generation", num(next_generation));
                let retained = record
                    .get("registrations")
                    .a()
                    .iter()
                    .filter(|r| r.get("kind").s() == "launcher" && r.get("state").s() == "up")
                    .cloned()
                    .collect();
                put(&mut record, "registrations", arr(retained));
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
                    && old.get("kind").s()
                        == if op == "register_launcher" {
                            "launcher"
                        } else {
                            "host"
                        }
                    && old.get("tags_bytes").s() == tags
                    && old.get("state").s() == "up"
                    && old.get("socket") == &socket
                    && old.get("codec_id") == request.get("codec_id")
                {
                    // Equality promises the validated committed revision, not the
                    // tentative metadata prepared for a possible publication.
                    let committed = prior.as_ref().expect("existing contribution");
                    let answer = obj(vec![
                        ("record", committed.clone()),
                        ("revision", num(number(committed, "revision"))),
                        ("achieved_ack", st("os")),
                    ]);
                    if let Some(p) = process {
                        Self::attach(&mut s, id, p);
                    }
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
                    return error(ERR_CONFLICT, "registration_conflict");
                }
                contributions.retain(|r| r.get("registration_id").s() != registration);
            }
            contributions.push(obj(vec![
                ("registration_id", st(registration)),
                ("tags_bytes", st(tags)),
                ("tags", parsed),
                ("socket", socket.clone()),
                ("codec_id", request.get("codec_id").clone()),
                ("state", st("up")),
                (
                    "process",
                    obj(vec![
                        ("pid", num(identity.0)),
                        ("creation_filetime", num(identity.1)),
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
            if op == "register"
                || !record
                    .get("registrations")
                    .a()
                    .iter()
                    .any(|v| v.get("kind").s() == "host" && v.get("state").s() == "up")
            {
                put(
                    &mut record,
                    "process",
                    obj(vec![
                        ("pid", num(identity.0)),
                        ("creation_filetime", num(identity.1)),
                    ]),
                );
                if old_identity != identity || !socket.is_null() {
                    put(&mut record, "socket", socket);
                }
                if old_identity != identity || !request.get("codec_id").is_null() {
                    put(&mut record, "codec_id", request.get("codec_id").clone());
                }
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
            return error(ERR_DEADLINE, "deadline");
        }
        put(
            &mut record,
            "last_request_fingerprint",
            st(fingerprint.clone()),
        );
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
                    Self::attach(&mut s, id, process.unwrap());
                }
                prune(&mut s, false);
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

/// Internal test seams re-exported only through `#[doc(hidden)] pub mod testing`.
pub(crate) mod test_seams {
    use super::{views, Registry};
    use crate::protocol::json::J;
    use std::time::{Duration, Instant};

    pub fn seed_cached_record(registry: &Registry, id: &str, version: u64, record: J) {
        let mut s = registry.state.lock().unwrap();
        s.records.insert(id.to_string(), (version, record));
    }

    pub fn seed_cached_view(
        registry: &Registry,
        query: String,
        rows: Vec<J>,
        up: usize,
        unknown: usize,
        store_epoch: u64,
    ) -> Result<String, u16> {
        let mut s = registry.state.lock().unwrap();
        let bytes = rows.iter().map(|x| x.encode().len()).sum();
        s.m3.views.insert(
            registry.epoch,
            views::View {
                at: Instant::now(),
                unix_ms: 42,
                query,
                records: rows,
                bytes,
                up,
                unknown,
                store_epoch,
            },
        )
    }

    pub fn seed_pending_down(registry: &Registry, entries: &[((u32, u64), &str, &'static str)]) {
        let mut s = registry.state.lock().unwrap();
        s.m3.rebuild.refresh_after = Instant::now() + Duration::from_secs(60);
        s.retry_after = Instant::now() - Duration::from_secs(1);
        for &(identity, id, basis) in entries {
            s.pending_down.insert(identity, vec![id.to_string()]);
            s.pending_basis.insert((identity, id.to_string()), basis);
        }
    }

    pub fn pending_down_len(registry: &Registry) -> usize {
        registry.state.lock().unwrap().pending_down.len()
    }

    pub fn retry_after_is_future(registry: &Registry) -> bool {
        registry.state.lock().unwrap().retry_after > Instant::now()
    }

    pub fn poll_once(registry: &Registry) {
        registry.poll_sync();
    }
}
