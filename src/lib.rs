mod backend;
pub mod client;
pub mod json;
mod m3;
pub mod native;
mod pending;
pub mod pipe_io;
use json::{arr, num, obj, parse, st, J};
use native::Process;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Deterministic FIPS 180-4 SHA-256 hex digest (zero external dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}
pub const MAX_FRAME: usize = 256 * 1024;
pub const MAX_TAGS: usize = 65536;

// Registry/1 wire opcodes.
pub(crate) const OP_HELLO: u8 = 1;
pub(crate) const OP_REGISTER: u8 = 2;
pub(crate) const OP_UNREGISTER: u8 = 3;
pub(crate) const OP_REGISTER_LAUNCHER: u8 = 4;
pub(crate) const OP_GET: u8 = 5;
pub(crate) const OP_HEALTH: u8 = 6;
pub(crate) const OP_BY_PROCESS: u8 = 7;
pub(crate) const OP_LIST: u8 = 8;
pub(crate) const OP_COUNTS: u8 = 9;
pub(crate) const OP_SUBSCRIBE: u8 = 10;
pub(crate) const OP_UNSUBSCRIBE: u8 = 11;

// Registry/1 wire refusal codes.
pub(crate) const ERR_VERSION: u16 = 1;
pub(crate) const ERR_UNSUPPORTED: u16 = 2;
pub(crate) const ERR_MALFORMED: u16 = 3;
pub(crate) const ERR_TOO_LARGE: u16 = 4;
pub(crate) const ERR_DEADLINE: u16 = 5;
pub(crate) const ERR_CAPACITY: u16 = 7;
pub(crate) const ERR_CONFLICT: u16 = 12;
pub(crate) const ERR_RETRY_WINDOW_EXPIRED: u16 = 13;
pub(crate) const ERR_OP_ID_MISMATCH: u16 = 14;
pub(crate) const ERR_IO_FAILED_UNCERTAIN: u16 = 16;
pub(crate) const ERR_PENDING_TIMEOUT_UNCERTAIN: u16 = 17;
pub(crate) const ERR_DEDUP_FULL: u16 = 18;
pub(crate) const ERR_NOT_REGISTERED: u16 = 1001;
pub(crate) const ERR_PROCESS_UNKNOWN: u16 = 1002;
pub(crate) const ERR_UNAVAILABLE: u16 = 1003;
pub(crate) const ERR_INCOMPLETE: u16 = 1004;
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
fn membership_state(contributions: &[J]) -> &'static str {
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
fn default_registration_id<'a>(op: &str, provided: &'a str) -> &'a str {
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
fn kv_code(e: membus::client::Error) -> u16 {
    use membus::client::Error;
    match e {
        Error::Refused(r) => r.code,
        Error::Uncertain { cause, .. } => match *cause {
            Error::Refused(r) => r.code,
            Error::Transport(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                ERR_PENDING_TIMEOUT_UNCERTAIN
            }
            _ => ERR_IO_FAILED_UNCERTAIN,
        },
        Error::Transport(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            ERR_PENDING_TIMEOUT_UNCERTAIN
        }
        _ => ERR_UNAVAILABLE,
    }
}
#[cfg(test)]
mod backend_error_tests {
    use super::kv_code;
    use membus::client::{Error, Refusal};
    #[test]
    fn shared_backend_errors_keep_committed_pending_and_unknown_distinct() {
        for code in [12, 19, 16, 17] {
            let r = Refusal {
                code,
                name: "fixture".into(),
                transient: code != 12,
            };
            assert_eq!(kv_code(Error::Refused(r)), code);
        }
        let uncertain = |cause| Error::Uncertain {
            epoch: 7,
            operation_id: "original-caller-id".into(),
            cause: Box::new(cause),
        };
        assert_eq!(
            kv_code(uncertain(Error::Protocol("wrong achieved ack"))),
            16
        );
        assert_eq!(
            kv_code(uncertain(Error::Transport(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "owned timeout"
            )))),
            17
        );
        assert_eq!(
            kv_code(uncertain(Error::Refused(Refusal {
                code: 17,
                name: "pending_timeout_uncertain".into(),
                transient: true
            }))),
            17
        );
        assert_eq!(kv_code(Error::Protocol("read association")), 1003);
    }
}
fn physical(identity: (u32, u64)) -> &'static str {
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
fn check_observations<'a>(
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
fn retire_watch_id(s: &mut State, id: &str) {
    s.watch.retain(|_, w| {
        w.ids.retain(|v| v != id);
        !w.ids.is_empty()
    });
}
fn prune(s: &mut State, complete: bool) {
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
struct State {
    m3: m3::M3State,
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
        return Some(error(ERR_INCOMPLETE, "legacy_operation_fingerprint_unavailable"));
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
    fn m3_seam(&self, phase: &str) -> Result<(), u16> {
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
        self.poll();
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
                m3: m3::M3State::default(),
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
            m3::validate(id, record)?;
            m3::representation(id, &self.namespace, record).map_err(|_| ERR_INCOMPLETE)?;
            return Ok(());
        }
        let mut kv = backend::Kv::connect(&self.kv_pipe, timeout).map_err(kv_code)?;
        if let Some((version, bytes)) = kv
            .get(&self.namespace, &format!("head/{}", key(id)), timeout)
            .map_err(kv_code)?
        {
            let raw = std::str::from_utf8(&bytes).map_err(|_| ERR_INCOMPLETE)?;
            let record = json::parse_record(raw).map_err(|_| ERR_INCOMPLETE)?;
            m3::validate(id, &record)?;
            m3::representation(id, &self.namespace, &record).map_err(|_| ERR_INCOMPLETE)?;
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
    fn prepare_record(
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
        m3::validate(id, &record)?;
        m3::representation(id, &self.namespace, &record)?;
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
                            m3::validate(id, current).is_ok()
                                && m3::representation(id, &self.namespace, current).is_ok()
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
    fn poll_background(&self) {
        let Ok(_guard) = self.poll_lock.try_lock() else {
            return;
        };
        self.poll_locked();
    }
    #[cfg(any(test, feature = "m3-test-hooks"))]
    fn poll(&self) {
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
            let fetched = m3::fetch_heads(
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
            m3::reply_token(&value).ok().map(|token| SubscriptionReply {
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
        if let Some(m3_op) = m3::M3Op::from_opcode(opcode) {
            return match self.m3_dispatch(
                &mut s,
                m3_op,
                &request,
                started + Duration::from_millis(budget),
            ) {
                Ok(v) => {
                    if m3_op == m3::M3Op::Subscribe && transport {
                        m3::arm_handoff(&mut s, &v);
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
    #[test]
    fn sha256_hex_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn pid_above_u32_max_rejected_before_process_open() {
        let r = Registry::new(
            r"\\.\pipe\membus-agent-registry-nonexistent-pid-test".into(),
            "test".into(),
        );
        let overflow_pid = (1u64 << 32) + std::process::id() as u64;
        // Inject cached empty record? Actually load() runs before pid check on cache miss,
        // so seed cache to ensure we reach the pid validation directly without backend I/O.
        {
            let mut s = r.state.lock().unwrap();
            let mut rec = obj(vec![
                ("id", st("agent-a")),
                ("generation", num(1)),
                ("revision", num(1)),
                ("state", st("down")),
                ("process_state", st("down")),
                ("process", obj(vec![("pid", num(1)), ("creation_filetime", num(1))])),
                ("registrations", arr(vec![])),
            ]);
            rec.put("epoch", num(r.epoch));
            rec.put(
                "event",
                obj(vec![
                    ("kind", st("agent-down")),
                    ("delivery", st("committed_head_hint; socket_delivery_not_receipt")),
                    ("revision", num(1)),
                ]),
            );
            rec.put("last_op_id", st("seed"));
            s.records.insert("agent-a".into(), (1, rec));
        }
        let req = obj(vec![
            ("op", st("register")),
            ("id", st("agent-a")),
            ("pid", num(overflow_pid)),
            ("op_id", st("op-overflow")),
            ("deadline_ms", num(250)),
        ]);
        let (code, body) = r.dispatch(2, req.encode().as_bytes());
        assert_eq!(code, 1002);
        assert_eq!(body.get("error").s(), "process_unknown");
    }
    #[test]
    fn poll_breaks_on_first_discharge_failure_and_preserves_remaining() {
        let r = Registry::new(
            r"\\.\pipe\membus-agent-registry-nonexistent-poll-test".into(),
            "test".into(),
        );
        {
            let mut s = r.state.lock().unwrap();
            s.m3.rebuild.refresh_after = Instant::now() + Duration::from_secs(60);
            s.retry_after = Instant::now() - Duration::from_secs(1);
            for i in 0..5u32 {
                let id = format!("agent-{i}");
                let identity = (1000 + i, 9999u64);
                s.pending_down.insert(identity, vec![id.clone()]);
                s.pending_basis
                    .insert((identity, id), "kernel_wait_exact_identity");
            }
        }
        let started = Instant::now();
        r.poll();
        let elapsed = started.elapsed();
        let s = r.state.lock().unwrap();
        assert_eq!(
            s.pending_down.len(),
            5,
            "all 5 pending records must remain queued after breaking on first failure"
        );
        assert!(
            s.retry_after > Instant::now(),
            "retry_after must be set after backend failure"
        );
        assert!(
            elapsed < Duration::from_millis(1200),
            "poll() should break on first failure instead of spinning N*500ms (elapsed={elapsed:?})"
        );
    }
    #[test]
    fn omitted_registration_id_defaults_match_cli_for_launcher_and_host() {
        assert_eq!(default_registration_id("register_launcher", ""), "launcher");
        assert_eq!(default_registration_id("register", ""), "caller");
        assert_eq!(default_registration_id("unregister", ""), "caller");
        assert_eq!(
            default_registration_id("register_launcher", "custom"),
            "custom"
        );
    }
    #[cfg(windows)]
    #[test]
    fn poll_blocking_on_slow_backend_does_not_starve_foreground_health() {
        use std::ffi::c_void;
        use std::fs::File;
        use std::os::windows::io::FromRawHandle;
        use std::sync::atomic::{AtomicBool, Ordering};
        type Handle = *mut c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateNamedPipeW(
                n: *const u16,
                mode: u32,
                flags: u32,
                instances: u32,
                out: u32,
                input: u32,
                timeout: u32,
                security: *mut c_void,
            ) -> Handle;
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pipe_name = format!(
            r"\\.\pipe\membus-agent-registry-poll-nonstarve-{}-{nonce}",
            std::process::id()
        );
        let wide: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                3 | 0x80000 | 0x40000000,
                8,
                1,
                65536,
                65536,
                1000,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(raw as isize, -1, "CreateNamedPipeW failed");
        let mut server = crate::pipe_io::Pipe::new(unsafe { File::from_raw_handle(raw) }, 5000);
        let connected = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let c_flag = connected.clone();
        let r_flag = release.clone();
        let server_thread = std::thread::spawn(move || {
            if server.connect().is_ok() {
                c_flag.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(3);
                while !r_flag.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            drop(server);
        });
        let r = Registry::new(pipe_name, "test".into());
        let poller_reg = r.clone();
        let poller = std::thread::spawn(move || {
            poller_reg.poll();
        });
        let wait_until = Instant::now() + Duration::from_secs(2);
        while !connected.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < wait_until,
                "poll() did not connect to stalled backend pipe"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        // poll() is now blocked waiting for HELLO reply (up to 2s).
        // Foreground health with a short 100ms budget must still succeed immediately.
        let req = obj(vec![("op", st("health")), ("deadline_ms", num(100))]);
        let started = Instant::now();
        let (code, body) = r.dispatch(6, req.encode().as_bytes());
        let elapsed = started.elapsed();
        release.store(true, Ordering::SeqCst);
        let _ = server_thread.join();
        let _ = poller.join();
        assert_eq!(code, 0, "health failed while poll() blocked: {body:?}");
        assert!(
            elapsed < Duration::from_millis(100),
            "foreground health starved while poll() blocked in IPC (elapsed={elapsed:?})"
        );
    }
}
