//! Registry storage policy above the shared resident KV1 client.
//! IDs, UTC budgets and OS conditional publication remain owned by registry.
use crate::protocol::{
    ERR_IO_FAILED_UNCERTAIN, ERR_PENDING_TIMEOUT_UNCERTAIN, ERR_UNAVAILABLE,
};
use membus::{
    client::{Ack, Attempt, Client, Deadline, Error, MutationRequest, Options},
    pipe_io::Pipe,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

/// Map shared membus client errors into Registry/1 wire refusal codes.
pub fn kv_code(e: Error) -> u16 {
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

pub struct Kv {
    client: Client<Pipe>,
}
// Unified KV1 transport frame offer across point reads, conditional mutations,
// and 1 MiB M3 prefix scan pages. Registry/1 ingress and record admission
// bounds remain enforced independently by MAX_FRAME and registry::views::representation.
const KV_FRAME: usize = membus::MAX_FRAME;
fn deadline(timeout: u32) -> Deadline {
    Deadline {
        unix_ms: membus::now_ms().saturating_add(timeout as u64),
        local: Instant::now() + Duration::from_millis(timeout as u64),
    }
}
impl Kv {
    pub fn epoch(&self) -> u64 {
        self.client.negotiated().epoch
    }
    pub fn client_mut(&mut self) -> &mut Client<Pipe> {
        &mut self.client
    }
    pub fn prepare_cas(
        &self,
        ns: &str,
        key: &str,
        value: &[u8],
        expected: u64,
        opid: &str,
    ) -> Result<Attempt, Error> {
        let request = MutationRequest {
            operation_id: opid.into(),
            namespace: ns.into(),
            key: key.into(),
            value: value.to_vec(),
            ack: Ack::Os,
            expected: Some(expected),
        };
        self.client.validate_mutation(&request)?;
        self.client.prepare(request)
    }
    pub fn mutate(&mut self, attempt: &mut Attempt, timeout: u32) -> Result<u64, Error> {
        self.client
            .mutate(attempt, deadline(timeout))
            .map(|v| v.version)
    }
    pub fn connect(path: &str, timeout: u32) -> Result<Self, Error> {
        Self::connect_until(path, "registry-stdlib", deadline(timeout).local, false, false)
    }
    pub fn connect_read(path: &str, until: Instant) -> Result<Self, Error> {
        Self::connect_until(path, "registry-m3-read", until, false, false)
    }
    pub fn connect_m3(path: &str, until: Instant, subscriptions: bool) -> Result<Self, Error> {
        Self::connect_until(path, "registry-m3", until, true, subscriptions)
    }
    fn connect_until(
        path: &str,
        client_name: &str,
        until: Instant,
        scans: bool,
        subscriptions: bool,
    ) -> Result<Self, Error> {
        let mut options = Options::new(client_name, KV_FRAME);
        options.scans = scans;
        options.subscriptions = subscriptions;
        Client::connect_pipe(Path::new(path), options, until).map(|client| Self { client })
    }
    pub fn is_usable(&self) -> bool {
        self.client.is_usable()
    }
    pub fn get(
        &mut self,
        ns: &str,
        key: &str,
        timeout: u32,
    ) -> Result<Option<(u64, Vec<u8>)>, Error> {
        self.client
            .get(ns, key, "get", deadline(timeout))
            .map(|v| v.map(|v| (v.version, v.bytes)))
    }
    pub fn cas(
        &mut self,
        ns: &str,
        key: &str,
        value: &[u8],
        expected: u64,
        opid: &str,
        timeout: u32,
    ) -> Result<u64, Error> {
        let mut attempt = self.client.prepare(MutationRequest {
            operation_id: opid.into(),
            namespace: ns.into(),
            key: key.into(),
            value: value.to_vec(),
            ack: Ack::Os,
            expected: Some(expected),
        })?;
        // One send only. After uncertainty registry reconciles its deterministic
        // immutable envelope/head; it never mints a replacement mutation identity.
        self.client
            .mutate(&mut attempt, deadline(timeout))
            .map(|v| v.version)
    }
}
