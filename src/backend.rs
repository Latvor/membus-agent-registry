//! Registry storage policy above the shared resident KV1 client.
//! IDs, UTC budgets and OS conditional publication remain owned by registry.
use membus::{
    client::{Ack, Attempt, Client, Deadline, Error, MutationRequest, Options},
    pipe_io::Pipe,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
pub struct Kv {
    client: Client<Pipe>,
}
// A conservative older record bound is MAX_FRAME - 128; M3 representation
// admission is stricter. Conditional KV publication
// additionally carries a 46-byte fixed body and three identifiers of at most
// membus::MAX_ID bytes: 262016 + 46 + 3*1024 = 265134, below this finite offer.
// This encoding-sufficiency bound is not evidence of an admitted old-frame
// overflow. It does not change registry/1 ingress or record admission.
const KV_FRAME: usize = 512 * 1024;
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
        Client::connect_pipe(
            Path::new(path),
            Options::new("registry-stdlib", KV_FRAME),
            deadline(timeout).local,
        )
        .map(|client| Self { client })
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
