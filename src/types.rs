//! Typed domain models, validation rules, and secondary-index key encoders for `membus-agent-registry`.

use std::collections::{BTreeMap, BTreeSet};

use membus::SignalKind;
use serde::{Deserialize, Serialize};

mod compute;
mod error;
mod headless_eligibility;
mod keys;
mod locality;
mod locality_paging;
mod paging;
mod zone;

pub(crate) use compute::validate_compute_references;
pub use compute::{CallerExitCustody, ComputeContinuation, ComputeTaskRef};
use headless_eligibility::prohibited_tag;
pub use headless_eligibility::{
    canonicalize_harness, is_headless_prohibited_harness, HEADLESS_POLICY_VERSION,
};

pub use error::RegistryError;

pub use paging::{AgentPage, AgentScope, PageCoverage, PageCursor};

pub use locality::{
    bridge_edge_id, build_locality_index_mutations, decode_locality_agent_id,
    encode_locality_prefix, encode_locality_sort_key, locality_key, validate_locality_id,
    AgentLocality, BridgeEdgeRef, BridgeHop, BridgeHopClaim, BridgeWitnessGraph, LocalitySummary,
    VersionedLocality, WitnessedEdge, ZoneCellPosting, IDX_LOCALITY_BY_HOME, IDX_ZONE_BY_CELL,
    IDX_ZONE_BY_HOME, LOCALITY_HOME_BATCH_PREFIX, LOCALITY_HOP_RECEIPT_PREFIX, LOCALITY_KEY_PREFIX,
    LOCALITY_PROTOCOL_VERSION, MAX_HOP_TEXT_BYTES, MAX_LOCALITY_ID_BYTES, MAX_RECENT_BRIDGE_HOPS,
};
pub(crate) use locality::{
    locality_home_batch_key, locality_home_batch_prefix, locality_hop_receipt_key,
    locality_hop_receipt_prefix, BridgeHopReceipt, HomeReadBatchReceipt,
};
pub use locality_paging::{
    CollisionAdvisory, CollisionAdvisoryPage, CollisionScope, LocalityPage, LocalityScope,
};
pub use zone::{
    overlap_basis_points, zone_overlap, ZoneOfInfluence, ZoneOverlap, BASIS_POINTS,
    MAX_ZONE_CELLS, MAX_ZONE_CELL_WEIGHT,
};

pub use keys::{
    agent_key, build_index_mutations, canonical_tag_value, decode_agent_id, encode_pid_prefix,
    encode_pid_sort_key, encode_state_prefix, encode_state_sort_key, encode_tag_prefix,
    encode_tag_sort_key, lease_fence_key, lease_fence_resource, AGENT_KEY_PREFIX, IDX_BY_PID,
    IDX_BY_STATE, IDX_BY_TAG, LEASE_FENCE_KEY_PREFIX, MAX_TAG_INDEX_ENTRIES, MAX_TAG_VAL_BYTES,
};

/// Protocol version recorded in persisted [`AgentRecord`] values.
pub const PROTOCOL_VERSION: &str = "membus.agent-registry/2";

/// Maximum UTF-8 byte length of a canonical harness identifier.
pub const MAX_HARNESS_BYTES: usize = 128;

/// Standard tag key associating an agent with a multi-machine local node (`managed-ai-node`).
pub const NODE_ID_TAG_KEY: &str = "node_id";

/// Resource prefix for multi-machine node liveness heartbeat leases (`node/<node_id>`).
pub const NODE_LEASE_RESOURCE_PREFIX: &str = "node/";

/// Maximum UTF-8 byte length of a multi-machine node identifier.
pub const MAX_NODE_ID_BYTES: usize = 64;

/// Validate a multi-machine node identifier (`[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}`, no `..` or separators).
pub fn validate_node_id(node_id: &str) -> Result<(), RegistryError> {
    if node_id.is_empty() || node_id.len() > MAX_NODE_ID_BYTES {
        return Err(RegistryError::InvalidArgument(
            "node_id length must be in 1..=64".to_owned(),
        ));
    }
    if node_id.contains("..") || node_id.ends_with('.') {
        return Err(RegistryError::InvalidArgument(format!(
            "invalid node_id '{node_id}'"
        )));
    }
    let bytes = node_id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RegistryError::InvalidArgument(format!(
            "invalid node_id '{node_id}' (only ASCII alphanumeric, '-', '_', '.' allowed)"
        )));
    }
    Ok(())
}

/// Build the canonical lease resource identifier for a multi-machine node (`node/<node_id>`).
pub fn node_lease_resource(node_id: &str) -> Result<String, RegistryError> {
    validate_node_id(node_id)?;
    Ok(format!("{NODE_LEASE_RESOURCE_PREFIX}{node_id}"))
}

const fn default_headless_policy_version() -> u32 {
    HEADLESS_POLICY_VERSION
}

/// Versioned result of evaluating fail-closed headless eligibility for an agent record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadlessPolicy {
    pub policy_version: u32,
    pub headless_capable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_reason: Option<String>,
}

fn headless_opt_in(requested: bool) -> HeadlessPolicy {
    HeadlessPolicy {
        policy_version: HEADLESS_POLICY_VERSION,
        headless_capable: requested,
        denied_reason: (!requested).then(|| "headless_not_enabled".to_owned()),
    }
}

/// Evaluate Node eligibility for the identity fields carried by a Registry contribution.
pub fn evaluate_headless_policy(
    requested_headless: bool,
    canonical_harness: Option<&str>,
    codec_id: Option<&str>,
    tags: &BTreeMap<String, serde_json::Value>,
) -> HeadlessPolicy {
    let reason = [("harness", canonical_harness), ("codec", codec_id)]
        .into_iter()
        .filter_map(|(field, value)| value.map(|value| (field, value)))
        .find(|(_, value)| is_headless_prohibited_harness(value))
        .map(|(field, value)| {
            format!(
                "headless_prohibited_{field}:{}",
                canonicalize_harness(value)
            )
        })
        .or_else(|| {
            prohibited_tag(tags)
                .map(|(key, signal)| format!("headless_prohibited_tag:{key}={signal}"))
        });
    match reason {
        Some(reason) => HeadlessPolicy {
            policy_version: HEADLESS_POLICY_VERSION,
            headless_capable: false,
            denied_reason: Some(reason),
        },
        None => headless_opt_in(requested_headless),
    }
}

/// Evaluate Node eligibility across the composed record and each active contribution.
pub fn evaluate_record_headless_policy(
    requested_headless: bool,
    canonical_harness: Option<&str>,
    codec_id: Option<&str>,
    tags: &BTreeMap<String, serde_json::Value>,
    registrations: &[RegistrationEntry],
) -> HeadlessPolicy {
    let top = evaluate_headless_policy(true, canonical_harness, codec_id, tags);
    if !top.headless_capable {
        return top;
    }
    for entry in registrations
        .iter()
        .filter(|entry| entry.state == AgentState::Up)
    {
        let policy = evaluate_headless_policy(true, None, entry.codec_id.as_deref(), &entry.tags);
        if !policy.headless_capable {
            return policy;
        }
    }
    headless_opt_in(requested_headless)
}

/// Default membus namespace used by [`crate::AgentRegistryV2`].
pub const DEFAULT_NAMESPACE: &str = "agent-registry";

/// Maximum UTF-8 byte length of an agent identifier.
pub const MAX_ID_BYTES: usize = 384;

/// Maximum UTF-8 byte length of a contribution `registration_id`.
pub const MAX_REGISTRATION_ID_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a socket descriptor.
pub const MAX_SOCKET_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a codec identifier.
pub const MAX_CODEC_ID_BYTES: usize = 4096;

/// Maximum serialized UTF-8 byte length of an agent's tag map.
pub const MAX_TAGS_BYTES: usize = 65536;

/// Maximum individual tag key length in bytes.
pub const MAX_TAG_KEY_BYTES: usize = 256;

/// Maximum distinct registration contributions per agent record.
pub const MAX_REGISTRATIONS_PER_AGENT: usize = 64;

/// Maximum page size for paginated secondary-index queries.
pub const MAX_PAGE_LIMIT: usize = 256;

/// Default page size when caller passes 0 or omits a limit.
pub const DEFAULT_PAGE_LIMIT: usize = 64;

/// Exact OS process identity resistant to PID reuse via kernel creation timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub creation_filetime: u64,
}

impl ProcessIdentity {
    pub const fn new(pid: u32, creation_filetime: u64) -> Self {
        Self {
            pid,
            creation_filetime,
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.pid == 0 {
            return Err(RegistryError::ProcessUnknown(
                "pid must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Aggregate lifecycle state of a registered agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Up,
    Pending,
    Down,
}

impl AgentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Pending => "pending",
            Self::Down => "down",
        }
    }
}

/// Role of a registration contribution on an agent record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationKind {
    Host,
    Launcher,
}

impl RegistrationKind {
    pub const fn default_registration_id(self) -> &'static str {
        match self {
            Self::Host => "caller",
            Self::Launcher => "launcher",
        }
    }
}

/// Evidence basis for a `Down` transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownBasis {
    CallerReported,
    KernelWaitExactIdentity,
    KernelCreationTimeMismatch,
    KernelProcessAbsent,
    /// The fenced session lease bound to the record expired, was released, or was superseded.
    LeaseLapsed,
}

impl DownBasis {
    pub const fn is_kernel_proof(self) -> bool {
        matches!(
            self,
            Self::KernelWaitExactIdentity
                | Self::KernelCreationTimeMismatch
                | Self::KernelProcessAbsent
        )
    }
}

/// Lifecycle event kind recorded on the latest mutation of an [`AgentRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    AgentUp,
    LauncherPending,
    RegistrationDown,
    KernelDown,
}

/// Individual host or launcher contribution belonging to an [`AgentRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationEntry {
    pub registration_id: String,
    pub kind: RegistrationKind,
    pub state: AgentState,
    pub process: ProcessIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec_id: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_basis: Option<DownBasis>,
    /// Accepted submission and its follow-up task, retained on a down contribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_continuation: Option<ComputeContinuation>,
    /// Token-free reference to the original admission's retained custody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_exit_custody: Option<CallerExitCustody>,
}

/// Primary persisted agent lifecycle record stored at `agent/<hex_id>` in `CF_KV`.
///
/// A record whose post-0.2.0 fields all hold their defaults serializes in the 0.2.0 wire
/// edition, so readers that refuse unknown fields keep decoding it; any other record
/// serializes every field it uses together with its headless policy fields.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub protocol: String,
    pub id: String,
    pub generation: u64,
    pub revision: u64,
    pub state: AgentState,
    pub process: ProcessIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec_id: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, serde_json::Value>,
    pub registrations: Vec<RegistrationEntry>,
    pub last_event: EventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_basis: Option<DownBasis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_harness: Option<String>,
    #[serde(default)]
    pub headless_capable: bool,
    #[serde(default = "default_headless_policy_version")]
    pub headless_policy_version: u32,
}

/// Field-for-field serialized form of [`AgentRecord`]; only the headless policy pair is optional.
#[derive(Serialize)]
struct AgentRecordWire<'a> {
    protocol: &'a str,
    id: &'a str,
    generation: u64,
    revision: u64,
    state: AgentState,
    process: ProcessIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    codec_id: Option<&'a str>,
    tags: &'a BTreeMap<String, serde_json::Value>,
    registrations: &'a [RegistrationEntry],
    last_event: EventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    down_basis: Option<DownBasis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_resource: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    canonical_harness: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headless_capable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headless_policy_version: Option<u32>,
}

impl Serialize for AgentRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            protocol,
            id,
            generation,
            revision,
            state,
            process,
            socket,
            codec_id,
            tags,
            registrations,
            last_event,
            down_basis,
            lease_resource,
            lease_generation,
            logical_id,
            canonical_harness,
            headless_capable,
            headless_policy_version,
        } = self;
        let full_edition = !self.holds_0_2_0_defaults();
        AgentRecordWire {
            protocol,
            id,
            generation: *generation,
            revision: *revision,
            state: *state,
            process: *process,
            socket: socket.as_deref(),
            codec_id: codec_id.as_deref(),
            tags,
            registrations,
            last_event: *last_event,
            down_basis: *down_basis,
            lease_resource: lease_resource.as_deref(),
            lease_generation: *lease_generation,
            logical_id: logical_id.as_deref(),
            canonical_harness: canonical_harness.as_deref(),
            headless_capable: full_edition.then_some(*headless_capable),
            headless_policy_version: full_edition.then_some(*headless_policy_version),
        }
        .serialize(serializer)
    }
}

impl AgentRecord {
    /// Whether every field introduced after the 0.2.0 wire edition holds its default value:
    /// no headless opt-in at the current policy version, no logical identity or harness,
    /// no compute references and no lease-lapsed down basis.
    fn holds_0_2_0_defaults(&self) -> bool {
        let lapsed = Some(DownBasis::LeaseLapsed);
        !self.headless_capable
            && self.headless_policy_version == HEADLESS_POLICY_VERSION
            && self.logical_id.is_none()
            && self.canonical_harness.is_none()
            && self.down_basis != lapsed
            && self.registrations.iter().all(|entry| {
                let RegistrationEntry {
                    registration_id: _,
                    kind: _,
                    state: _,
                    process: _,
                    socket: _,
                    codec_id: _,
                    tags: _,
                    down_basis,
                    compute_continuation,
                    caller_exit_custody,
                } = entry;
                *down_basis != lapsed
                    && compute_continuation.is_none()
                    && caller_exit_custody.is_none()
            })
    }

    /// Compute the aggregate lifecycle state from all contributions:
    /// any `Up` `Host` -> `Up`; else any `Up` `Launcher` -> `Pending`; else `Down`.
    pub fn compute_state(registrations: &[RegistrationEntry]) -> AgentState {
        if registrations
            .iter()
            .any(|r| r.state == AgentState::Up && r.kind == RegistrationKind::Host)
        {
            AgentState::Up
        } else if registrations
            .iter()
            .any(|r| r.state == AgentState::Up && r.kind == RegistrationKind::Launcher)
        {
            AgentState::Pending
        } else {
            AgentState::Down
        }
    }

    /// Recompute merged active tags deterministically from live contributions
    /// (launcher tags first, then host tags, so live host tags override launcher tags).
    /// When no contribution is live, fall back to all contributions to preserve historical tags.
    pub fn merged_tags(registrations: &[RegistrationEntry]) -> BTreeMap<String, serde_json::Value> {
        let has_live = registrations.iter().any(|r| r.state == AgentState::Up);
        let mut merged = BTreeMap::new();
        for kind in [RegistrationKind::Launcher, RegistrationKind::Host] {
            for entry in registrations
                .iter()
                .filter(|r| r.kind == kind && (!has_live || r.state == AgentState::Up))
            {
                for (k, v) in &entry.tags {
                    merged.insert(k.clone(), v.clone());
                }
            }
        }
        merged
    }

    /// Validate persisted invariants on load or before commit.
    pub fn validate(&self, expected_id: &str) -> Result<(), RegistryError> {
        if self.protocol != PROTOCOL_VERSION {
            return Err(RegistryError::Corrupt(format!(
                "unsupported protocol '{}'",
                self.protocol
            )));
        }
        if self.id != expected_id || self.revision == 0 || self.generation == 0 {
            return Err(RegistryError::Corrupt(
                "invalid agent record identity or counters".to_owned(),
            ));
        }
        if self.registrations.is_empty() || self.registrations.len() > MAX_REGISTRATIONS_PER_AGENT {
            return Err(RegistryError::Corrupt(
                "invalid registration entry count".to_owned(),
            ));
        }
        let mut registration_ids = BTreeSet::new();
        for entry in &self.registrations {
            // Writers address a contribution by its registration ID, so a duplicate would
            // leave a second entry that unregister can never reach.
            if validate_registration_id(&entry.registration_id).is_err()
                || !registration_ids.insert(entry.registration_id.as_str())
            {
                return Err(RegistryError::Corrupt(
                    "invalid or duplicate registration_id".to_owned(),
                ));
            }
            validate_compute_references(
                entry.compute_continuation.as_ref(),
                entry.caller_exit_custody.as_ref(),
            )
            .map_err(|field| {
                RegistryError::Corrupt(format!("invalid compute reference: {field}"))
            })?;
        }
        // The `by_state` index and every state listing trust the aggregate state.
        if self.state != Self::compute_state(&self.registrations) {
            return Err(RegistryError::Corrupt(format!(
                "aggregate state '{}' disagrees with its registrations",
                self.state.as_str()
            )));
        }
        // Every merged tag must fit within the `by_tag` indexed bounds so pages never claim
        // complete coverage while silently omitting an unindexed legacy row.
        validate_tags(&self.tags)
            .map_err(|e| RegistryError::Corrupt(format!("invalid agent tags: {e}")))?;
        if self.headless_capable {
            if self.headless_policy_version != HEADLESS_POLICY_VERSION {
                return Err(RegistryError::Corrupt(format!(
                    "unsupported headless policy version {}",
                    self.headless_policy_version
                )));
            }
            let policy = evaluate_record_headless_policy(
                true,
                self.canonical_harness.as_deref(),
                self.codec_id.as_deref(),
                &self.tags,
                &self.registrations,
            );
            if !policy.headless_capable {
                return Err(RegistryError::Corrupt(format!(
                    "agent record violates fail-closed headless policy: {}",
                    policy
                        .denied_reason
                        .unwrap_or_else(|| "headless_prohibited".to_owned())
                )));
            }
        }
        Ok(())
    }

    /// Compact summary embedded directly in secondary ordered index entries.
    pub fn summary(&self) -> AgentSummary {
        AgentSummary {
            id: self.id.clone(),
            state: self.state,
            generation: self.generation,
            revision: self.revision,
            process: self.process,
            socket: self.socket.clone(),
            lease_resource: self.lease_resource.clone(),
            lease_generation: self.lease_generation,
            logical_id: self.logical_id.clone(),
            canonical_harness: self.canonical_harness.clone(),
            headless_capable: self.headless_capable,
            headless_policy_version: self.headless_policy_version,
        }
    }
}

/// Compact summary embedded in `idx_ord` postings for fast lightweight scans.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    pub id: String,
    pub state: AgentState,
    pub generation: u64,
    pub revision: u64,
    pub process: ProcessIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_harness: Option<String>,
    #[serde(default)]
    pub headless_capable: bool,
    #[serde(default = "default_headless_policy_version")]
    pub headless_policy_version: u32,
}

/// An [`AgentRecord`] paired with its underlying membus v2 `CF_KV` version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedAgent {
    pub kv_version: u64,
    pub record: AgentRecord,
}

/// Aggregate counts per [`AgentState`] computed over `idx_ord("by_state")` in a single MVCC snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCounts {
    pub up: usize,
    pub pending: usize,
    pub down: usize,
    pub total: usize,
    pub snapshot_seq: u64,
}

/// Request payload for registering a host or launcher contribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterRequest {
    pub id: String,
    pub process: ProcessIdentity,
    pub registration_id: Option<String>,
    pub socket: Option<String>,
    pub codec_id: Option<String>,
    pub tags: BTreeMap<String, serde_json::Value>,
    /// Optional accepted compute submission. Omission preserves the value on a refresh
    /// with the same registration ID, role and exact process identity.
    pub compute_continuation: Option<ComputeContinuation>,
    /// Optional original custody reference. A refresh preserves it under the same rules
    /// as the continuation. When both are present, their job keys must match.
    pub caller_exit_custody: Option<CallerExitCustody>,
    /// Optional logical agent identity decoupled from transport/process incarnation.
    pub logical_id: Option<String>,
    /// Optional raw or canonical harness name (normalized and checked against headless policy).
    pub canonical_harness: Option<String>,
    /// Explicit opt-in for headless execution eligibility (defaults to `false`; prohibited harnesses always fail closed).
    pub headless_capable: bool,
    /// Optional optimistic CAS precondition on the agent's `CF_KV` version.
    pub expected_kv_version: Option<u64>,
    /// Optional domain revision precondition.
    pub expected_revision: Option<u64>,
}

impl RegisterRequest {
    pub fn new(id: impl Into<String>, process: ProcessIdentity) -> Self {
        Self {
            id: id.into(),
            process,
            registration_id: None,
            socket: None,
            codec_id: None,
            tags: BTreeMap::new(),
            compute_continuation: None,
            caller_exit_custody: None,
            logical_id: None,
            canonical_harness: None,
            headless_capable: false,
            expected_kv_version: None,
            expected_revision: None,
        }
    }
}

/// Request payload for explicitly unregistering one host or launcher contribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnregisterRequest {
    pub id: String,
    pub process: ProcessIdentity,
    pub registration_id: Option<String>,
    pub expected_kv_version: Option<u64>,
    pub expected_revision: Option<u64>,
}

impl UnregisterRequest {
    pub fn new(id: impl Into<String>, process: ProcessIdentity) -> Self {
        Self {
            id: id.into(),
            process,
            registration_id: None,
            expected_kv_version: None,
            expected_revision: None,
        }
    }
}

/// Live push notification decoded from a `membus` v2 `SignalBroker` stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentChangeEvent {
    pub seq: u64,
    pub epoch: u64,
    pub agent_id: String,
    pub kv_version: u64,
    pub kind: SignalKind,
    pub record_hint: Option<AgentRecord>,
}

/// Full point-in-time state captured during a [`RegistryError::Gap`] resync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResyncSnapshot {
    pub epoch: u64,
    pub snapshot_seq: u64,
    pub agents: Vec<VersionedAgent>,
}

/// Validate an agent identifier.
pub fn validate_id(id: &str) -> Result<(), RegistryError> {
    if id.is_empty() || id.len() > MAX_ID_BYTES || id.as_bytes().contains(&0) {
        return Err(RegistryError::InvalidArgument(format!(
            "agent id must be 1..={MAX_ID_BYTES} UTF-8 bytes without NUL"
        )));
    }
    Ok(())
}

/// Validate a contribution registration identifier.
pub fn validate_registration_id(reg_id: &str) -> Result<(), RegistryError> {
    if reg_id.is_empty() || reg_id.len() > MAX_REGISTRATION_ID_BYTES || reg_id.as_bytes().contains(&0)
    {
        return Err(RegistryError::InvalidArgument(format!(
            "registration_id must be 1..={MAX_REGISTRATION_ID_BYTES} UTF-8 bytes without NUL"
        )));
    }
    Ok(())
}

/// Validate optional socket and codec fields.
pub fn validate_optional_fields(
    socket: Option<&str>,
    codec_id: Option<&str>,
) -> Result<(), RegistryError> {
    if let Some(s) = socket {
        if s.is_empty() || s.len() > MAX_SOCKET_BYTES || s.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(format!(
                "socket must be 1..={MAX_SOCKET_BYTES} UTF-8 bytes without NUL"
            )));
        }
    }
    if let Some(c) = codec_id {
        if c.is_empty() || c.len() > MAX_CODEC_ID_BYTES || c.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(format!(
                "codec_id must be 1..={MAX_CODEC_ID_BYTES} UTF-8 bytes without NUL"
            )));
        }
    }
    Ok(())
}

/// Validate optional `logical_id` and `canonical_harness` fields.
pub fn validate_identity_policy_fields(
    logical_id: Option<&str>,
    canonical_harness: Option<&str>,
) -> Result<(), RegistryError> {
    if let Some(lid) = logical_id {
        if lid.is_empty() || lid.len() > MAX_ID_BYTES || lid.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(format!(
                "logical_id must be 1..={MAX_ID_BYTES} UTF-8 bytes without NUL"
            )));
        }
    }
    if let Some(h) = canonical_harness {
        let canon = canonicalize_harness(h);
        if canon.is_empty() || canon.len() > MAX_HARNESS_BYTES || h.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(format!(
                "canonical_harness must canonicalize to 1..={MAX_HARNESS_BYTES} UTF-8 bytes without NUL"
            )));
        }
    }
    Ok(())
}

/// Validate tag map size, individual key bounds, and canonical indexed value bounds.
pub fn validate_tags(tags: &BTreeMap<String, serde_json::Value>) -> Result<(), RegistryError> {
    let encoded = serde_json::to_vec(tags)
        .map_err(|e| RegistryError::InvalidArgument(format!("invalid tags: {e}")))?;
    if encoded.len() > MAX_TAGS_BYTES {
        return Err(RegistryError::Capacity(format!(
            "tags payload {} bytes exceeds {MAX_TAGS_BYTES}",
            encoded.len()
        )));
    }
    if tags.len() > MAX_TAG_INDEX_ENTRIES {
        return Err(RegistryError::Capacity(format!(
            "tag entry count {} exceeds {MAX_TAG_INDEX_ENTRIES}",
            tags.len()
        )));
    }
    for (k, v) in tags {
        if k.is_empty() || k.len() > MAX_TAG_KEY_BYTES || k.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(format!(
                "tag key must be 1..={MAX_TAG_KEY_BYTES} UTF-8 bytes without NUL"
            )));
        }
        let canonical = canonical_tag_value(v);
        if canonical.len() > MAX_TAG_VAL_BYTES {
            return Err(RegistryError::Capacity(format!(
                "tag '{k}' value {} bytes exceeds indexed limit {MAX_TAG_VAL_BYTES}",
                canonical.len()
            )));
        }
    }
    Ok(())
}
