//! Typed domain models, validation rules, and secondary-index key encoders for `membus-agent-registry`.

use std::collections::{BTreeMap, BTreeSet};

use membus::index::encode_order_preserving;
use membus::{IndexMutations, MembusError, OrderedIndexEntry, SignalKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol version recorded in persisted [`AgentRecord`] values.
pub const PROTOCOL_VERSION: &str = "membus.agent-registry/2";

/// Version of the fail-closed headless eligibility policy enforced on [`AgentRecord`].
pub const HEADLESS_POLICY_VERSION: u32 = 1;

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

/// Tag keys inspected (case-insensitively) when enforcing fail-closed headless prohibition.
const HARNESS_POLICY_TAG_KEYS: [&str; 11] = [
    "harness",
    "canonical_harness",
    "backend",
    "provider",
    "runtime",
    "agent_family",
    "cli",
    "model",
    "agent",
    "wrapper",
    "command",
];

/// Versioned result of evaluating fail-closed headless eligibility for an agent record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadlessPolicy {
    pub policy_version: u32,
    pub headless_capable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_reason: Option<String>,
}

/// Canonicalize a raw harness / CLI / backend string for policy evaluation.
///
/// Strips directory prefixes (`/` and `\`), trims whitespace, lowercases ASCII,
/// removes common executable suffixes (`.exe`, `.cmd`, `.bat`, `.ps1`, `.sh`),
/// and normalizes `_` and whitespace to `-`.
pub fn canonicalize_harness(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    let stripped = [".exe", ".cmd", ".bat", ".ps1", ".sh"]
        .iter()
        .find_map(|ext| base.strip_suffix(ext))
        .unwrap_or(&base);
    let mut out = String::with_capacity(stripped.len());
    let mut prev_dash = false;
    for ch in stripped.chars() {
        let mapped = if ch == '_' || ch.is_whitespace() {
            '-'
        } else {
            ch
        };
        if mapped == '-' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(mapped);
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    // Preserve prohibition signal if a parent path component named a prohibited harness
    // (e.g., `/opt/geminicli/run.sh` -> never erase into benign `"run"`).
    if is_headless_prohibited_harness(raw) && !is_headless_prohibited_harness(&out) {
        let full_compact: String = raw
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        if full_compact.contains("antigravity") {
            return "antigravity".to_owned();
        }
        if full_compact.contains("gemini") {
            return "gemini".to_owned();
        }
        return "agy".to_owned();
    }
    out
}

/// Returns `true` when `raw` names a harness/provider prohibited from headless execution.
pub fn is_headless_prohibited_harness(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let full_compact: String = lower.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if full_compact.contains("gemini") || full_compact.contains("antigravity") {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|seg| !seg.is_empty())
        .any(|seg| seg == "agy" || seg.contains("gemini") || seg.contains("antigravity"))
}

/// Evaluate the versioned fail-closed [`HeadlessPolicy`] across harness, codec, and tags.
///
/// Any prohibited harness token in `canonical_harness`, `codec_id`, or harness-related
/// tag values (matched case-insensitively) unconditionally forces `headless_capable = false`.
pub fn evaluate_headless_policy(
    requested_headless: bool,
    canonical_harness: Option<&str>,
    codec_id: Option<&str>,
    tags: &BTreeMap<String, serde_json::Value>,
) -> HeadlessPolicy {
    if let Some(h) = canonical_harness {
        if is_headless_prohibited_harness(h) {
            return HeadlessPolicy {
                policy_version: HEADLESS_POLICY_VERSION,
                headless_capable: false,
                denied_reason: Some(format!("headless_prohibited_harness:{h}")),
            };
        }
    }
    if let Some(c) = codec_id {
        if is_headless_prohibited_harness(c) {
            return HeadlessPolicy {
                policy_version: HEADLESS_POLICY_VERSION,
                headless_capable: false,
                denied_reason: Some(format!("headless_prohibited_codec:{c}")),
            };
        }
    }
    for (k, val) in tags {
        let low_k = k.to_ascii_lowercase();
        if HARNESS_POLICY_TAG_KEYS.contains(&low_k.as_str()) {
            let s = canonical_tag_value(val);
            if is_headless_prohibited_harness(&s) {
                return HeadlessPolicy {
                    policy_version: HEADLESS_POLICY_VERSION,
                    headless_capable: false,
                    denied_reason: Some(format!("headless_prohibited_tag:{k}={s}")),
                };
            }
        }
    }
    HeadlessPolicy {
        policy_version: HEADLESS_POLICY_VERSION,
        headless_capable: requested_headless,
        denied_reason: None,
    }
}

/// Evaluate [`HeadlessPolicy`] across top-level fields AND every active registration entry,
/// preventing multi-registration shadowing of a prohibited harness or codec.
pub fn evaluate_record_headless_policy(
    requested_headless: bool,
    canonical_harness: Option<&str>,
    codec_id: Option<&str>,
    tags: &BTreeMap<String, serde_json::Value>,
    registrations: &[RegistrationEntry],
) -> HeadlessPolicy {
    let top = evaluate_headless_policy(requested_headless, canonical_harness, codec_id, tags);
    if top.denied_reason.is_some() {
        return top;
    }
    for entry in registrations.iter().filter(|r| r.state == AgentState::Up) {
        let entry_policy = evaluate_headless_policy(
            requested_headless,
            None,
            entry.codec_id.as_deref(),
            &entry.tags,
        );
        if entry_policy.denied_reason.is_some() {
            return entry_policy;
        }
    }
    top
}

/// Default membus namespace used by [`crate::AgentRegistryV2`].
pub const DEFAULT_NAMESPACE: &str = "agent-registry";

/// Ordered secondary index for O(log N) lookup by `(pid_be, creation_be, id)`.
pub const IDX_BY_PID: &str = "by_pid";

/// Ordered secondary index for O(log N) listing and counting by `(state, id)`.
pub const IDX_BY_STATE: &str = "by_state";

/// Ordered secondary index for O(log N) queries by `(tag_key, tag_value, id)`.
pub const IDX_BY_TAG: &str = "by_tag";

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

/// Maximum indexed tag entries per agent record (bounds `IndexMutations` postings).
pub const MAX_TAG_INDEX_ENTRIES: usize = 64;

/// Maximum individual tag key length in bytes.
pub const MAX_TAG_KEY_BYTES: usize = 256;

/// Maximum canonicalized tag value length in bytes when indexed in `by_tag`.
pub const MAX_TAG_VAL_BYTES: usize = 512;

/// Maximum distinct registration contributions per agent record.
pub const MAX_REGISTRATIONS_PER_AGENT: usize = 64;

/// Maximum page size for paginated secondary-index queries.
pub const MAX_PAGE_LIMIT: usize = 256;

/// Default page size when caller passes 0 or omits a limit.
pub const DEFAULT_PAGE_LIMIT: usize = 64;

/// Prefix for primary agent KV keys (`agent/<hex-id>`).
pub const AGENT_KEY_PREFIX: &[u8] = b"agent/";

/// Prefix for monotonic lease-generation fence keys (`lease_fence/<hex-resource>`).
pub const LEASE_FENCE_KEY_PREFIX: &[u8] = b"lease_fence/";

/// Unified error type returned by `membus-agent-registry` operations.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("agent or registration not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("process unknown or inaccessible: {0}")]
    ProcessUnknown(String),

    #[error("capacity exceeded: {0}")]
    Capacity(String),

    #[error("subscription gap: earliest available seq {earliest_available_seq}, epoch {current_epoch}")]
    Gap {
        earliest_available_seq: u64,
        current_epoch: u64,
    },

    #[error("lease '{resource}' held by '{holder}' (generation {generation}, expires {expires_at_ms})")]
    LeaseHeld {
        resource: String,
        holder: String,
        generation: u64,
        expires_at_ms: u64,
    },

    #[error("lease fence publication failed ({fence}); grant release failed ({release})")]
    LeaseFenceCleanup {
        fence: Box<RegistryError>,
        release: Box<RegistryError>,
    },

    #[error("corrupt stored record: {0}")]
    Corrupt(String),

    #[error("membus error: {0}")]
    Membus(#[from] MembusError),
}

impl RegistryError {
    /// Map a [`MembusError`] into the most specific [`RegistryError`] variant.
    pub fn from_membus(err: MembusError) -> Self {
        match err {
            MembusError::Conflict { .. } | MembusError::TxConflict(_) => {
                Self::Conflict(err.to_string())
            }
            MembusError::Gap {
                earliest_available_seq,
                current_epoch,
            } => Self::Gap {
                earliest_available_seq,
                current_epoch,
            },
            MembusError::LeaseHeld {
                resource,
                holder,
                generation,
                expires_at_ms,
            } => Self::LeaseHeld {
                resource,
                holder,
                generation,
                expires_at_ms,
            },
            MembusError::NotFound(msg) => Self::NotFound(msg),
            MembusError::InvalidArgument(msg) => Self::InvalidArgument(msg),
            MembusError::Corruption(msg) => Self::Corrupt(msg),
            other => Self::Membus(other),
        }
    }
}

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
}

/// Primary persisted agent lifecycle record stored at `agent/<hex_id>` in `CF_KV`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

impl AgentRecord {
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

    /// Recompute merged active tags deterministically from all contributions
    /// (launcher tags first, then host tags, so live host tags override launcher tags).
    pub fn merged_tags(registrations: &[RegistrationEntry]) -> BTreeMap<String, serde_json::Value> {
        let mut merged = BTreeMap::new();
        for kind in [RegistrationKind::Launcher, RegistrationKind::Host] {
            for entry in registrations.iter().filter(|r| r.kind == kind) {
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
        if self.headless_capable {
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

/// Paginated agent query result pinned to a consistent MVCC snapshot sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPage {
    pub items: Vec<VersionedAgent>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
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

/// Validate tag map size and individual key bounds.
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
    for k in tags.keys() {
        if k.is_empty() || k.len() > MAX_TAG_KEY_BYTES || k.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(format!(
                "tag key must be 1..={MAX_TAG_KEY_BYTES} UTF-8 bytes without NUL"
            )));
        }
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, RegistryError> {
    if !hex.len().is_multiple_of(2) {
        return Err(RegistryError::Corrupt("odd-length hex key".to_owned()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(chunk[0])?;
        let lo = from_hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, RegistryError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(RegistryError::Corrupt("invalid hex byte in key".to_owned())),
    }
}

/// Encode primary `CF_KV` key `agent/<hex_id>` for an agent.
pub fn agent_key(id: &str) -> Result<Vec<u8>, RegistryError> {
    validate_id(id)?;
    let mut out = Vec::with_capacity(AGENT_KEY_PREFIX.len() + id.len() * 2);
    out.extend_from_slice(AGENT_KEY_PREFIX);
    out.extend_from_slice(hex_encode(id.as_bytes()).as_bytes());
    Ok(out)
}

/// Decode a primary `CF_KV` key `agent/<hex_id>` back into the UTF-8 agent identifier.
pub fn decode_agent_id(key: &[u8]) -> Result<String, RegistryError> {
    let hex_part = key
        .strip_prefix(AGENT_KEY_PREFIX)
        .ok_or_else(|| RegistryError::Corrupt("key missing agent/ prefix".to_owned()))?;
    let hex_str = std::str::from_utf8(hex_part)
        .map_err(|_| RegistryError::Corrupt("non-utf8 hex agent key".to_owned()))?;
    let raw = hex_decode(hex_str)?;
    String::from_utf8(raw).map_err(|_| RegistryError::Corrupt("non-utf8 agent id".to_owned()))
}

/// Encode monotonic lease-generation fence key `lease_fence/<hex_resource>` stored in `CF_KV`.
pub fn lease_fence_key(resource: &str) -> Result<Vec<u8>, RegistryError> {
    if resource.is_empty() || resource.len() > MAX_ID_BYTES || resource.as_bytes().contains(&0) {
        return Err(RegistryError::InvalidArgument(
            "lease resource must be non-empty UTF-8 without NUL".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(LEASE_FENCE_KEY_PREFIX.len() + resource.len() * 2);
    out.extend_from_slice(LEASE_FENCE_KEY_PREFIX);
    out.extend_from_slice(hex_encode(resource.as_bytes()).as_bytes());
    Ok(out)
}

/// Encode `idx_ord("by_pid")` sort key: `(pid_be: 4B, creation_be: 8B, id_bytes)`.
pub fn encode_pid_sort_key(pid: u32, creation_filetime: u64, id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + id.len());
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(&creation_filetime.to_be_bytes());
    out.extend_from_slice(id.as_bytes());
    out
}

/// Encode `idx_ord("by_pid")` prefix filter for a PID with optional exact `creation_filetime`.
pub fn encode_pid_prefix(pid: u32, creation_filetime: Option<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&pid.to_be_bytes());
    if let Some(created) = creation_filetime {
        out.extend_from_slice(&created.to_be_bytes());
    }
    out
}

/// Encode `idx_ord("by_state")` sort key: `state_ascii + 0x1F + id_bytes`.
pub fn encode_state_sort_key(state: AgentState, id: &str) -> Vec<u8> {
    let s = state.as_str().as_bytes();
    let mut out = Vec::with_capacity(s.len() + 1 + id.len());
    out.extend_from_slice(s);
    out.push(0x1F);
    out.extend_from_slice(id.as_bytes());
    out
}

/// Encode `idx_ord("by_state")` prefix filter for one [`AgentState`].
pub fn encode_state_prefix(state: AgentState) -> Vec<u8> {
    let s = state.as_str().as_bytes();
    let mut out = Vec::with_capacity(s.len() + 1);
    out.extend_from_slice(s);
    out.push(0x1F);
    out
}

/// Canonical string form of a JSON tag value for deterministic `by_tag` indexing.
pub fn canonical_tag_value(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Encode `idx_ord("by_tag")` sort key using order-preserving escaping:
/// `esc(tag_key) || esc(tag_value) || id_bytes`.
pub fn encode_tag_sort_key(tag_key: &str, tag_value: &str, id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag_key.len() + tag_value.len() + id.len() + 8);
    encode_order_preserving(tag_key.as_bytes(), &mut out);
    encode_order_preserving(tag_value.as_bytes(), &mut out);
    out.extend_from_slice(id.as_bytes());
    out
}

/// Encode `idx_ord("by_tag")` prefix filter for `tag_key` and optional exact `tag_value`.
pub fn encode_tag_prefix(tag_key: &str, tag_value: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag_key.len() + tag_value.map_or(0, str::len) + 8);
    encode_order_preserving(tag_key.as_bytes(), &mut out);
    if let Some(v) = tag_value {
        encode_order_preserving(v.as_bytes(), &mut out);
    }
    out
}

/// Build the complete declarative secondary `IndexMutations` emitted atomically alongside `agent/<hex_id>`.
pub fn build_index_mutations(record: &AgentRecord) -> Result<IndexMutations, RegistryError> {
    let summary_bytes = serde_json::to_vec(&record.summary())
        .map_err(|e| RegistryError::Corrupt(format!("summary encode: {e}")))?;

    let mut ordered = Vec::with_capacity(2 + record.tags.len() + record.registrations.len());

    // 1. `by_state`: exactly one entry per agent record for O(log N) list & counts.
    ordered.push(OrderedIndexEntry {
        index_id: IDX_BY_STATE.to_owned(),
        sort_key: encode_state_sort_key(record.state, &record.id),
        summary: summary_bytes.clone(),
    });

    // 2. `by_pid`: primary process identity + every distinct active contribution process identity.
    let mut pids = BTreeSet::new();
    pids.insert(record.process);
    for reg in &record.registrations {
        if reg.state == AgentState::Up {
            pids.insert(reg.process);
        }
    }
    for proc_id in pids {
        ordered.push(OrderedIndexEntry {
            index_id: IDX_BY_PID.to_owned(),
            sort_key: encode_pid_sort_key(proc_id.pid, proc_id.creation_filetime, &record.id),
            summary: summary_bytes.clone(),
        });
    }

    // 3. `by_tag`: one entry per merged tag key/value (bounded by MAX_TAG_INDEX_ENTRIES).
    for (k, v) in record.tags.iter().take(MAX_TAG_INDEX_ENTRIES) {
        let val = canonical_tag_value(v);
        if val.len() <= MAX_TAG_VAL_BYTES {
            ordered.push(OrderedIndexEntry {
                index_id: IDX_BY_TAG.to_owned(),
                sort_key: encode_tag_sort_key(k, &val, &record.id),
                summary: summary_bytes.clone(),
            });
        }
    }

    Ok(IndexMutations {
        ordered,
        edges: Vec::new(),
    })
}
