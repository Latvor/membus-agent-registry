//! Thin typed agent lifecycle registry and event-driven OS process watcher over `membus` v2.
//!
//! # Architecture
//! - [`AgentRegistryV2`]: Thin typed async client storing [`AgentRecord`] at `agent/<hex_id>`
//!   via atomic `commit_indexed_tx` with `VersionGuard` CAS and declarative secondary indexes:
//!   - `idx_ord("by_pid")`: `(pid_be, creation_be, id)` for O(log N) process lookups
//!   - `idx_ord("by_state")`: `(state, id)` for O(log N) listings & counts
//!   - `idx_ord("by_tag")`: `(tag_key, tag_value, id)` for O(log N) tag queries
//! - [`AgentSnapshot`]: Server-pinned MVCC snapshot reads with zero client-side RAM cache.
//! - [`AgentSubscription`]: Live push notifications via `SignalBroker::subscribe_each_change`
//!   with explicit [`RegistryError::Gap`] snapshot resync.
//! - Native `LeaseManager` fencing (`CF_LEASE` + `CF_KV` monotonic lease-generation fence,
//!   token-free [`membus::LeaseInfo`] on inspect).
//! - [`ProcessWatcher`]: Event-driven Win32 kernel process watcher (`OpenProcess` +
//!   `GetProcessTimes` anti-PID-reuse + blocking `WaitForMultipleObjects` — zero polling,
//!   zero leaked handles) publishing `kernel-down` via `commit_indexed_tx`.
//! - [`roster`] health ([`AgentRegistryV2::roster_health`]): active/idle/stale/down counts, p95
//!   heartbeat lag derived from fenced session lease expiry, orphan session detection, and
//!   CAS-guarded stale eviction ([`AgentRegistryV2::evict_stale`], `DownBasis::LeaseLapsed`).
//! - [`locality`]: per-agent context locality ([`AgentLocality`]: home neighborhood, recent
//!   witnessed [`BridgeHop`]s, `locality_ratio`, active [`ZoneOfInfluence`]) and paginated
//!   Zone-of-Influence collision advisories ([`AgentRegistryV2::collision_advisories`]).
//! - [`cli`]: Command-line client behind the thin `membus-agent-registry` binary entry point.

pub mod cli;
pub mod locality;
pub mod platform;
pub mod registry;
pub mod roster;
pub mod types;
pub mod watcher;

pub use membus::{Ack, Client, Endpoint, ExpectedVersion, LeaseGrant, LeaseGuard, LeaseInfo, SignalKind};
pub use platform::{
    current_process_identity, enable_child_subreaper, inspect_live_pid, is_zombie_or_dead_state,
    native_handle_count, parse_proc_stat_fields, probe_process, OpenProcessError, ProcessHandle,
    ProcessProbe,
};
pub use locality::MAX_CELL_POSTINGS;
pub use registry::{AgentRegistryV2, AgentSnapshot, AgentSubscription};
pub use roster::{
    classify_roster_entry, is_session_resource, nearest_rank_percentile, now_unix_ms,
    project_roster, OrphanSession, RosterEviction, RosterHealth, RosterPolicy, RosterStatus,
    HEARTBEAT_LAG_PERCENTILE,
};
pub use types::{
    agent_key, build_index_mutations, canonicalize_harness, decode_agent_id, encode_pid_prefix,
    encode_pid_sort_key, encode_state_prefix, encode_state_sort_key, encode_tag_prefix,
    encode_tag_sort_key, evaluate_headless_policy, evaluate_record_headless_policy,
    is_headless_prohibited_harness, lease_fence_key, lease_fence_resource, node_lease_resource,
    validate_node_id, bridge_edge_id, build_locality_index_mutations, decode_locality_agent_id,
    encode_locality_prefix, encode_locality_sort_key, locality_key, overlap_basis_points,
    validate_locality_id, zone_overlap, AgentLocality, BridgeEdgeRef, BridgeHop, BridgeHopClaim,
    BridgeWitnessGraph, CollisionAdvisory, CollisionAdvisoryPage, CollisionScope, LocalityPage,
    LocalityScope, LocalitySummary, VersionedLocality, WitnessedEdge, ZoneCellPosting,
    ZoneOfInfluence, ZoneOverlap, BASIS_POINTS, IDX_LOCALITY_BY_HOME, IDX_ZONE_BY_CELL,
    IDX_ZONE_BY_HOME, LOCALITY_KEY_PREFIX, LOCALITY_PROTOCOL_VERSION, MAX_HOP_TEXT_BYTES,
    MAX_LOCALITY_ID_BYTES, MAX_RECENT_BRIDGE_HOPS, MAX_ZONE_CELLS, MAX_ZONE_CELL_WEIGHT,
    AgentChangeEvent, AgentCounts, AgentPage, AgentRecord, AgentState,
    AgentScope, AgentSummary, CallerExitCustody, ComputeContinuation, ComputeTaskRef, DownBasis, EventKind,
    HeadlessPolicy, PageCoverage, PageCursor, ProcessIdentity, RegisterRequest, RegistrationEntry, RegistrationKind,
    RegistryError, ResyncSnapshot, UnregisterRequest, VersionedAgent, AGENT_KEY_PREFIX,
    DEFAULT_NAMESPACE, DEFAULT_PAGE_LIMIT, HEADLESS_POLICY_VERSION, IDX_BY_PID, IDX_BY_STATE,
    IDX_BY_TAG, LEASE_FENCE_KEY_PREFIX, MAX_CODEC_ID_BYTES, MAX_HARNESS_BYTES, MAX_ID_BYTES,
    MAX_NODE_ID_BYTES, MAX_PAGE_LIMIT, MAX_REGISTRATIONS_PER_AGENT, MAX_REGISTRATION_ID_BYTES,
    MAX_SOCKET_BYTES, MAX_TAGS_BYTES, MAX_TAG_INDEX_ENTRIES, NODE_ID_TAG_KEY,
    NODE_LEASE_RESOURCE_PREFIX, PROTOCOL_VERSION,
};
pub use watcher::{
    PendingExitNotice, ProcessWatcher, WatcherConfig, WatcherStats, DEFAULT_MAX_AGENTS_PER_PROCESS,
    DEFAULT_MAX_WATCHED_PROCESSES,
};
