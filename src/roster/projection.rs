//! Pure roster health classification over agent records and live session leases.
//!
//! A lease-bound agent heartbeats by renewing its fenced session lease with a fixed TTL.
//! Membus reports only the lease expiry, so heartbeat lag is derived as
//! `now - (expires_at_ms - heartbeat_ttl_ms)`: zero right after a renewal and equal to the
//! TTL at the moment the session lapses.

use std::collections::{BTreeMap, HashSet};

use membus::LeaseInfo;
use serde::{Deserialize, Serialize};

use crate::types::{
    AgentRecord, AgentState, RegistryError, VersionedAgent, NODE_LEASE_RESOURCE_PREFIX,
};

/// Default fraction of the heartbeat TTL after which a live session counts as idle.
const DEFAULT_IDLE_DIVISOR: u64 = 2;

/// Percentile reported for heartbeat lag.
pub const HEARTBEAT_LAG_PERCENTILE: u64 = 95;

/// Classification thresholds and the observation instant for a roster projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterPolicy {
    /// TTL agents pass on every session lease renewal (their heartbeat interval upper bound).
    pub heartbeat_ttl_ms: u64,
    /// Heartbeat lag above which a live session counts as idle instead of active.
    pub idle_after_ms: u64,
    /// Observation instant in Unix milliseconds (local host wall clock via [`now_unix_ms`]).
    ///
    /// Active/idle classification and reported heartbeat lag percentiles compare this local
    /// observation instant against server-issued `LeaseInfo.expires_at_ms`; stale detection
    /// and eviction remain server-decided via live lease inspection.
    pub now_unix_ms: u64,
}

impl RosterPolicy {
    /// Policy observed now, treating sessions idle after half of `heartbeat_ttl_ms`.
    pub fn new(heartbeat_ttl_ms: u64) -> Self {
        Self {
            heartbeat_ttl_ms,
            idle_after_ms: heartbeat_ttl_ms / DEFAULT_IDLE_DIVISOR,
            now_unix_ms: now_unix_ms(),
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.heartbeat_ttl_ms == 0 {
            return Err(RegistryError::InvalidArgument(
                "heartbeat_ttl_ms must be positive".to_owned(),
            ));
        }
        if self.idle_after_ms > self.heartbeat_ttl_ms {
            return Err(RegistryError::InvalidArgument(
                "idle_after_ms must not exceed heartbeat_ttl_ms".to_owned(),
            ));
        }
        Ok(())
    }

    /// Heartbeat lag implied by a live session lease, saturating at zero.
    pub fn heartbeat_lag_ms(&self, lease: &LeaseInfo) -> u64 {
        let renewed_at = lease.expires_at_ms.saturating_sub(self.heartbeat_ttl_ms);
        self.now_unix_ms.saturating_sub(renewed_at)
    }
}

/// Current local host Unix time in milliseconds (`SystemTime::now`).
///
/// Membus v2 lease deadlines are boot-wall-anchored on the server, so lag percentiles assume
/// bounded clock skew between the observer host and the Membus resident.
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Health status of one agent record within a roster projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterStatus {
    /// Up, and either unbound to a session lease or heartbeating within `idle_after_ms`.
    Active,
    /// Pending launcher, or a live session whose heartbeat lag exceeds `idle_after_ms`.
    Idle,
    /// Live record whose bound session lease is expired, released or superseded.
    Stale,
    /// Every contribution is down.
    Down,
}

/// Classify one record against the live lease for its bound session resource.
///
/// `lease` must be the current live lease for `record.lease_resource` (Membus hides expired and
/// released leases). Returns the status and, for a record whose own session generation is
/// live, the heartbeat lag sample.
pub fn classify_roster_entry(
    record: &AgentRecord,
    lease: Option<&LeaseInfo>,
    policy: &RosterPolicy,
) -> (RosterStatus, Option<u64>) {
    if record.state == AgentState::Down {
        return (RosterStatus::Down, None);
    }
    let base = if record.state == AgentState::Up {
        RosterStatus::Active
    } else {
        RosterStatus::Idle
    };
    if record.lease_resource.is_none() {
        return (base, None);
    }
    match lease {
        Some(info) if Some(info.generation) == record.lease_generation => {
            let lag = policy.heartbeat_lag_ms(info);
            let status = if lag > policy.idle_after_ms {
                RosterStatus::Idle
            } else {
                base
            };
            (status, Some(lag))
        }
        _ => (RosterStatus::Stale, None),
    }
}

/// Whether a fenced lease resource is an agent session rather than a machine heartbeat.
pub fn is_session_resource(resource: &str) -> bool {
    !resource.starts_with(NODE_LEASE_RESOURCE_PREFIX)
}

/// Nearest-rank percentile of `samples` (sorted in place); `None` when empty.
pub fn nearest_rank_percentile(samples: &mut [u64], percentile: u64) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let n = samples.len() as u64;
    let rank = (percentile.min(100) * n).div_ceil(100).max(1);
    usize::try_from(rank - 1).ok().map(|i| samples[i])
}

/// Live fenced session that no live agent record binds and whose holder is not a live agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanSession {
    pub resource: String,
    pub holder: String,
    pub generation: u64,
    pub expires_at_ms: u64,
}

/// Compact point-in-time roster health computed from one MVCC snapshot plus live leases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterHealth {
    pub snapshot_seq: u64,
    pub observed_at_ms: u64,
    pub total: usize,
    pub active: usize,
    pub idle: usize,
    pub stale: usize,
    pub down: usize,
    /// Number of live session leases contributing heartbeat lag samples.
    pub heartbeat_samples: usize,
    pub heartbeat_lag_p95_ms: Option<u64>,
    pub heartbeat_lag_max_ms: Option<u64>,
    /// Sorted ids of stale agents (eviction candidates).
    pub stale_agents: Vec<String>,
    /// Orphan sessions sorted by resource.
    pub orphan_sessions: Vec<OrphanSession>,
}

/// Project roster health from one snapshot of agent records and the live leases observed for
/// their bound sessions and for every registry-fenced session resource.
///
/// `leases` maps resource to its live lease; absent resources have no live lease.
pub fn project_roster(
    agents: &[VersionedAgent],
    leases: &BTreeMap<String, LeaseInfo>,
    policy: &RosterPolicy,
    snapshot_seq: u64,
) -> RosterHealth {
    let mut health = RosterHealth {
        snapshot_seq,
        observed_at_ms: policy.now_unix_ms,
        total: agents.len(),
        active: 0,
        idle: 0,
        stale: 0,
        down: 0,
        heartbeat_samples: 0,
        heartbeat_lag_p95_ms: None,
        heartbeat_lag_max_ms: None,
        stale_agents: Vec::new(),
        orphan_sessions: Vec::new(),
    };
    let mut lags = Vec::new();
    let mut live_ids = HashSet::new();
    let mut bound = HashSet::new();
    for agent in agents {
        let record = &agent.record;
        if record.state != AgentState::Down {
            live_ids.insert(record.id.as_str());
            if let (Some(resource), Some(generation)) =
                (record.lease_resource.as_deref(), record.lease_generation)
            {
                bound.insert((resource, generation));
            }
        }
        let lease = record.lease_resource.as_ref().and_then(|r| leases.get(r));
        let (status, lag) = classify_roster_entry(record, lease, policy);
        match status {
            RosterStatus::Active => health.active += 1,
            RosterStatus::Idle => health.idle += 1,
            RosterStatus::Stale => {
                health.stale += 1;
                health.stale_agents.push(record.id.clone());
            }
            RosterStatus::Down => health.down += 1,
        }
        lags.extend(lag);
    }
    health.stale_agents.sort_unstable();
    health.heartbeat_samples = lags.len();
    health.heartbeat_lag_p95_ms = nearest_rank_percentile(&mut lags, HEARTBEAT_LAG_PERCENTILE);
    health.heartbeat_lag_max_ms = lags.last().copied();
    health.orphan_sessions = leases
        .values()
        .filter(|info| {
            is_session_resource(&info.resource)
                && !bound.contains(&(info.resource.as_str(), info.generation))
                && !live_ids.contains(info.holder.as_str())
        })
        .map(|info| OrphanSession {
            resource: info.resource.clone(),
            holder: info.holder.clone(),
            generation: info.generation,
            expires_at_ms: info.expires_at_ms,
        })
        .collect();
    health
}

/// Outcome of one stale-agent eviction sweep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEviction {
    /// Projection the sweep acted on.
    pub health: RosterHealth,
    /// Sorted ids marked down with [`crate::types::DownBasis::LeaseLapsed`].
    pub evicted: Vec<String>,
    /// Stale candidates that changed after the snapshot and were left for the next sweep.
    pub skipped_changed: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        EventKind, ProcessIdentity, RegistrationEntry, RegistrationKind, HEADLESS_POLICY_VERSION,
        PROTOCOL_VERSION,
    };

    const TTL: u64 = 10_000;
    const NOW: u64 = 1_000_000;

    fn policy() -> RosterPolicy {
        RosterPolicy {
            heartbeat_ttl_ms: TTL,
            idle_after_ms: TTL / 2,
            now_unix_ms: NOW,
        }
    }

    fn agent(id: &str, state: AgentState, session: Option<(&str, u64)>) -> VersionedAgent {
        let process = ProcessIdentity::new(7, 9);
        let kind = if state == AgentState::Pending {
            RegistrationKind::Launcher
        } else {
            RegistrationKind::Host
        };
        let entry_state = if state == AgentState::Down {
            AgentState::Down
        } else {
            AgentState::Up
        };
        VersionedAgent {
            kv_version: 1,
            record: AgentRecord {
                protocol: PROTOCOL_VERSION.to_owned(),
                id: id.to_owned(),
                generation: 1,
                revision: 1,
                state,
                process,
                socket: None,
                codec_id: None,
                tags: Default::default(),
                registrations: vec![RegistrationEntry {
                    registration_id: "caller".to_owned(),
                    kind,
                    state: entry_state,
                    process,
                    socket: None,
                    codec_id: None,
                    tags: Default::default(),
                    down_basis: None,
                    compute_continuation: None,
                    caller_exit_custody: None,
                }],
                last_event: EventKind::AgentUp,
                down_basis: None,
                lease_resource: session.map(|(r, _)| r.to_owned()),
                lease_generation: session.map(|(_, g)| g),
                logical_id: None,
                canonical_harness: None,
                headless_capable: false,
                headless_policy_version: HEADLESS_POLICY_VERSION,
            },
        }
    }

    fn lease(resource: &str, holder: &str, generation: u64, lag: u64) -> (String, LeaseInfo) {
        let info = LeaseInfo {
            namespace: "ns".to_owned(),
            resource: resource.to_owned(),
            holder: holder.to_owned(),
            generation,
            expires_at_ms: NOW - lag + TTL,
        };
        (resource.to_owned(), info)
    }

    #[test]
    fn nearest_rank_percentile_matches_definition() {
        assert_eq!(nearest_rank_percentile(&mut [], 95), None);
        assert_eq!(nearest_rank_percentile(&mut [5], 95), Some(5));
        let mut hundred: Vec<u64> = (1..=100).rev().collect();
        assert_eq!(nearest_rank_percentile(&mut hundred, 95), Some(95));
        let mut twenty: Vec<u64> = (1..=20).collect();
        assert_eq!(nearest_rank_percentile(&mut twenty, 95), Some(19));
        assert_eq!(nearest_rank_percentile(&mut twenty, 100), Some(20));
        assert_eq!(nearest_rank_percentile(&mut twenty, 0), Some(1));
    }

    #[test]
    fn heartbeat_lag_derives_from_expiry_and_saturates() {
        let p = policy();
        let (_, fresh) = lease("s", "a", 1, 0);
        let (_, late) = lease("s", "a", 1, 7_000);
        assert_eq!(p.heartbeat_lag_ms(&fresh), 0);
        assert_eq!(p.heartbeat_lag_ms(&late), 7_000);
        let mut longer = fresh.clone();
        longer.expires_at_ms += 5_000;
        assert_eq!(
            p.heartbeat_lag_ms(&longer),
            0,
            "renewal with a longer TTL saturates"
        );
        assert!(RosterPolicy {
            idle_after_ms: TTL + 1,
            ..p
        }
        .validate()
        .is_err());
        assert!(RosterPolicy {
            heartbeat_ttl_ms: 0,
            idle_after_ms: 0,
            ..p
        }
        .validate()
        .is_err());
        assert_eq!(RosterPolicy::new(TTL).idle_after_ms, TTL / 2);
    }

    #[test]
    fn classification_covers_every_status() {
        let p = policy();
        let (_, live) = lease("session/a", "a", 3, 1_000);
        let (_, slow) = lease("session/a", "a", 3, 6_000);
        let (_, newer) = lease("session/a", "b", 4, 0);
        let bound = agent("a", AgentState::Up, Some(("session/a", 3)));
        let classify = |a: &VersionedAgent, l| classify_roster_entry(&a.record, l, &p);
        assert_eq!(
            classify(&bound, Some(&live)),
            (RosterStatus::Active, Some(1_000))
        );
        assert_eq!(
            classify(&bound, Some(&slow)),
            (RosterStatus::Idle, Some(6_000))
        );
        assert_eq!(classify(&bound, Some(&newer)), (RosterStatus::Stale, None));
        assert_eq!(classify(&bound, None), (RosterStatus::Stale, None));
        let pending = agent("p", AgentState::Pending, Some(("session/a", 3)));
        assert_eq!(
            classify(&pending, Some(&live)),
            (RosterStatus::Idle, Some(1_000))
        );
        let unbound = agent("u", AgentState::Up, None);
        assert_eq!(classify(&unbound, None), (RosterStatus::Active, None));
        let launcher = agent("l", AgentState::Pending, None);
        assert_eq!(classify(&launcher, None), (RosterStatus::Idle, None));
        let down = agent("d", AgentState::Down, Some(("session/a", 3)));
        assert_eq!(classify(&down, Some(&live)), (RosterStatus::Down, None));
    }

    #[test]
    fn projection_counts_lag_and_orphans_exactly() {
        let agents = vec![
            agent("active", AgentState::Up, Some(("session/active", 1))),
            agent("idle", AgentState::Up, Some(("session/idle", 1))),
            agent("stale", AgentState::Up, Some(("session/stale", 1))),
            agent("gone", AgentState::Down, Some(("session/gone", 2))),
            agent("pending", AgentState::Pending, None),
        ];
        let leases: BTreeMap<_, _> = [
            lease("session/active", "active", 1, 100),
            lease("session/idle", "idle", 1, 9_000),
            // Superseded by a holder that never registered: stale record plus orphan session.
            lease("session/stale", "intruder", 2, 0),
            // Left live after an unregister: orphan.
            lease("session/gone", "gone", 2, 0),
            // Role held by a live agent: not an orphan.
            lease("role/coordinator", "stale", 1, 0),
            // Machine heartbeat: never an agent session orphan.
            lease("node/host-1", "daemon", 1, 0),
        ]
        .into_iter()
        .collect();
        let health = project_roster(&agents, &leases, &policy(), 42);
        assert_eq!(health.snapshot_seq, 42);
        assert_eq!(health.observed_at_ms, NOW);
        assert_eq!(
            (
                health.total,
                health.active,
                health.idle,
                health.stale,
                health.down
            ),
            (5, 1, 2, 1, 1)
        );
        assert_eq!(health.heartbeat_samples, 2);
        assert_eq!(health.heartbeat_lag_p95_ms, Some(9_000));
        assert_eq!(health.heartbeat_lag_max_ms, Some(9_000));
        assert_eq!(health.stale_agents, vec!["stale".to_owned()]);
        let orphans: Vec<_> = health
            .orphan_sessions
            .iter()
            .map(|o| (o.resource.as_str(), o.holder.as_str(), o.generation))
            .collect();
        assert_eq!(
            orphans,
            vec![
                ("session/gone", "gone", 2),
                ("session/stale", "intruder", 2)
            ]
        );
    }

    #[test]
    fn empty_roster_projects_zeroes() {
        let health = project_roster(&[], &BTreeMap::new(), &policy(), 0);
        assert_eq!(health.total, 0);
        assert_eq!(health.heartbeat_lag_p95_ms, None);
        assert!(health.orphan_sessions.is_empty() && health.stale_agents.is_empty());
    }
}
