//! Roster health projection and stale-agent eviction over fenced session leases.
//!
//! A lease-bound agent heartbeats by renewing its fenced session lease with a fixed TTL.
//! One sweep reads every agent record and every registry-issued lease fence from a single
//! pinned MVCC snapshot, inspects each distinct session resource once with bounded
//! concurrency over the multiplexed client, and classifies the roster with the pure
//! [`project_roster`]. Eviction then marks only stale records down under per-record CAS,
//! maintaining the same ordered indexes as every other registry write.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use membus::{
    Ack, ExpectedVersion, IndexedMutation, LeaseInfo, MembusError, MutationOp, ScanOptions,
    VersionGuard, WriteMutation,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

mod projection;

pub use projection::{
    classify_roster_entry, is_session_resource, nearest_rank_percentile, now_unix_ms,
    project_roster, OrphanSession, RosterEviction, RosterHealth, RosterPolicy, RosterStatus,
    HEARTBEAT_LAG_PERCENTILE,
};

use crate::registry::{AgentRegistryV2, AgentSnapshot};
use crate::types::{
    agent_key, build_index_mutations, lease_fence_resource, AgentRecord, AgentState, DownBasis,
    EventKind, RegistryError, VersionedAgent, LEASE_FENCE_KEY_PREFIX, MAX_PAGE_LIMIT,
};

/// Maximum in-flight lease inspections or eviction commits per sweep.
const ROSTER_CONCURRENCY: usize = 32;

/// Byte budget for one lease fence scan page.
const FENCE_SCAN_MAX_BYTES: usize = 1024 * 1024;

struct RosterSurvey {
    health: RosterHealth,
    agents: Vec<VersionedAgent>,
}

impl AgentRegistryV2 {
    /// Compact point-in-time roster health: active, idle, stale and down counts, p95 heartbeat
    /// lag over live session leases, and orphan sessions (live registry-fenced session leases
    /// that no live record binds and whose holder is not a live agent).
    ///
    /// Records are read from one pinned snapshot; leases are inspected right after it closes,
    /// so a session acquired but not yet registered can briefly read as an orphan.
    pub async fn roster_health(&self, policy: RosterPolicy) -> Result<RosterHealth, RegistryError> {
        Ok(self.survey_roster(policy).await?.health)
    }

    /// Mark every stale agent down with [`DownBasis::LeaseLapsed`].
    ///
    /// A lapsed lease generation can never become live again, so a record that is unchanged
    /// since the snapshot is still stale at commit time. Each write is guarded by the record's
    /// snapshot `kv_version`; a record that re-registered meanwhile is skipped, not evicted.
    pub async fn evict_stale(&self, policy: RosterPolicy) -> Result<RosterEviction, RegistryError> {
        let RosterSurvey { health, agents } = self.survey_roster(policy).await?;
        let stale: BTreeSet<&str> = health.stale_agents.iter().map(String::as_str).collect();
        let candidates: Vec<VersionedAgent> = agents
            .into_iter()
            .filter(|agent| stale.contains(agent.record.id.as_str()))
            .collect();
        let outcomes = run_bounded(candidates.into_iter().map(|agent| {
            let registry = self.clone();
            async move {
                let id = agent.record.id.clone();
                (id, registry.evict_lapsed(agent).await)
            }
        }))
        .await;

        let mut evicted = Vec::new();
        let mut skipped_changed = Vec::new();
        for (id, outcome) in outcomes {
            if outcome? {
                evicted.push(id);
            } else {
                skipped_changed.push(id);
            }
        }
        evicted.sort_unstable();
        skipped_changed.sort_unstable();
        Ok(RosterEviction {
            health,
            evicted,
            skipped_changed,
        })
    }

    async fn survey_roster(&self, policy: RosterPolicy) -> Result<RosterSurvey, RegistryError> {
        policy.validate()?;
        let snap = self.open_snapshot().await?;
        let read = read_roster(self, &snap).await;
        let snapshot_seq = snap.snapshot_seq();
        let _ = snap.close().await;
        let (agents, fenced) = read?;

        let mut resources: BTreeSet<String> = fenced
            .into_iter()
            .filter(|resource| is_session_resource(resource))
            .collect();
        resources.extend(
            agents
                .iter()
                .filter(|agent| agent.record.state != AgentState::Down)
                .filter_map(|agent| agent.record.lease_resource.clone()),
        );
        let leases = self.inspect_live_leases(resources).await?;
        let health = project_roster(&agents, &leases, &policy, snapshot_seq);
        Ok(RosterSurvey { health, agents })
    }

    async fn inspect_live_leases(
        &self,
        resources: BTreeSet<String>,
    ) -> Result<BTreeMap<String, LeaseInfo>, RegistryError> {
        let inspected = run_bounded(resources.into_iter().map(|resource| {
            let registry = self.clone();
            async move { registry.inspect_lease(&resource).await }
        }))
        .await;
        let mut leases = BTreeMap::new();
        for info in inspected {
            if let Some(info) = info? {
                leases.insert(info.resource.clone(), info);
            }
        }
        Ok(leases)
    }

    /// CAS-mark every live contribution of a stale record down; `Ok(false)` if it changed.
    ///
    /// Always acknowledged with `Ack::Flush`: other agents act on an eviction verdict.
    async fn evict_lapsed(&self, agent: VersionedAgent) -> Result<bool, RegistryError> {
        let key = agent_key(&agent.record.id)?;
        let record = lapse_record(agent.record)?;
        let indexes = build_index_mutations(&record)?;
        let value = serde_json::to_vec(&record)
            .map_err(|e| RegistryError::Corrupt(format!("agent record encode: {e}")))?;
        let namespace = self.namespace().to_owned();
        let guards = vec![VersionGuard {
            namespace: namespace.clone(),
            key: key.clone(),
            expected: ExpectedVersion::Version(agent.kv_version),
        }];
        let mutations = vec![IndexedMutation {
            mutation: WriteMutation {
                namespace,
                key,
                op: MutationOp::Put { value },
            },
            indexes: Some(indexes),
            search_op: None,
        }];
        match self
            .client()
            .commit_indexed_tx(guards, mutations, Ack::Flush)
            .await
        {
            Ok(_) => Ok(true),
            Err(MembusError::Conflict { .. } | MembusError::TxConflict(_)) => Ok(false),
            Err(err) => Err(RegistryError::from_membus(err)),
        }
    }
}

fn lapse_record(mut record: AgentRecord) -> Result<AgentRecord, RegistryError> {
    for entry in &mut record.registrations {
        if entry.state != AgentState::Down {
            entry.state = AgentState::Down;
            entry.down_basis = Some(DownBasis::LeaseLapsed);
        }
    }
    record.state = AgentRecord::compute_state(&record.registrations);
    record.last_event = EventKind::RegistrationDown;
    record.down_basis = Some(DownBasis::LeaseLapsed);
    record.revision = record
        .revision
        .checked_add(1)
        .ok_or_else(|| RegistryError::Capacity("revision overflow".to_owned()))?;
    Ok(record)
}

/// Read every agent record and every fenced lease resource at one pinned snapshot.
async fn read_roster(
    registry: &AgentRegistryV2,
    snap: &AgentSnapshot,
) -> Result<(Vec<VersionedAgent>, Vec<String>), RegistryError> {
    let mut agents = Vec::new();
    let mut cursor = None;
    loop {
        let page = snap.list_by_state(None, cursor, MAX_PAGE_LIMIT).await?;
        agents.extend(page.items);
        cursor = page.next_cursor.filter(|_| page.truncated);
        if cursor.is_none() {
            break;
        }
    }

    let mut fenced = Vec::new();
    let mut after_key = None;
    loop {
        let options = ScanOptions {
            after_key,
            limit: MAX_PAGE_LIMIT,
            max_bytes: FENCE_SCAN_MAX_BYTES,
        };
        let page = registry
            .client()
            .scan_prefix(
                registry.namespace(),
                LEASE_FENCE_KEY_PREFIX,
                options,
                Some(snap.snapshot_id()),
            )
            .await
            .map_err(RegistryError::from_membus)?;
        for stored in &page.records {
            fenced.push(lease_fence_resource(&stored.key)?);
        }
        after_key = page.next_cursor.filter(|_| page.truncated);
        if after_key.is_none() {
            break;
        }
    }
    Ok((agents, fenced))
}

/// Run futures on the runtime with at most [`ROSTER_CONCURRENCY`] in flight; panics propagate.
async fn run_bounded<F>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let permits = Arc::new(Semaphore::new(ROSTER_CONCURRENCY));
    let mut set = JoinSet::new();
    for future in futures {
        let permits = Arc::clone(&permits);
        set.spawn(async move {
            let _permit = permits.acquire_owned().await;
            future.await
        });
    }
    let mut outputs = Vec::with_capacity(set.len());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(output) => outputs.push(output),
            Err(err) => std::panic::resume_unwind(err.into_panic()),
        }
    }
    outputs
}
