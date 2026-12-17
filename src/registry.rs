//! Thin typed `AgentRegistryV2` client directly over `membus` v2.
//!
//! Eliminates v1 RAM `ViewCache`, `SubscriptionTable`, proxy-daemon transport, and
//! 20 ms polling loops in favor of:
//! - Atomic `commit_indexed_tx` with `VersionGuard` CAS and declarative `idx_ord`
//!   (`by_pid`, `by_state`, `by_tag`) secondary indexes.
//! - Pinned MVCC snapshot reads (`open_snapshot` + `query_ordered_index`).
//! - Native `SignalBroker` push streams (`subscribe_each_change`) with clean `Gap` resync.
//! - Native `LeaseManager` liveness & singleton fencing (`CF_LEASE` + `CF_KV` monotonic
//!   generation fence, token-free `LeaseInfo` on inspect).

use membus::{
    Ack, Client, ClientSnapshot, ClientSubscription, ExpectedVersion, LeaseGrant, LeaseInfo,
    MutationOp, OrderedKeyFilter, OrderedQueryOptions, VersionGuard, WriteMutation,
};

mod host_supersession;
mod node_leases;
mod persistence;
mod registration;

use self::registration::{
    plan_registration, validate_register_preconditions, validate_register_request, RegistrationPlan,
};

use crate::types::{
    agent_key, decode_agent_id, encode_state_prefix, lease_fence_key, node_lease_resource,
    validate_id, validate_registration_id, AgentChangeEvent, AgentCounts, AgentPage, AgentRecord,
    AgentScope, AgentState, DownBasis, EventKind, PageCoverage, PageCursor, ProcessIdentity,
    RegisterRequest, RegistrationKind, RegistryError, ResyncSnapshot, UnregisterRequest,
    VersionedAgent, AGENT_KEY_PREFIX, DEFAULT_NAMESPACE, DEFAULT_PAGE_LIMIT, IDX_BY_STATE,
    MAX_PAGE_LIMIT,
};

const MAX_KERNEL_DOWN_RETRIES: usize = 8;

/// Thin typed agent lifecycle registry client backed directly by a `membus` v2 [`Client`].
#[derive(Clone)]
pub struct AgentRegistryV2 {
    client: Client,
    namespace: String,
    ack: Ack,
    busy_retry: bool,
}

impl AgentRegistryV2 {
    /// Construct a registry client targeting `namespace` (defaults to `Ack::Flush`).
    pub fn new(client: Client, namespace: impl Into<String>) -> Self {
        Self {
            client,
            namespace: namespace.into(),
            ack: Ack::Flush,
            busy_retry: true,
        }
    }

    /// Construct a registry client using [`DEFAULT_NAMESPACE`] and `Ack::Flush`.
    pub fn with_default_namespace(client: Client) -> Self {
        Self::new(client, DEFAULT_NAMESPACE)
    }

    /// Return busy refusals from Membus to the caller at once instead of repeating them for a
    /// short while. The process watcher uses this because it keeps its own retry policy.
    pub fn without_busy_retry(mut self) -> Self {
        self.busy_retry = false;
        self
    }

    /// Override the acknowledgement mode. Records carrying compute continuation
    /// or caller-exit custody references always use `Ack::Flush`.
    pub fn with_ack(mut self, ack: Ack) -> Self {
        self.ack = ack;
        self
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Acknowledgement mode used for ordinary writes.
    pub fn ack(&self) -> Ack {
        self.ack
    }

    /// Register or update a live `Host` contribution atomically via `commit_indexed_tx`.
    pub async fn register_host(
        &self,
        req: RegisterRequest,
    ) -> Result<VersionedAgent, RegistryError> {
        self.register_inner(req, RegistrationKind::Host, None).await
    }

    /// Register or update a `Host` contribution fenced by a valid [`LeaseGrant`].
    ///
    /// Atomically verifies the lease via `LeaseManager::validate_lease` and advances
    /// a monotonic generation fence in `CF_KV` inside the SAME `commit_indexed_tx` as
    /// `agent/<hex_id>`, rejecting stale lease generations even under races.
    pub async fn register_host_fenced(
        &self,
        req: RegisterRequest,
        grant: &LeaseGrant,
    ) -> Result<VersionedAgent, RegistryError> {
        self.register_inner(req, RegistrationKind::Host, Some(grant))
            .await
    }

    /// Register or update a live `Launcher` contribution (`Pending` until a host joins).
    pub async fn register_launcher(
        &self,
        req: RegisterRequest,
    ) -> Result<VersionedAgent, RegistryError> {
        self.register_inner(req, RegistrationKind::Launcher, None)
            .await
    }

    /// Register or update a `Launcher` contribution fenced by a valid [`LeaseGrant`].
    pub async fn register_launcher_fenced(
        &self,
        req: RegisterRequest,
        grant: &LeaseGrant,
    ) -> Result<VersionedAgent, RegistryError> {
        self.register_inner(req, RegistrationKind::Launcher, Some(grant))
            .await
    }

    async fn register_inner(
        &self,
        req: RegisterRequest,
        kind: RegistrationKind,
        fence: Option<&LeaseGrant>,
    ) -> Result<VersionedAgent, RegistryError> {
        let normalized_harness = validate_register_request(&req, kind)?;
        let key = agent_key(&req.id)?;
        let existing = self.get(&req.id).await?;
        validate_register_preconditions(&req, existing.as_ref(), fence)?;

        // Validate the active lease and read the monotonic fence before planning a write.
        let fence_check = if let Some(grant) = fence {
            Some(self.prepare_lease_fence(grant).await?)
        } else {
            None
        };

        match plan_registration(req, kind, normalized_harness, existing, fence)? {
            RegistrationPlan::Unchanged(agent) => Ok(agent),
            RegistrationPlan::Write {
                expected_version,
                record,
            } => {
                self.commit_record(&key, expected_version, record, fence_check)
                    .await
            }
        }
    }

    /// Explicitly mark one contribution `Down` (`DownBasis::CallerReported`) atomically.
    pub async fn unregister(
        &self,
        req: UnregisterRequest,
    ) -> Result<VersionedAgent, RegistryError> {
        validate_id(&req.id)?;
        req.process.validate()?;
        let reg_id = req
            .registration_id
            .as_deref()
            .unwrap_or(RegistrationKind::Host.default_registration_id());
        validate_registration_id(reg_id)?;

        let key = agent_key(&req.id)?;
        let current = self
            .get(&req.id)
            .await?
            .ok_or_else(|| RegistryError::NotFound(req.id.clone()))?;

        if let Some(expected_kv) = req.expected_kv_version {
            if current.kv_version != expected_kv {
                return Err(RegistryError::Conflict(format!(
                    "expected kv_version {expected_kv}, actual {}",
                    current.kv_version
                )));
            }
        }
        if let Some(expected_rev) = req.expected_revision {
            if current.record.revision != expected_rev {
                return Err(RegistryError::Conflict(format!(
                    "expected revision {expected_rev}, actual {}",
                    current.record.revision
                )));
            }
        }

        let mut record = current.record;
        let entry = record
            .registrations
            .iter_mut()
            .find(|r| r.registration_id == reg_id)
            .ok_or_else(|| RegistryError::NotFound(format!("{}:{reg_id}", req.id)))?;

        if entry.process != req.process {
            return Err(RegistryError::Conflict("identity_conflict".to_owned()));
        }
        if entry.state == AgentState::Down {
            return Ok(VersionedAgent {
                kv_version: current.kv_version,
                record,
            });
        }

        entry.state = AgentState::Down;
        entry.down_basis = Some(DownBasis::CallerReported);

        let next_state = AgentRecord::compute_state(&record.registrations);
        record.state = next_state;
        if next_state != AgentState::Down {
            record.tags = AgentRecord::merged_tags(&record.registrations);
        }
        record.last_event = EventKind::RegistrationDown;
        let keep_kernel_basis = record.down_basis.is_some_and(DownBasis::is_kernel_proof);
        if next_state == AgentState::Down {
            if !keep_kernel_basis {
                record.down_basis = Some(DownBasis::CallerReported);
            }
        } else if !keep_kernel_basis {
            record.down_basis = None;
        }
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or_else(|| RegistryError::Capacity("revision overflow".to_owned()))?;

        self.commit_record(
            &key,
            ExpectedVersion::Version(current.kv_version),
            record,
            None,
        )
        .await
    }

    /// Publish an authoritative `kernel-down` transition for every live contribution on
    /// `agent_id` matching the exact `(pid, creation_filetime)` identity.
    ///
    /// Returns `Ok(None)` without mutating storage if the agent is absent or if no active
    /// contribution matches `identity` (preventing stale watcher callbacks from downing a
    /// replacement generation).
    pub async fn publish_kernel_down(
        &self,
        agent_id: &str,
        identity: ProcessIdentity,
        basis: DownBasis,
    ) -> Result<Option<VersionedAgent>, RegistryError> {
        validate_id(agent_id)?;
        let key = agent_key(agent_id)?;

        for _ in 0..MAX_KERNEL_DOWN_RETRIES {
            let Some(current) = self.get(agent_id).await? else {
                return Ok(None);
            };
            let mut record = current.record;
            let mut changed = false;
            for entry in &mut record.registrations {
                if entry.process == identity && entry.state == AgentState::Up {
                    entry.state = AgentState::Down;
                    entry.down_basis = Some(basis);
                    changed = true;
                }
            }
            if !changed {
                return Ok(None);
            }

            record.state = AgentRecord::compute_state(&record.registrations);
            if record.state != AgentState::Down {
                record.tags = AgentRecord::merged_tags(&record.registrations);
            }
            record.last_event = EventKind::KernelDown;
            if record.process == identity || record.state == AgentState::Down {
                record.down_basis = Some(basis);
            }
            record.revision = record
                .revision
                .checked_add(1)
                .ok_or_else(|| RegistryError::Capacity("revision overflow".to_owned()))?;

            match self
                .commit_record(
                    &key,
                    ExpectedVersion::Version(current.kv_version),
                    record,
                    None,
                )
                .await
            {
                Ok(updated) => return Ok(Some(updated)),
                Err(RegistryError::Conflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }

        Err(RegistryError::Conflict(format!(
            "kernel-down CAS retries exhausted for '{agent_id}'"
        )))
    }

    /// Open a server-pinned MVCC snapshot for multi-page consistent reads with zero RAM ViewCache.
    pub async fn open_snapshot(&self) -> Result<AgentSnapshot, RegistryError> {
        let snap = self.retry_busy(|| self.client.open_snapshot())
            .await
            .map_err(RegistryError::from_membus)?;
        Ok(AgentSnapshot {
            namespace: self.namespace.clone(),
            snap,
        })
    }

    /// One bounded page of `scope`, resuming after `cursor` (a previous page's `next_cursor`).
    ///
    /// Each call reads its own MVCC snapshot. Every page reports explicit coverage:
    /// `truncated` / `next_cursor` say rows remain, `covered_count` / `total_or_more` say how
    /// much of the scope the traversal has delivered. Use [`Self::collect`] (or
    /// [`AgentSnapshot::collect`]) for complete coverage at one snapshot.
    pub async fn page(
        &self,
        scope: &AgentScope,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap.page(scope, cursor, limit).await;
        let _ = snap.close().await;
        page
    }

    /// Traverse every authorized page of `scope` at one pinned snapshot.
    ///
    /// Returns a complete page (`truncated == false`, `covered_count == total_or_more`) or an
    /// error; it never silently stops at a page boundary.
    pub async fn collect(&self, scope: &AgentScope) -> Result<AgentPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap.collect(scope).await;
        let _ = snap.close().await;
        page
    }

    /// O(log N) lookup by OS process identity (`pid`, optional `creation_filetime`) via `idx_ord("by_pid")`.
    pub async fn by_process(
        &self,
        pid: u32,
        creation_filetime: Option<u64>,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let scope = AgentScope::Process {
            pid,
            creation_filetime,
        };
        self.page(&scope, after_cursor.as_ref(), limit).await
    }

    /// O(log N) paginated list across all agents or one [`AgentState`] via `idx_ord("by_state")`.
    pub async fn list_by_state(
        &self,
        state: Option<AgentState>,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        self.page(&AgentScope::State(state), after_cursor.as_ref(), limit)
            .await
    }

    /// O(log N) paginated query by tag key (and optional exact canonical tag value) via `idx_ord("by_tag")`.
    pub async fn by_tag(
        &self,
        tag_key: &str,
        tag_value: Option<&str>,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let scope = AgentScope::Tag {
            key: tag_key.to_owned(),
            value: tag_value.map(str::to_owned),
        };
        self.page(&scope, after_cursor.as_ref(), limit).await
    }

    /// O(log N) paginated query for agents belonging to multi-machine `node_id`.
    pub async fn list_by_node_id(
        &self,
        node_id: &str,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        self.page(&AgentScope::node(node_id)?, after_cursor.as_ref(), limit)
            .await
    }

    /// Acquire a fenced liveness heartbeat lease for multi-machine `node_id` (`node/<node_id>`).
    pub async fn acquire_node_lease(
        &self,
        node_id: &str,
        holder: &str,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, RegistryError> {
        self.acquire_lease(&node_lease_resource(node_id)?, holder, ttl_ms)
            .await
    }

    /// Renew an active multi-machine node liveness heartbeat lease.
    pub async fn renew_node_lease(
        &self,
        grant: &LeaseGrant,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, RegistryError> {
        self.renew_lease(grant, ttl_ms).await
    }

    /// Inspect token-free liveness metadata for multi-machine `node_id`.
    pub async fn inspect_node_lease(
        &self,
        node_id: &str,
    ) -> Result<Option<LeaseInfo>, RegistryError> {
        self.inspect_lease(&node_lease_resource(node_id)?).await
    }

    /// Consistent aggregate state counts computed over `idx_ord("by_state")` in one MVCC snapshot.
    pub async fn counts(&self) -> Result<AgentCounts, RegistryError> {
        let snap = self.open_snapshot().await?;
        let counts = snap.counts().await?;
        let _ = snap.close().await;
        Ok(counts)
    }

    /// Subscribe to live push updates on `agent/` via `membus` v2 `SignalBroker::subscribe_each_change`.
    ///
    /// Subscribe to changes strictly after the supplied cursor. Only `(0, 0)` starts
    /// at the current head. Otherwise, epoch zero selects the current epoch and
    /// `since_seq` remains explicit. The log horizon and latest sequence are both valid.
    ///
    /// A sequence below the horizon or above the latest sequence, or a different
    /// nonzero epoch, can return [`RegistryError::Gap`]. Use [`Self::resync_and_subscribe`]
    /// and apply its snapshot before processing live events.
    pub async fn subscribe(
        &self,
        epoch: u64,
        since_seq: u64,
    ) -> Result<AgentSubscription, RegistryError> {
        let (eff_epoch, eff_seq) = if epoch == 0 && since_seq == 0 {
            let health = self.retry_busy(|| self.client.health())
                .await
                .map_err(RegistryError::from_membus)?;
            (health.epoch, health.latest_seq)
        } else {
            (epoch, since_seq)
        };
        let sub = self
            .client
            .subscribe_each_change(&self.namespace, AGENT_KEY_PREFIX, eff_epoch, eff_seq)
            .await
            .map_err(RegistryError::from_membus)?;
        let sub_epoch = sub.epoch();
        let sub_seq = sub.start_seq();
        Ok(AgentSubscription {
            registry: self.clone(),
            sub,
            epoch: sub_epoch,
            last_seq: sub_seq,
        })
    }

    /// Perform a full MVCC snapshot resync and open a live [`AgentSubscription`] pinned
    /// right at `snapshot_seq`, ensuring zero missed updates after [`RegistryError::Gap`].
    pub async fn resync_and_subscribe(
        &self,
    ) -> Result<(ResyncSnapshot, AgentSubscription), RegistryError> {
        let health = self.retry_busy(|| self.client.health())
            .await
            .map_err(RegistryError::from_membus)?;
        let snap = self.open_snapshot().await?;
        let snapshot_seq = snap.snapshot_seq();

        let agents = snap.collect(&AgentScope::State(None)).await;
        let _ = snap.close().await;
        let agents = agents?.items;

        let sub = self.subscribe(health.epoch, snapshot_seq).await?;
        let epoch = sub.epoch();
        Ok((
            ResyncSnapshot {
                epoch,
                snapshot_seq,
                agents,
            },
            sub,
        ))
    }

    fn validate_grant_namespace(&self, grant: &LeaseGrant) -> Result<(), RegistryError> {
        if grant.namespace != self.namespace {
            return Err(RegistryError::InvalidArgument(format!(
                "lease namespace '{}' does not match registry namespace '{}'",
                grant.namespace, self.namespace
            )));
        }
        Ok(())
    }

    /// Acquire an exclusive fenced lease in `CF_LEASE` via `membus` v2 `LeaseManager` and
    /// immediately advance the monotonic `CF_KV` generation fence so any prior holder's
    /// in-flight `VersionGuard` fails closed before the new holder even writes.
    /// If publication fails, release the exact acquired grant. A cleanup failure
    /// returns both errors so callers can inspect ownership before retrying.
    pub async fn acquire_lease(
        &self,
        resource: &str,
        holder: &str,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, RegistryError> {
        let fence_key = lease_fence_key(resource)?;
        let grant = self.retry_busy(|| {
            self.client
                .acquire_lease(&self.namespace, resource, holder, ttl_ms)
        })
        .await
        .map_err(RegistryError::from_membus)?;
        if let Err(fence) = self.advance_lease_fence(&fence_key, grant.generation).await {
            return match self.release_lease(&grant).await {
                Ok(()) => Err(fence),
                Err(release) => Err(RegistryError::LeaseFenceCleanup {
                    fence: Box::new(fence),
                    release: Box::new(release),
                }),
            };
        }
        Ok(grant)
    }

    async fn advance_lease_fence(
        &self,
        fence_key: &[u8],
        generation: u64,
    ) -> Result<(), RegistryError> {
        for _ in 0..8 {
            let existing = self.retry_busy(|| self.client.get(&self.namespace, fence_key))
                .await
                .map_err(RegistryError::from_membus)?;
            let expected = match existing {
                Some(rec) => {
                    if rec.value.len() != 8 {
                        return Err(RegistryError::Corrupt(
                            "invalid lease fence encoding".to_owned(),
                        ));
                    }
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(&rec.value);
                    let persisted = u64::from_be_bytes(arr);
                    if persisted > generation {
                        return Err(RegistryError::Conflict(format!(
                            "stale lease generation {generation} < persisted fence {persisted}"
                        )));
                    }
                    if persisted == generation {
                        return Ok(());
                    }
                    ExpectedVersion::Version(rec.meta.version)
                }
                None => ExpectedVersion::Absent,
            };
            let guards = vec![VersionGuard {
                namespace: self.namespace.clone(),
                key: fence_key.to_vec(),
                expected,
            }];
            let mutations = vec![WriteMutation {
                namespace: self.namespace.clone(),
                key: fence_key.to_vec(),
                op: MutationOp::Put {
                    value: generation.to_be_bytes().to_vec(),
                },
            }];
            match self.retry_busy(|| {
                self.client
                    .commit_tx(guards.clone(), mutations.clone(), self.ack)
            })
            .await
            {
                Ok(_) => return Ok(()),
                Err(membus::MembusError::Conflict { .. } | membus::MembusError::TxConflict(_)) => {
                    continue;
                }
                Err(err) => return Err(RegistryError::from_membus(err)),
            }
        }
        Err(RegistryError::Conflict(
            "lease fence advancement retries exhausted".to_owned(),
        ))
    }

    /// Renew an active fenced lease proving `(holder, generation, token)`.
    pub async fn renew_lease(
        &self,
        grant: &LeaseGrant,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, RegistryError> {
        self.validate_grant_namespace(grant)?;
        self.retry_busy(|| {
            self.client.renew_lease(
                &self.namespace,
                &grant.resource,
                &grant.holder,
                grant.generation,
                &grant.token,
                ttl_ms,
            )
        })
        .await
        .map_err(RegistryError::from_membus)
    }

    /// Release an active fenced lease while preserving monotonic generation history.
    pub async fn release_lease(&self, grant: &LeaseGrant) -> Result<(), RegistryError> {
        self.validate_grant_namespace(grant)?;
        self.retry_busy(|| {
            self.client.release_lease(
                &self.namespace,
                &grant.resource,
                &grant.holder,
                grant.generation,
                &grant.token,
            )
        })
        .await
        .map_err(RegistryError::from_membus)
    }

    /// Inspect public lease metadata; deliberately returns token-free [`LeaseInfo`].
    pub async fn inspect_lease(&self, resource: &str) -> Result<Option<LeaseInfo>, RegistryError> {
        self.retry_busy(|| self.client.inspect_lease(&self.namespace, resource))
            .await
            .map_err(RegistryError::from_membus)
    }
}

/// Pinned MVCC snapshot view over `AgentRegistryV2` for consistent multi-page reads.
pub struct AgentSnapshot {
    namespace: String,
    snap: ClientSnapshot,
}

impl AgentSnapshot {
    pub fn snapshot_id(&self) -> u64 {
        self.snap.snapshot_id()
    }

    pub fn snapshot_seq(&self) -> u64 {
        self.snap.snapshot_seq()
    }

    /// Registry namespace this snapshot reads.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Underlying pinned Membus snapshot, for layers that read their own keys and indexes.
    pub(crate) fn membus_snapshot(&self) -> &ClientSnapshot {
        &self.snap
    }

    /// Point-read an agent at this pinned snapshot.
    pub async fn get(&self, agent_id: &str) -> Result<Option<VersionedAgent>, RegistryError> {
        let key = agent_key(agent_id)?;
        let Some(stored) = self
            .snap
            .get(&self.namespace, &key)
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        decode_stored_agent(agent_id, stored.meta.version, &stored.value).map(Some)
    }

    /// One bounded page of `scope` at this pinned snapshot, resuming after `cursor`.
    pub async fn page(
        &self,
        scope: &AgentScope,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        scope.validate()?;
        let (prior, after) = match cursor {
            Some(cursor) => (
                cursor.covered_count(),
                Some(cursor.resume(&self.namespace, scope)?),
            ),
            None => (0, None),
        };
        self.query_and_hydrate(scope, prior, after, limit).await
    }

    /// Every authorized page of `scope` at this pinned snapshot, merged into one complete page.
    pub async fn collect(&self, scope: &AgentScope) -> Result<AgentPage, RegistryError> {
        let mut page = self.page(scope, None, MAX_PAGE_LIMIT).await?;
        while let Some(cursor) = page.next_cursor.take() {
            let next = self.page(scope, Some(&cursor), MAX_PAGE_LIMIT).await?;
            if next.items.is_empty() {
                return Err(RegistryError::Corrupt(format!(
                    "scope '{}' page after {} rows made no progress",
                    page.scope, page.covered_count
                )));
            }
            page.items.extend(next.items);
            page.next_cursor = next.next_cursor;
            page.truncated = next.truncated;
            page.covered_count = next.covered_count;
            page.total_or_more = next.total_or_more;
        }
        Ok(page)
    }

    /// O(log N) lookup by OS process identity pinned to this MVCC snapshot.
    pub async fn by_process(
        &self,
        pid: u32,
        creation_filetime: Option<u64>,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let scope = AgentScope::Process {
            pid,
            creation_filetime,
        };
        self.page(&scope, after_cursor.as_ref(), limit).await
    }

    /// O(log N) paginated list across all states or one [`AgentState`] pinned to this snapshot.
    pub async fn list_by_state(
        &self,
        state: Option<AgentState>,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        self.page(&AgentScope::State(state), after_cursor.as_ref(), limit)
            .await
    }

    /// O(log N) paginated query by tag key and optional exact canonical tag value pinned to this snapshot.
    pub async fn by_tag(
        &self,
        tag_key: &str,
        tag_value: Option<&str>,
        after_cursor: Option<PageCursor>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let scope = AgentScope::Tag {
            key: tag_key.to_owned(),
            value: tag_value.map(str::to_owned),
        };
        self.page(&scope, after_cursor.as_ref(), limit).await
    }

    /// Consistent counts per [`AgentState`] across `idx_ord("by_state")` with zero record body hydration.
    pub async fn counts(&self) -> Result<AgentCounts, RegistryError> {
        let up = self.count_state(AgentState::Up).await?;
        let pending = self.count_state(AgentState::Pending).await?;
        let down = self.count_state(AgentState::Down).await?;
        Ok(AgentCounts {
            up,
            pending,
            down,
            total: up + pending + down,
            snapshot_seq: self.snap.snapshot_seq(),
        })
    }

    /// Explicitly close the server-side MVCC snapshot handle.
    pub async fn close(self) -> Result<(), RegistryError> {
        self.snap.close().await.map_err(RegistryError::from_membus)
    }

    async fn count_state(&self, state: AgentState) -> Result<usize, RegistryError> {
        let prefix = encode_state_prefix(state);
        let mut cursor = None;
        let mut total = 0usize;
        loop {
            let page = self
                .snap
                .query_ordered_index(
                    &self.namespace,
                    IDX_BY_STATE,
                    OrderedQueryOptions {
                        filter: OrderedKeyFilter::Prefix(prefix.clone()),
                        after_cursor: cursor,
                        limit: MAX_PAGE_LIMIT,
                        max_bytes: 1024 * 1024,
                    },
                )
                .await
                .map_err(RegistryError::from_membus)?;
            total = total.saturating_add(page.entries.len());
            if !page.truncated {
                break;
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(total)
    }

    async fn query_and_hydrate(
        &self,
        scope: &AgentScope,
        prior: usize,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let clamped_limit = if limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            limit.min(MAX_PAGE_LIMIT)
        };

        let idx_page = self
            .snap
            .query_ordered_index(
                &self.namespace,
                scope.index_id(),
                OrderedQueryOptions {
                    filter: scope
                        .index_prefix()
                        .map_or(OrderedKeyFilter::All, OrderedKeyFilter::Prefix),
                    after_cursor,
                    limit: clamped_limit,
                    max_bytes: 1024 * 1024,
                },
            )
            .await
            .map_err(RegistryError::from_membus)?;

        let mut items = Vec::with_capacity(idx_page.entries.len());
        if !idx_page.entries.is_empty() {
            let keys: Vec<Vec<u8>> = idx_page
                .entries
                .iter()
                .map(|h| h.primary_key.clone())
                .collect();
            let records = self
                .snap
                .get_many(&self.namespace, keys)
                .await
                .map_err(RegistryError::from_membus)?;
            for (hit, maybe_rec) in idx_page.entries.iter().zip(records) {
                let id = decode_agent_id(&hit.primary_key)?;
                let Some(stored) = maybe_rec else {
                    return Err(RegistryError::Corrupt(format!(
                        "dangling index posting for agent '{id}'"
                    )));
                };
                items.push(decode_stored_agent(
                    &id,
                    stored.meta.version,
                    &stored.value,
                )?);
            }
        }

        let coverage = PageCoverage::after_page(prior, items.len(), idx_page.truncated);
        let next_cursor = if coverage.truncated {
            // A truncated page must hand back a resumable position, or callers would
            // mistake it for complete coverage.
            let after = idx_page
                .next_cursor
                .filter(|_| !items.is_empty())
                .ok_or_else(|| {
                    RegistryError::Corrupt(format!(
                        "scope '{}' reported more rows without a resumable cursor",
                        scope.label()
                    ))
                })?;
            Some(PageCursor::new(
                scope.digest(&self.namespace),
                coverage.covered_count,
                after,
            ))
        } else {
            None
        };

        Ok(AgentPage {
            scope: scope.label(),
            items,
            next_cursor,
            truncated: coverage.truncated,
            covered_count: coverage.covered_count,
            total_or_more: coverage.total_or_more,
            snapshot_seq: idx_page.snapshot_seq,
        })
    }
}

/// Live push subscription over `membus` v2 `SignalBroker` with built-in [`RegistryError::Gap`] resync.
pub struct AgentSubscription {
    registry: AgentRegistryV2,
    sub: ClientSubscription,
    epoch: u64,
    last_seq: u64,
}

impl AgentSubscription {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Await the next live change event on `agent/`.
    ///
    /// If the log is trimmed past the unread position, the stream can report
    /// [`RegistryError::Gap`]. With a working connection, call [`Self::resync_from_snapshot`]
    /// and apply the returned snapshot before processing more events.
    ///
    /// A restart can interrupt the connection with `RegistryError::Membus(MembusError::Closed)`.
    /// After reconnecting, subscribing with a stale epoch can return `Gap`.
    /// A stream that ends without an error returns `Ok(None)`.
    pub async fn next_event(&mut self) -> Result<Option<AgentChangeEvent>, RegistryError> {
        let Some(ev) = self
            .sub
            .next_event()
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        let agent_id = decode_agent_id(&ev.key)?;
        let record_hint = match &ev.value_hint {
            Some(bytes) => {
                let rec: AgentRecord = serde_json::from_slice(bytes).map_err(|e| {
                    RegistryError::Corrupt(format!("signal value_hint decode: {e}"))
                })?;
                rec.validate(&agent_id)?;
                Some(rec)
            }
            None => None,
        };
        self.epoch = ev.epoch;
        self.last_seq = ev.seq;
        Ok(Some(AgentChangeEvent {
            seq: ev.seq,
            epoch: ev.epoch,
            agent_id,
            kv_version: ev.version,
            kind: ev.kind,
            record_hint,
        }))
    }

    /// Recover cleanly from [`RegistryError::Gap`]: opens a pinned MVCC snapshot, reads the
    /// complete current agent set at `snapshot_seq`, and re-subscribes from `(epoch, snapshot_seq)`.
    pub async fn resync_from_snapshot(&mut self) -> Result<ResyncSnapshot, RegistryError> {
        let (resync, new_sub) = self.registry.resync_and_subscribe().await?;
        self.epoch = new_sub.epoch;
        self.last_seq = resync.snapshot_seq;
        self.sub = new_sub.sub;
        Ok(resync)
    }

    pub async fn cancel(self) -> Result<(), RegistryError> {
        self.sub.cancel().await.map_err(RegistryError::from_membus)
    }
}

fn decode_stored_agent(
    expected_id: &str,
    kv_version: u64,
    bytes: &[u8],
) -> Result<VersionedAgent, RegistryError> {
    let record: AgentRecord = serde_json::from_slice(bytes)
        .map_err(|e| RegistryError::Corrupt(format!("agent record json decode: {e}")))?;
    record.validate(expected_id)?;
    Ok(VersionedAgent { kv_version, record })
}
