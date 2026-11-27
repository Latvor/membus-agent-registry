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

use std::collections::BTreeSet;

use membus::{
    Ack, Client, ClientSnapshot, ClientSubscription, ExpectedVersion, IndexedMutation, LeaseGrant,
    LeaseInfo, MutationOp, OrderedKeyFilter, OrderedQueryOptions, VersionGuard,
    WriteMutation,
};

use crate::platform::{probe_process, ProcessProbe};
use crate::types::{
    agent_key, build_index_mutations, canonicalize_harness, decode_agent_id, encode_pid_prefix,
    encode_state_prefix, encode_tag_prefix, evaluate_headless_policy,
    evaluate_record_headless_policy, is_headless_prohibited_harness, lease_fence_key, validate_id,
    validate_identity_policy_fields, validate_optional_fields, validate_registration_id,
    validate_tags, AgentChangeEvent, AgentCounts, AgentPage, AgentRecord, AgentState, DownBasis,
    EventKind, HeadlessPolicy, ProcessIdentity, RegisterRequest, RegistrationEntry,
    RegistrationKind, RegistryError, ResyncSnapshot, UnregisterRequest, VersionedAgent,
    AGENT_KEY_PREFIX, DEFAULT_NAMESPACE, DEFAULT_PAGE_LIMIT, HEADLESS_POLICY_VERSION, IDX_BY_PID,
    IDX_BY_STATE, IDX_BY_TAG, MAX_PAGE_LIMIT, MAX_REGISTRATIONS_PER_AGENT, PROTOCOL_VERSION,
};

const MAX_KERNEL_DOWN_RETRIES: usize = 8;

/// Thin typed agent lifecycle registry client backed directly by a `membus` v2 [`Client`].
#[derive(Clone)]
pub struct AgentRegistryV2 {
    client: Client,
    namespace: String,
    ack: Ack,
}

impl AgentRegistryV2 {
    /// Construct a registry client targeting `namespace` (defaults to `Ack::Flush`).
    pub fn new(client: Client, namespace: impl Into<String>) -> Self {
        Self {
            client,
            namespace: namespace.into(),
            ack: Ack::Flush,
        }
    }

    /// Construct a registry client using [`DEFAULT_NAMESPACE`] and `Ack::Flush`.
    pub fn with_default_namespace(client: Client) -> Self {
        Self::new(client, DEFAULT_NAMESPACE)
    }

    /// Override the durability acknowledgement mode (`Ack::Flush` or `Ack::Fast`).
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

    /// Point-read the current committed [`VersionedAgent`] for `agent_id`.
    pub async fn get(&self, agent_id: &str) -> Result<Option<VersionedAgent>, RegistryError> {
        let key = agent_key(agent_id)?;
        let Some(stored) = self
            .client
            .get(&self.namespace, &key)
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        decode_stored_agent(agent_id, stored.meta.version, &stored.value).map(Some)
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
        let normalized_harness = validate_register_request(&req)?;

        let reg_id = req
            .registration_id
            .as_deref()
            .unwrap_or_else(|| kind.default_registration_id());
        validate_registration_id(reg_id)?;

        let key = agent_key(&req.id)?;
        let existing = self.get(&req.id).await?;
        validate_register_preconditions(&req, existing.as_ref(), fence)?;

        // If fenced, validate active lease first and read current CF_KV monotonic fence.
        let fence_check = if let Some(grant) = fence {
            Some(self.prepare_lease_fence(grant).await?)
        } else {
            None
        };

        let (expected_version, mut record) = match existing {
            Some(v) => (ExpectedVersion::Version(v.kv_version), v.record),
            None => (
                ExpectedVersion::Absent,
                AgentRecord {
                    protocol: PROTOCOL_VERSION.to_owned(),
                    id: req.id.clone(),
                    generation: 1,
                    revision: 0,
                    state: AgentState::Pending,
                    process: req.process,
                    socket: req.socket.clone(),
                    codec_id: req.codec_id.clone(),
                    tags: req.tags.clone(),
                    registrations: Vec::new(),
                    last_event: EventKind::AgentUp,
                    down_basis: None,
                    lease_resource: fence.map(|g| g.resource.clone()),
                    lease_generation: fence.map(|g| g.generation),
                    logical_id: req.logical_id.clone(),
                    canonical_harness: normalized_harness.clone(),
                    headless_capable: false,
                    headless_policy_version: HEADLESS_POLICY_VERSION,
                },
            ),
        };

        // Check if superseding a different host process identity.
        if kind == RegistrationKind::Host {
            apply_host_supersession(&mut record, req.process)?;
        }

        let new_entry = RegistrationEntry {
            registration_id: reg_id.to_owned(),
            kind,
            state: AgentState::Up,
            process: req.process,
            socket: req.socket.clone(),
            codec_id: req.codec_id.clone(),
            tags: req.tags.clone(),
            down_basis: None,
        };

        let (next_logical_id, next_harness, final_policy) = resolve_register_policy(
            &record,
            &req,
            kind,
            reg_id,
            &new_entry,
            normalized_harness,
        )?;

        if let Some(pos) = record
            .registrations
            .iter()
            .position(|r| r.registration_id == reg_id)
        {
            if record.registrations[pos] == new_entry
                && fence.map(|g| g.generation) == record.lease_generation
                && fence.map(|g| g.resource.as_str()) == record.lease_resource.as_deref()
                && next_logical_id == record.logical_id
                && next_harness == record.canonical_harness
                && final_policy.headless_capable == record.headless_capable
                && final_policy.policy_version == record.headless_policy_version
            {
                // Exact idempotent registration: no write needed if already persisted.
                if let ExpectedVersion::Version(ver) = expected_version {
                    return Ok(VersionedAgent {
                        kv_version: ver,
                        record,
                    });
                }
            }
            record.registrations[pos] = new_entry;
        } else {
            if record.registrations.len() >= MAX_REGISTRATIONS_PER_AGENT {
                return Err(RegistryError::Capacity(format!(
                    "registration count exceeds {MAX_REGISTRATIONS_PER_AGENT}"
                )));
            }
            record.registrations.push(new_entry);
        }

        let has_live_host = record
            .registrations
            .iter()
            .any(|r| r.kind == RegistrationKind::Host && r.state == AgentState::Up);

        if kind == RegistrationKind::Host || !has_live_host {
            let identity_changed = record.process != req.process;
            record.process = req.process;
            if identity_changed || req.socket.is_some() {
                record.socket = req.socket;
            }
            if identity_changed || req.codec_id.is_some() {
                record.codec_id = req.codec_id;
            }
        }

        record.state = AgentRecord::compute_state(&record.registrations);
        record.tags = AgentRecord::merged_tags(&record.registrations);
        record.logical_id = next_logical_id;
        record.canonical_harness = next_harness;
        record.headless_capable = final_policy.headless_capable;
        record.headless_policy_version = final_policy.policy_version;
        record.down_basis = None;
        record.last_event = match kind {
            RegistrationKind::Host => EventKind::AgentUp,
            RegistrationKind::Launcher => EventKind::LauncherPending,
        };
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or_else(|| RegistryError::Capacity("revision overflow".to_owned()))?;
        if let Some(grant) = fence {
            record.lease_resource = Some(grant.resource.clone());
            record.lease_generation = Some(grant.generation);
        }

        validate_tags(&record.tags)?;
        record.validate(&record.id)?;

        self.commit_record(&key, expected_version, record, fence_check)
            .await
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
        record.last_event = EventKind::RegistrationDown;
        let keep_kernel_basis = record
            .down_basis
            .is_some_and(DownBasis::is_kernel_proof);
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

    /// Delete an agent record and atomically retract all of its `by_pid`/`by_state`/`by_tag` postings.
    pub async fn delete_agent(
        &self,
        agent_id: &str,
        expected_kv_version: ExpectedVersion,
    ) -> Result<(), RegistryError> {
        let key = agent_key(agent_id)?;
        self.client
            .remove_indexed(&self.namespace, &key, self.ack, expected_kv_version, None)
            .await
            .map_err(RegistryError::from_membus)?;
        Ok(())
    }

    /// Open a server-pinned MVCC snapshot for multi-page consistent reads with zero RAM ViewCache.
    pub async fn open_snapshot(&self) -> Result<AgentSnapshot, RegistryError> {
        let snap = self
            .client
            .open_snapshot()
            .await
            .map_err(RegistryError::from_membus)?;
        Ok(AgentSnapshot {
            namespace: self.namespace.clone(),
            snap,
        })
    }

    /// O(log N) lookup by OS process identity (`pid`, optional `creation_filetime`) via `idx_ord("by_pid")`.
    pub async fn by_process(
        &self,
        pid: u32,
        creation_filetime: Option<u64>,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap
            .by_process(pid, creation_filetime, after_cursor, limit)
            .await?;
        let _ = snap.close().await;
        Ok(page)
    }

    /// O(log N) paginated list across all agents or one [`AgentState`] via `idx_ord("by_state")`.
    pub async fn list_by_state(
        &self,
        state: Option<AgentState>,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap.list_by_state(state, after_cursor, limit).await?;
        let _ = snap.close().await;
        Ok(page)
    }

    /// O(log N) paginated query by tag key (and optional exact canonical tag value) via `idx_ord("by_tag")`.
    pub async fn by_tag(
        &self,
        tag_key: &str,
        tag_value: Option<&str>,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap
            .by_tag(tag_key, tag_value, after_cursor, limit)
            .await?;
        let _ = snap.close().await;
        Ok(page)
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
    /// Pass `epoch = 0, since_seq = 0` to subscribe from the current head, or resume from a
    /// previously observed `(epoch, last_seq)`. Returns [`RegistryError::Gap`] when the requested
    /// cursor is behind the trimmed log horizon or from a prior epoch.
    pub async fn subscribe(
        &self,
        epoch: u64,
        since_seq: u64,
    ) -> Result<AgentSubscription, RegistryError> {
        let (eff_epoch, eff_seq) = if epoch == 0 && since_seq == 0 {
            let health = self
                .client
                .health()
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
        let health = self
            .client
            .health()
            .await
            .map_err(RegistryError::from_membus)?;
        let snap = self.open_snapshot().await?;
        let snapshot_seq = snap.snapshot_seq();

        let mut agents = Vec::new();
        let mut cursor = None;
        loop {
            let page = snap.list_by_state(None, cursor, MAX_PAGE_LIMIT).await?;
            agents.extend(page.items);
            if !page.truncated {
                break;
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let _ = snap.close().await;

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
    pub async fn acquire_lease(
        &self,
        resource: &str,
        holder: &str,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, RegistryError> {
        let fence_key = lease_fence_key(resource)?;
        let grant = self
            .client
            .acquire_lease(&self.namespace, resource, holder, ttl_ms)
            .await
            .map_err(RegistryError::from_membus)?;
        self.advance_lease_fence(&fence_key, grant.generation)
            .await?;
        Ok(grant)
    }

    async fn advance_lease_fence(
        &self,
        fence_key: &[u8],
        generation: u64,
    ) -> Result<(), RegistryError> {
        for _ in 0..8 {
            let existing = self
                .client
                .get(&self.namespace, fence_key)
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
                    if persisted >= generation {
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
            match self.client.commit_tx(guards, mutations, self.ack).await {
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
        self.client
            .renew_lease(
                &self.namespace,
                &grant.resource,
                &grant.holder,
                grant.generation,
                &grant.token,
                ttl_ms,
            )
            .await
            .map_err(RegistryError::from_membus)
    }

    /// Release an active fenced lease while preserving monotonic generation history.
    pub async fn release_lease(&self, grant: &LeaseGrant) -> Result<(), RegistryError> {
        self.validate_grant_namespace(grant)?;
        self.client
            .release_lease(
                &self.namespace,
                &grant.resource,
                &grant.holder,
                grant.generation,
                &grant.token,
            )
            .await
            .map_err(RegistryError::from_membus)
    }

    /// Inspect public lease metadata; deliberately returns token-free [`LeaseInfo`].
    pub async fn inspect_lease(&self, resource: &str) -> Result<Option<LeaseInfo>, RegistryError> {
        self.client
            .inspect_lease(&self.namespace, resource)
            .await
            .map_err(RegistryError::from_membus)
    }

    /// Validate whether `grant` still holds an active unexpired lease.
    pub async fn validate_lease(&self, grant: &LeaseGrant) -> Result<bool, RegistryError> {
        self.validate_grant_namespace(grant)?;
        self.client
            .validate_lease(
                &self.namespace,
                &grant.resource,
                &grant.holder,
                grant.generation,
                &grant.token,
            )
            .await
            .map_err(RegistryError::from_membus)
    }

    async fn prepare_lease_fence(
        &self,
        grant: &LeaseGrant,
    ) -> Result<LeaseFenceGuard, RegistryError> {
        self.validate_grant_namespace(grant)?;
        let valid = self.validate_lease(grant).await?;
        if !valid {
            return Err(RegistryError::Conflict(format!(
                "lease '{}' generation {} is not active or token mismatch",
                grant.resource, grant.generation
            )));
        }

        let fence_key = lease_fence_key(&grant.resource)?;
        let existing = self
            .client
            .get(&self.namespace, &fence_key)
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
                let persisted_gen = u64::from_be_bytes(arr);
                if grant.generation < persisted_gen {
                    return Err(RegistryError::Conflict(format!(
                        "stale lease generation {} < persisted fence {}",
                        grant.generation, persisted_gen
                    )));
                }
                ExpectedVersion::Version(rec.meta.version)
            }
            None => ExpectedVersion::Absent,
        };

        Ok(LeaseFenceGuard {
            fence_key,
            expected,
            generation: grant.generation,
        })
    }

    async fn commit_record(
        &self,
        key: &[u8],
        expected_version: ExpectedVersion,
        record: AgentRecord,
        fence: Option<LeaseFenceGuard>,
    ) -> Result<VersionedAgent, RegistryError> {
        let encoded = serde_json::to_vec(&record)
            .map_err(|e| RegistryError::Corrupt(format!("agent record encode: {e}")))?;
        let indexes = build_index_mutations(&record)?;

        let mut guards = Vec::with_capacity(2);
        let mut mutations = Vec::with_capacity(2);

        if let Some(f) = fence {
            guards.push(VersionGuard {
                namespace: self.namespace.clone(),
                key: f.fence_key.clone(),
                expected: f.expected,
            });
            mutations.push(IndexedMutation {
                mutation: WriteMutation {
                    namespace: self.namespace.clone(),
                    key: f.fence_key,
                    op: MutationOp::Put {
                        value: f.generation.to_be_bytes().to_vec(),
                    },
                },
                indexes: None,
                search_op: None,
            });
        }

        guards.push(VersionGuard {
            namespace: self.namespace.clone(),
            key: key.to_vec(),
            expected: expected_version,
        });
        let agent_mutation_idx = mutations.len();
        mutations.push(IndexedMutation {
            mutation: WriteMutation {
                namespace: self.namespace.clone(),
                key: key.to_vec(),
                op: MutationOp::Put { value: encoded },
            },
            indexes: Some(indexes),
            search_op: None,
        });

        let commit = self
            .client
            .commit_indexed_tx(guards, mutations, self.ack)
            .await
            .map_err(RegistryError::from_membus)?;

        let kv_version = *commit
            .versions
            .get(agent_mutation_idx)
            .ok_or_else(|| RegistryError::Corrupt("missing committed version".to_owned()))?;

        Ok(VersionedAgent { kv_version, record })
    }
}

struct LeaseFenceGuard {
    fence_key: Vec<u8>,
    expected: ExpectedVersion,
    generation: u64,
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

    /// O(log N) lookup by OS process identity pinned to this MVCC snapshot.
    pub async fn by_process(
        &self,
        pid: u32,
        creation_filetime: Option<u64>,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        if pid == 0 {
            return Err(RegistryError::ProcessUnknown(
                "pid must be non-zero".to_owned(),
            ));
        }
        let filter = OrderedKeyFilter::Prefix(encode_pid_prefix(pid, creation_filetime));
        self.query_and_hydrate(IDX_BY_PID, filter, after_cursor, limit)
            .await
    }

    /// O(log N) paginated list across all states or one [`AgentState`] pinned to this snapshot.
    pub async fn list_by_state(
        &self,
        state: Option<AgentState>,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        let filter = match state {
            Some(s) => OrderedKeyFilter::Prefix(encode_state_prefix(s)),
            None => OrderedKeyFilter::All,
        };
        self.query_and_hydrate(IDX_BY_STATE, filter, after_cursor, limit)
            .await
    }

    /// O(log N) paginated query by tag key and optional exact canonical tag value pinned to this snapshot.
    pub async fn by_tag(
        &self,
        tag_key: &str,
        tag_value: Option<&str>,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<AgentPage, RegistryError> {
        if tag_key.is_empty() || tag_key.as_bytes().contains(&0) {
            return Err(RegistryError::InvalidArgument(
                "tag_key must be non-empty without NUL".to_owned(),
            ));
        }
        let filter = OrderedKeyFilter::Prefix(encode_tag_prefix(tag_key, tag_value));
        self.query_and_hydrate(IDX_BY_TAG, filter, after_cursor, limit)
            .await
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
        index_id: &str,
        filter: OrderedKeyFilter,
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
                index_id,
                OrderedQueryOptions {
                    filter,
                    after_cursor,
                    limit: clamped_limit,
                    max_bytes: 1024 * 1024,
                },
            )
            .await
            .map_err(RegistryError::from_membus)?;

        if idx_page.entries.is_empty() {
            return Ok(AgentPage {
                items: Vec::new(),
                next_cursor: idx_page.next_cursor,
                truncated: idx_page.truncated,
                snapshot_seq: idx_page.snapshot_seq,
            });
        }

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

        let mut items = Vec::with_capacity(records.len());
        for (hit, maybe_rec) in idx_page.entries.iter().zip(records) {
            let id = decode_agent_id(&hit.primary_key)?;
            let Some(stored) = maybe_rec else {
                return Err(RegistryError::Corrupt(format!(
                    "dangling index posting for agent '{id}'"
                )));
            };
            items.push(decode_stored_agent(&id, stored.meta.version, &stored.value)?);
        }

        Ok(AgentPage {
            items,
            next_cursor: idx_page.next_cursor,
            truncated: idx_page.truncated,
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
    /// Returns [`RegistryError::Gap`] if the backing commit log was trimmed past the
    /// subscription cursor or the server restarted with a new epoch. Call
    /// [`Self::resync_from_snapshot`] to re-establish a consistent baseline and resume.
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
                let rec: AgentRecord = serde_json::from_slice(bytes)
                    .map_err(|e| RegistryError::Corrupt(format!("signal value_hint decode: {e}")))?;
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

fn validate_register_request(req: &RegisterRequest) -> Result<Option<String>, RegistryError> {
    validate_id(&req.id)?;
    req.process.validate()?;
    validate_optional_fields(req.socket.as_deref(), req.codec_id.as_deref())?;
    validate_identity_policy_fields(
        req.logical_id.as_deref(),
        req.canonical_harness.as_deref(),
    )?;
    validate_tags(&req.tags)?;
    let normalized_harness = req
        .canonical_harness
        .as_deref()
        .map(canonicalize_harness);
    let req_policy = evaluate_headless_policy(
        req.headless_capable,
        normalized_harness.as_deref(),
        req.codec_id.as_deref(),
        &req.tags,
    );
    if req.headless_capable && !req_policy.headless_capable {
        return Err(RegistryError::InvalidArgument(format!(
            "headless execution is prohibited: {}",
            req_policy
                .denied_reason
                .unwrap_or_else(|| "headless_prohibited_harness".to_owned())
        )));
    }
    Ok(normalized_harness)
}

fn validate_register_preconditions(
    req: &RegisterRequest,
    existing: Option<&VersionedAgent>,
    fence: Option<&LeaseGrant>,
) -> Result<(), RegistryError> {
    if let Some(prev) = existing {
        if let Some(bound_resource) = &prev.record.lease_resource {
            match fence {
                None => {
                    return Err(RegistryError::Conflict(format!(
                        "agent '{}' is lease-fenced by '{bound_resource}'; fenced mutation required",
                        req.id
                    )));
                }
                Some(grant) => {
                    if grant.resource != *bound_resource {
                        return Err(RegistryError::Conflict(format!(
                            "lease resource mismatch for agent '{}': expected '{bound_resource}', got '{}'",
                            req.id, grant.resource
                        )));
                    }
                    if let Some(prev_gen) = prev.record.lease_generation {
                        if grant.generation < prev_gen {
                            return Err(RegistryError::Conflict(format!(
                                "stale lease generation {} < agent fence {prev_gen}",
                                grant.generation
                            )));
                        }
                    }
                }
            }
        }
    }
    if let Some(expected_kv) = req.expected_kv_version {
        let actual_kv = existing.map_or(0, |v| v.kv_version);
        if actual_kv != expected_kv {
            return Err(RegistryError::Conflict(format!(
                "expected kv_version {expected_kv}, actual {actual_kv}"
            )));
        }
    }
    if let Some(expected_rev) = req.expected_revision {
        let actual_rev = existing.map_or(0, |v| v.record.revision);
        if actual_rev != expected_rev {
            return Err(RegistryError::Conflict(format!(
                "expected revision {expected_rev}, actual {actual_rev}"
            )));
        }
    }
    Ok(())
}

fn apply_host_supersession(
    record: &mut AgentRecord,
    new_process: ProcessIdentity,
) -> Result<(), RegistryError> {
    let former_hosts: BTreeSet<ProcessIdentity> = record
        .registrations
        .iter()
        .filter(|r| r.kind == RegistrationKind::Host && r.process != new_process)
        .map(|r| r.process)
        .collect();
    if former_hosts.is_empty() {
        return Ok(());
    }
    for former in &former_hosts {
        let any_recorded_up = record.registrations.iter().any(|r| {
            r.kind == RegistrationKind::Host && r.process == *former && r.state == AgentState::Up
        });
        if any_recorded_up && !matches!(probe_process(*former), ProcessProbe::Down(_)) {
            return Err(RegistryError::Conflict(
                "live_or_unknown_host_conflict".to_owned(),
            ));
        }
    }
    record.generation = record
        .generation
        .checked_add(1)
        .ok_or_else(|| RegistryError::Capacity("generation overflow".to_owned()))?;
    record
        .registrations
        .retain(|r| r.kind == RegistrationKind::Launcher && r.state == AgentState::Up);
    Ok(())
}

fn resolve_register_policy(
    record: &AgentRecord,
    req: &RegisterRequest,
    kind: RegistrationKind,
    reg_id: &str,
    new_entry: &RegistrationEntry,
    normalized_harness: Option<String>,
) -> Result<(Option<String>, Option<String>, HeadlessPolicy), RegistryError> {
    let existing_has_up = record.registrations.iter().any(|r| r.state == AgentState::Up);
    if existing_has_up
        && record
            .canonical_harness
            .as_deref()
            .is_some_and(is_headless_prohibited_harness)
    {
        if req.headless_capable {
            return Err(RegistryError::InvalidArgument(
                "headless execution is prohibited: existing active prohibited harness cannot be elevated"
                    .to_owned(),
            ));
        }
        if let Some(ref incoming) = normalized_harness {
            if !is_headless_prohibited_harness(incoming) {
                return Err(RegistryError::InvalidArgument(format!(
                    "cannot overwrite active prohibited canonical_harness with '{incoming}'"
                )));
            }
        }
    }

    let next_logical_id = req.logical_id.clone().or_else(|| record.logical_id.clone());
    let next_harness = normalized_harness.or_else(|| record.canonical_harness.clone());

    let mut preview_regs = record.registrations.clone();
    if let Some(pos) = preview_regs
        .iter()
        .position(|r| r.registration_id == reg_id)
    {
        preview_regs[pos] = new_entry.clone();
    } else {
        preview_regs.push(new_entry.clone());
    }
    let has_live_host_after = preview_regs
        .iter()
        .any(|r| r.kind == RegistrationKind::Host && r.state == AgentState::Up);
    let next_codec_preview = if kind == RegistrationKind::Host || !has_live_host_after {
        if record.process != req.process || req.codec_id.is_some() {
            req.codec_id.as_deref()
        } else {
            record.codec_id.as_deref()
        }
    } else {
        record.codec_id.as_deref()
    };

    let merged_tags_preview = AgentRecord::merged_tags(&preview_regs);
    let final_policy = evaluate_record_headless_policy(
        req.headless_capable,
        next_harness.as_deref(),
        next_codec_preview,
        &merged_tags_preview,
        &preview_regs,
    );
    if req.headless_capable && !final_policy.headless_capable {
        return Err(RegistryError::InvalidArgument(format!(
            "headless execution is prohibited: {}",
            final_policy
                .denied_reason
                .unwrap_or_else(|| "headless_prohibited_harness".to_owned())
        )));
    }
    Ok((next_logical_id, next_harness, final_policy))
}
