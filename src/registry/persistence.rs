//! Persist agent records and their indexes under Membus version and lease guards.

use membus::{
    Ack, ExpectedVersion, IndexedMutation, LeaseGrant, LeaseGuard, MembusError, MutationOp,
    VersionGuard, WriteMutation,
};

use super::{decode_stored_agent, AgentRegistryV2};
use crate::types::{
    agent_key, build_index_mutations, lease_fence_key, AgentRecord, RegistryError, VersionedAgent,
};

impl AgentRegistryV2 {
    /// Point-read the current committed [`VersionedAgent`] for `agent_id`.
    pub async fn get(&self, agent_id: &str) -> Result<Option<VersionedAgent>, RegistryError> {
        let key = agent_key(agent_id)?;
        let Some(stored) = self.retry_busy(|| self.client.get(&self.namespace, &key))
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        decode_stored_agent(agent_id, stored.meta.version, &stored.value).map(Some)
    }

    /// Delete an agent record and atomically retract all of its `by_pid`/`by_state`/`by_tag` postings.
    pub async fn delete_agent(
        &self,
        agent_id: &str,
        expected_kv_version: ExpectedVersion,
    ) -> Result<(), RegistryError> {
        let key = agent_key(agent_id)?;
        self.retry_busy(|| {
            self.client
                .remove_indexed(&self.namespace, &key, self.ack, expected_kv_version, None)
        })
        .await
        .map_err(RegistryError::from_membus)?;
        Ok(())
    }

    /// Validate whether `grant` still holds an active unexpired lease.
    pub async fn validate_lease(&self, grant: &LeaseGrant) -> Result<bool, RegistryError> {
        self.validate_grant_namespace(grant)?;
        self.retry_busy(|| {
            self.client.validate_lease(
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

    pub(super) async fn prepare_lease_fence(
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
        let existing = self.retry_busy(|| self.client.get(&self.namespace, &fence_key))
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
            lease_guard: LeaseGuard::from_grant(grant),
        })
    }

    pub(super) async fn commit_record(
        &self,
        key: &[u8],
        expected_version: ExpectedVersion,
        record: AgentRecord,
        fence: Option<LeaseFenceGuard>,
    ) -> Result<VersionedAgent, RegistryError> {
        let ack = if record.registrations.iter().any(|entry| {
            entry.compute_continuation.is_some() || entry.caller_exit_custody.is_some()
        }) {
            Ack::Flush
        } else {
            self.ack
        };
        self.commit_record_inner(key, expected_version, record, fence, Vec::new(), ack)
            .await
    }

    /// Commit an `agent/<hex_id>` record through the single registry committer with caller-supplied
    /// auxiliary version guards and explicit acknowledgement durability.
    pub(crate) async fn commit_record_guarded(
        &self,
        key: &[u8],
        expected_version: ExpectedVersion,
        record: AgentRecord,
        extra_guards: Vec<VersionGuard>,
        ack: Ack,
    ) -> Result<VersionedAgent, RegistryError> {
        self.commit_record_inner(key, expected_version, record, None, extra_guards, ack)
            .await
    }

    async fn commit_record_inner(
        &self,
        key: &[u8],
        expected_version: ExpectedVersion,
        record: AgentRecord,
        fence: Option<LeaseFenceGuard>,
        extra_guards: Vec<VersionGuard>,
        ack: Ack,
    ) -> Result<VersionedAgent, RegistryError> {
        record.validate(&record.id)?;
        let encoded = serde_json::to_vec(&record)
            .map_err(|e| RegistryError::Corrupt(format!("agent record encode: {e}")))?;
        let indexes = build_index_mutations(&record)?;

        let mut guards = Vec::with_capacity(1 + extra_guards.len() + usize::from(fence.is_some()));
        let mut mutations = Vec::with_capacity(2);
        let mut lease_guards = Vec::with_capacity(1);

        if let Some(f) = fence {
            lease_guards.push(f.lease_guard);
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

        guards.extend(extra_guards);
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

        let commit = self.retry_busy(|| async {
            if lease_guards.is_empty() {
                self.client
                    .commit_indexed_tx(guards.clone(), mutations.clone(), ack)
                    .await
            } else {
                self.client
                    .commit_indexed_tx_with_leases(
                        guards.clone(),
                        lease_guards.clone(),
                        mutations.clone(),
                        ack,
                    )
                    .await
            }
        })
        .await
        .map_err(RegistryError::from_membus)?;

        let kv_version = *commit
            .versions
            .get(agent_mutation_idx)
            .ok_or_else(|| RegistryError::Corrupt("missing committed version".to_owned()))?;

        Ok(VersionedAgent { kv_version, record })
    }
}

/// Total time one call may spend repeating busy refusals before the error is returned.
const BUSY_RETRY_BUDGET_MS: u64 = 2_000;
/// Longest single wait between busy repeats, whatever the server hints.
const BUSY_RETRY_CEILING_MS: u64 = 100;

impl AgentRegistryV2 {
    /// Repeat `call` while Membus answers with back-pressure, waiting the server's retry hint.
    ///
    /// A busy refusal is issued before the operation takes effect, and every registry write
    /// carries version or lease guards, so repeating it cannot apply it twice. After the
    /// budget the last busy error is returned unchanged.
    pub(crate) async fn retry_busy<T, F, Fut>(&self, mut call: F) -> Result<T, MembusError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, MembusError>>,
    {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(BUSY_RETRY_BUDGET_MS);
        loop {
            match call().await {
                Err(MembusError::Busy { retry_after_ms, .. })
                    if self.busy_retry && std::time::Instant::now() < deadline =>
                {
                    let wait = u64::from(retry_after_ms).clamp(1, BUSY_RETRY_CEILING_MS);
                    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                }
                other => return other,
            }
        }
    }
}

pub(super) struct LeaseFenceGuard {
    fence_key: Vec<u8>,
    expected: ExpectedVersion,
    generation: u64,
    lease_guard: LeaseGuard,
}
