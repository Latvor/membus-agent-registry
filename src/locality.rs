//! Per-agent context locality, witnessed bridge hops and Zone-of-Influence collision advisories.
//!
//! Each registered agent may carry one [`AgentLocality`] record bound to its current agent
//! generation: the home neighborhood its context is anchored in, its recent cross-neighborhood
//! [`BridgeHop`](crate::BridgeHop)s, home versus cross-neighborhood read counts (`locality_ratio`) and its active
//! [`ZoneOfInfluence`]. Every write is one `commit_indexed_tx` guarded by the agent record's
//! version (the agent must still be live in the same generation) and the locality record's
//! version, maintaining the `locality_by_home`, `zone_by_home` and `zone_by_cell` indexes.
//!
//! A bridge hop is accepted only after the claimed directed edge and the memberships of both
//! endpoints are read from a caller-named Membus graph index at a pinned snapshot; a claim
//! the graph does not witness fails with [`RegistryError::Unwitnessed`] and records nothing.

use membus::{
    Ack, ExpectedVersion, IndexedMutation, MutationOp, ScanOptions, VersionGuard, WriteMutation,
};

mod collisions;
mod views;
mod witness;

pub use collisions::MAX_CELL_POSTINGS;

use crate::registry::AgentRegistryV2;
use crate::types::{
    agent_key, build_locality_index_mutations, locality_home_batch_key, locality_home_batch_prefix,
    locality_hop_receipt_key, locality_hop_receipt_prefix, locality_key, validate_locality_id,
    AgentLocality, AgentState, BridgeHopClaim, BridgeHopReceipt, BridgeWitnessGraph,
    HomeReadBatchReceipt, RegistryError, VersionedAgent, VersionedLocality, ZoneOfInfluence,
    MAX_PAGE_LIMIT,
};

const MAX_LOCALITY_CAS_RETRIES: usize = 8;
const RECEIPT_SCAN_MAX_BYTES: usize = 1024 * 1024;

impl AgentRegistryV2 {
    /// Point-read the stored locality record for `agent_id` (any generation).
    pub async fn locality(
        &self,
        agent_id: &str,
    ) -> Result<Option<VersionedLocality>, RegistryError> {
        let key = locality_key(agent_id)?;
        let Some(stored) = self.retry_busy(|| self.client().get(self.namespace(), &key))
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        decode_locality(agent_id, stored.meta.version, &stored.value).map(Some)
    }

    /// Bind (or move) the agent's home neighborhood.
    ///
    /// Telemetry is home-relative: binding a new home neighborhood (or moving an existing
    /// binding to a different home neighborhood) starts fresh read counts, recent bridge hops,
    /// and active zone while advancing `revision` monotonically. Telemetry of an earlier agent
    /// generation is replaced, never inherited.
    pub async fn bind_home_neighborhood(
        &self,
        agent_id: &str,
        home_neighborhood_id: &str,
        now_ms: u64,
    ) -> Result<VersionedLocality, RegistryError> {
        validate_locality_id("home_neighborhood_id", home_neighborhood_id)?;
        self.update_locality(agent_id, now_ms, |current, generation| match current {
            Some(c) if c.home_neighborhood_id == home_neighborhood_id => Ok(None),
            Some(mut c) => {
                c.move_home(home_neighborhood_id.to_owned());
                Ok(Some(c))
            }
            None => Ok(Some(AgentLocality::new(
                agent_id,
                generation,
                home_neighborhood_id.to_owned(),
                now_ms,
            ))),
        })
        .await
    }

    /// Set (`Some`) or retire (`None`) the agent's active Zone of Influence.
    pub async fn set_zone_of_influence(
        &self,
        agent_id: &str,
        zone: Option<ZoneOfInfluence>,
        now_ms: u64,
    ) -> Result<VersionedLocality, RegistryError> {
        if let Some(zone) = &zone {
            zone.validate()?;
        }
        self.update_locality(agent_id, now_ms, |current, _| {
            let mut c = require_bound(agent_id, current)?;
            if c.zone_of_influence == zone {
                return Ok(None);
            }
            c.zone_of_influence = zone.clone();
            Ok(Some(c))
        })
        .await
    }

    /// Count `reads` authorized reads inside the agent's home neighborhood.
    ///
    /// Without a batch identifier this operation is at-least-once across caller retries after
    /// an ambiguous commit outcome. Callers requiring an exactly-once replay barrier should use
    /// [`Self::record_home_reads_idempotent`].
    pub async fn record_home_reads(
        &self,
        agent_id: &str,
        reads: u64,
        now_ms: u64,
    ) -> Result<VersionedLocality, RegistryError> {
        if reads == 0 {
            return Err(RegistryError::InvalidArgument(
                "home reads must be positive".to_owned(),
            ));
        }
        self.update_locality(agent_id, now_ms, |current, _| {
            let mut c = require_bound(agent_id, current)?;
            c.home_reads = c
                .home_reads
                .checked_add(reads)
                .ok_or_else(|| RegistryError::Capacity("home_reads overflow".to_owned()))?;
            Ok(Some(c))
        })
        .await
    }

    /// Count `reads` authorized home reads with an exactly-once `batch_id` replay barrier.
    ///
    /// Replaying the same `(batch_id, reads)` in the same home neighborhood and agent generation
    /// returns the stored record unchanged without double-counting. Reusing `batch_id` with
    /// different `reads` or after moving home fails with [`RegistryError::Conflict`].
    pub async fn record_home_reads_idempotent(
        &self,
        agent_id: &str,
        batch_id: &str,
        reads: u64,
        now_ms: u64,
    ) -> Result<VersionedLocality, RegistryError> {
        validate_locality_id("batch_id", batch_id)?;
        if reads == 0 {
            return Err(RegistryError::InvalidArgument(
                "home reads must be positive".to_owned(),
            ));
        }
        let key = locality_key(agent_id)?;
        for _ in 0..MAX_LOCALITY_CAS_RETRIES {
            let agent = self.live_agent(agent_id).await?;
            let generation = agent.record.generation;
            let current = self
                .locality(agent_id)
                .await?
                .filter(|s| s.locality.agent_generation == generation)
                .ok_or_else(|| unbound(agent_id))?;
            let receipt_key = locality_home_batch_key(agent_id, generation, batch_id)?;
            if let Some(existing) = self.read_home_batch_receipt(&receipt_key).await? {
                if existing.home_neighborhood_id == current.locality.home_neighborhood_id
                    && existing.reads == reads
                {
                    return Ok(current);
                }
                return Err(RegistryError::Conflict(format!(
                    "home read batch '{batch_id}' was already recorded with different content"
                )));
            }
            let mut next = current.locality.clone();
            next.home_reads = next
                .home_reads
                .checked_add(reads)
                .ok_or_else(|| RegistryError::Capacity("home_reads overflow".to_owned()))?;
            next.seal(now_ms)?;
            next.validate(agent_id)?;
            let receipt = HomeReadBatchReceipt {
                home_neighborhood_id: next.home_neighborhood_id.clone(),
                reads,
            };
            let receipt_bytes = serde_json::to_vec(&receipt)
                .map_err(|e| RegistryError::Corrupt(format!("home batch receipt encode: {e}")))?;
            match self
                .commit_locality(
                    &agent,
                    &key,
                    ExpectedVersion::Version(current.kv_version),
                    &next,
                    Some((receipt_key, receipt_bytes)),
                )
                .await
            {
                Ok(kv_version) => {
                    return Ok(VersionedLocality {
                        kv_version,
                        locality: next,
                    })
                }
                Err(RegistryError::Conflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(RegistryError::Conflict(format!(
            "locality CAS retries exhausted for '{agent_id}'"
        )))
    }

    /// Record one completed hop from the agent's home over a witnessed cross-neighborhood edge.
    ///
    /// The edge `source -[predicate]-> destination`, `source -[membership]-> home` and
    /// `destination -[membership]-> to_neighborhood` must all be present in `graph` at one
    /// pinned snapshot, else [`RegistryError::Unwitnessed`]. Replaying an identical claim
    /// (same `hop_id`) returns the record unchanged even after the hop ages out of the
    /// 32-entry `bridge_hops` window; reusing a `hop_id` for different content or a different
    /// home neighborhood fails with [`RegistryError::Conflict`].
    pub async fn record_bridge_hop(
        &self,
        agent_id: &str,
        graph: &BridgeWitnessGraph,
        claim: BridgeHopClaim,
    ) -> Result<VersionedLocality, RegistryError> {
        graph.validate()?;
        claim.validate()?;
        let bound = self.bound_locality(agent_id).await?;
        let bound_receipt_key =
            locality_hop_receipt_key(agent_id, bound.locality.agent_generation, &claim.hop_id)?;
        if let Some(receipt) = self.read_hop_receipt(&bound_receipt_key).await? {
            return replay(
                receipt.matches_claim(&bound.locality.home_neighborhood_id, &claim),
                &claim.hop_id,
            )
            .map(|()| bound);
        }
        if let Some(prior) = bound
            .locality
            .bridge_hops
            .iter()
            .find(|hop| hop.hop_id == claim.hop_id)
        {
            return replay(prior.matches_claim(&claim), &claim.hop_id).map(|()| bound);
        }
        let home = bound.locality.home_neighborhood_id;
        let edge = witness::witness_bridge_edge(self, graph, &home, &claim).await?;
        let hop = claim.clone().into_hop(home.clone(), edge);
        let receipt = BridgeHopReceipt::from_claim(home.clone(), &claim);
        let receipt_bytes = serde_json::to_vec(&receipt)
            .map_err(|e| RegistryError::Corrupt(format!("hop receipt encode: {e}")))?;

        let key = locality_key(agent_id)?;
        for _ in 0..MAX_LOCALITY_CAS_RETRIES {
            let agent = self.live_agent(agent_id).await?;
            let generation = agent.record.generation;
            let current = self
                .locality(agent_id)
                .await?
                .filter(|s| s.locality.agent_generation == generation)
                .ok_or_else(|| unbound(agent_id))?;
            if current.locality.home_neighborhood_id != home {
                return Err(RegistryError::Conflict(format!(
                    "agent '{agent_id}' moved home while hop '{}' was witnessed",
                    claim.hop_id
                )));
            }
            let receipt_key = locality_hop_receipt_key(agent_id, generation, &claim.hop_id)?;
            if let Some(existing) = self.read_hop_receipt(&receipt_key).await? {
                return replay(existing.matches_claim(&home, &claim), &claim.hop_id)
                    .map(|()| current);
            }
            if let Some(prior) = current
                .locality
                .bridge_hops
                .iter()
                .find(|h| h.hop_id == claim.hop_id)
            {
                return replay(prior.matches_claim(&claim), &claim.hop_id).map(|()| current);
            }
            let mut next = current.locality.clone();
            next.push_hop(hop.clone())?;
            next.seal(claim.observed_at_ms)?;
            next.validate(agent_id)?;
            match self
                .commit_locality(
                    &agent,
                    &key,
                    ExpectedVersion::Version(current.kv_version),
                    &next,
                    Some((receipt_key, receipt_bytes.clone())),
                )
                .await
            {
                Ok(kv_version) => {
                    return Ok(VersionedLocality {
                        kv_version,
                        locality: next,
                    })
                }
                Err(RegistryError::Conflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(RegistryError::Conflict(format!(
            "locality CAS retries exhausted for '{agent_id}'"
        )))
    }

    /// Delete the agent's locality record, replay receipts, and postings. Returns `false` if absent.
    pub async fn clear_locality(&self, agent_id: &str) -> Result<bool, RegistryError> {
        let Some(stored) = self.locality(agent_id).await? else {
            return Ok(false);
        };
        let key = locality_key(agent_id)?;
        self.retry_busy(|| {
            self.client().remove_indexed(
                self.namespace(),
                &key,
                self.ack(),
                ExpectedVersion::Version(stored.kv_version),
                None,
            )
        })
        .await
        .map_err(RegistryError::from_membus)?;
        self.clear_receipt_prefix(&locality_hop_receipt_prefix(agent_id)?)
            .await?;
        self.clear_receipt_prefix(&locality_home_batch_prefix(agent_id)?)
            .await?;
        Ok(true)
    }

    async fn read_hop_receipt(
        &self,
        key: &[u8],
    ) -> Result<Option<BridgeHopReceipt>, RegistryError> {
        let Some(stored) = self.retry_busy(|| self.client().get(self.namespace(), key))
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&stored.value)
            .map(Some)
            .map_err(|e| RegistryError::Corrupt(format!("hop receipt json decode: {e}")))
    }

    async fn read_home_batch_receipt(
        &self,
        key: &[u8],
    ) -> Result<Option<HomeReadBatchReceipt>, RegistryError> {
        let Some(stored) = self.retry_busy(|| self.client().get(self.namespace(), key))
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&stored.value)
            .map(Some)
            .map_err(|e| RegistryError::Corrupt(format!("home batch receipt json decode: {e}")))
    }

    async fn clear_receipt_prefix(&self, prefix: &[u8]) -> Result<(), RegistryError> {
        let mut after_key = None;
        loop {
            let page = self.retry_busy(|| {
                self.client().scan_prefix(
                    self.namespace(),
                    prefix,
                    ScanOptions {
                        after_key: after_key.clone(),
                        limit: MAX_PAGE_LIMIT,
                        max_bytes: RECEIPT_SCAN_MAX_BYTES,
                    },
                    None,
                )
            })
            .await
            .map_err(RegistryError::from_membus)?;
            for rec in &page.records {
                let _ = self.retry_busy(|| {
                    self.client().remove_indexed(
                        self.namespace(),
                        &rec.key,
                        self.ack(),
                        ExpectedVersion::Version(rec.meta.version),
                        None,
                    )
                })
                .await;
            }
            after_key = page.next_cursor.filter(|_| page.truncated);
            if after_key.is_none() {
                break;
            }
        }
        Ok(())
    }

    /// The locality record bound to a live agent's current generation.
    async fn bound_locality(&self, agent_id: &str) -> Result<VersionedLocality, RegistryError> {
        let agent = self.live_agent(agent_id).await?;
        self.locality(agent_id)
            .await?
            .filter(|l| l.locality.agent_generation == agent.record.generation)
            .ok_or_else(|| unbound(agent_id))
    }

    async fn live_agent(&self, agent_id: &str) -> Result<VersionedAgent, RegistryError> {
        let agent = self
            .get(agent_id)
            .await?
            .ok_or_else(|| RegistryError::NotFound(agent_id.to_owned()))?;
        if agent.record.state == AgentState::Down {
            return Err(RegistryError::Conflict(format!(
                "agent '{agent_id}' is down; locality telemetry needs a live agent"
            )));
        }
        Ok(agent)
    }

    /// CAS-update the locality record of a live agent's current generation.
    ///
    /// `change` receives the current-generation record (if any) and the agent generation and
    /// returns the next record, or `None` to leave the stored record unchanged.
    async fn update_locality<F>(
        &self,
        agent_id: &str,
        now_ms: u64,
        mut change: F,
    ) -> Result<VersionedLocality, RegistryError>
    where
        F: FnMut(Option<AgentLocality>, u64) -> Result<Option<AgentLocality>, RegistryError>,
    {
        let key = locality_key(agent_id)?;
        for _ in 0..MAX_LOCALITY_CAS_RETRIES {
            let agent = self.live_agent(agent_id).await?;
            let stored = self.locality(agent_id).await?;
            let expected = stored.as_ref().map_or(ExpectedVersion::Absent, |s| {
                ExpectedVersion::Version(s.kv_version)
            });
            let generation = agent.record.generation;
            let current = stored.filter(|s| s.locality.agent_generation == generation);
            let Some(mut next) = change(current.as_ref().map(|c| c.locality.clone()), generation)?
            else {
                return current.ok_or_else(|| unbound(agent_id));
            };
            next.seal(now_ms)?;
            next.validate(agent_id)?;
            match self
                .commit_locality(&agent, &key, expected, &next, None)
                .await
            {
                Ok(kv_version) => {
                    return Ok(VersionedLocality {
                        kv_version,
                        locality: next,
                    })
                }
                Err(RegistryError::Conflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(RegistryError::Conflict(format!(
            "locality CAS retries exhausted for '{agent_id}'"
        )))
    }

    async fn commit_locality(
        &self,
        agent: &VersionedAgent,
        key: &[u8],
        expected: ExpectedVersion,
        locality: &AgentLocality,
        receipt: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<u64, RegistryError> {
        let namespace = self.namespace().to_owned();
        let value = serde_json::to_vec(locality)
            .map_err(|e| RegistryError::Corrupt(format!("locality record encode: {e}")))?;
        let has_receipt = receipt.is_some();
        let mut guards = vec![
            VersionGuard {
                namespace: namespace.clone(),
                key: agent_key(&agent.record.id)?,
                expected: ExpectedVersion::Version(agent.kv_version),
            },
            VersionGuard {
                namespace: namespace.clone(),
                key: key.to_vec(),
                expected,
            },
        ];
        let mut mutations = vec![IndexedMutation {
            mutation: WriteMutation {
                namespace: namespace.clone(),
                key: key.to_vec(),
                op: MutationOp::Put { value },
            },
            indexes: Some(build_locality_index_mutations(locality)?),
            search_op: None,
        }];
        if let Some((receipt_key, receipt_value)) = receipt {
            guards.push(VersionGuard {
                namespace: namespace.clone(),
                key: receipt_key.clone(),
                expected: ExpectedVersion::Absent,
            });
            mutations.push(IndexedMutation {
                mutation: WriteMutation {
                    namespace,
                    key: receipt_key,
                    op: MutationOp::Put {
                        value: receipt_value,
                    },
                },
                indexes: None,
                search_op: None,
            });
        }
        let ack = if locality.bridge_hops.is_empty() && !has_receipt {
            self.ack()
        } else {
            // Other agents act on witnessed hops and replay receipts; make them durable.
            Ack::Flush
        };
        let commit = self.retry_busy(|| {
            self.client()
                .commit_indexed_tx(guards.clone(), mutations.clone(), ack)
        })
        .await
        .map_err(RegistryError::from_membus)?;
        commit
            .versions
            .first()
            .copied()
            .ok_or_else(|| RegistryError::Corrupt("missing committed locality version".to_owned()))
    }
}

fn require_bound(
    agent_id: &str,
    current: Option<AgentLocality>,
) -> Result<AgentLocality, RegistryError> {
    current.ok_or_else(|| unbound(agent_id))
}

fn unbound(agent_id: &str) -> RegistryError {
    RegistryError::NotFound(format!(
        "no home neighborhood bound for the current generation of agent '{agent_id}'"
    ))
}

fn replay(identical: bool, hop_id: &str) -> Result<(), RegistryError> {
    if identical {
        Ok(())
    } else {
        Err(RegistryError::Conflict(format!(
            "hop_id '{hop_id}' was already recorded with different content"
        )))
    }
}

pub(crate) fn decode_locality(
    agent_id: &str,
    kv_version: u64,
    bytes: &[u8],
) -> Result<VersionedLocality, RegistryError> {
    let locality = AgentLocality::from_stored_bytes(bytes)?;
    locality.validate(agent_id)?;
    Ok(VersionedLocality {
        kv_version,
        locality,
    })
}
