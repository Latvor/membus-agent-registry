//! Per-agent context locality, witnessed bridge hops and Zone-of-Influence collision advisories.
//!
//! Each registered agent may carry one [`AgentLocality`] record bound to its current agent
//! generation: the home neighborhood its context is anchored in, its recent cross-neighborhood
//! [`BridgeHop`]s, home versus cross-neighborhood read counts (`locality_ratio`) and its active
//! [`ZoneOfInfluence`]. Every write is one `commit_indexed_tx` guarded by the agent record's
//! version (the agent must still be live in the same generation) and the locality record's
//! version, maintaining the `locality_by_home`, `zone_by_home` and `zone_by_cell` indexes.
//!
//! A bridge hop is accepted only after the claimed directed edge and the memberships of both
//! endpoints are read from a caller-named Membus graph index at a pinned snapshot; a claim
//! the graph does not witness fails with [`RegistryError::Unwitnessed`] and records nothing.

use membus::{Ack, ExpectedVersion, IndexedMutation, MutationOp, VersionGuard, WriteMutation};

mod collisions;
mod views;
mod witness;

pub use collisions::MAX_CELL_POSTINGS;

use crate::registry::AgentRegistryV2;
use crate::types::{
    agent_key, build_locality_index_mutations, locality_key, validate_locality_id, AgentLocality,
    AgentState, BridgeHopClaim, BridgeWitnessGraph, RegistryError, VersionedAgent,
    VersionedLocality, ZoneOfInfluence,
};

const MAX_LOCALITY_CAS_RETRIES: usize = 8;

impl AgentRegistryV2 {
    /// Point-read the stored locality record for `agent_id` (any generation).
    pub async fn locality(
        &self,
        agent_id: &str,
    ) -> Result<Option<VersionedLocality>, RegistryError> {
        let key = locality_key(agent_id)?;
        let Some(stored) = self
            .client()
            .get(self.namespace(), &key)
            .await
            .map_err(RegistryError::from_membus)?
        else {
            return Ok(None);
        };
        decode_locality(agent_id, stored.meta.version, &stored.value).map(Some)
    }

    /// Bind (or move) the agent's home neighborhood.
    ///
    /// The first binding in an agent generation starts fresh telemetry; telemetry of an
    /// earlier generation is replaced, never inherited.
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
                c.home_neighborhood_id = home_neighborhood_id.to_owned();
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

    /// Record one completed hop from the agent's home over a witnessed cross-neighborhood edge.
    ///
    /// The edge `source -[predicate]-> destination`, `source -[membership]-> home` and
    /// `destination -[membership]-> to_neighborhood` must all be present in `graph` at one
    /// pinned snapshot, else [`RegistryError::Unwitnessed`]. Replaying an identical claim
    /// (same `hop_id`) returns the record unchanged; reusing a `hop_id` for a different claim
    /// is a conflict while the original is among the recent hops.
    pub async fn record_bridge_hop(
        &self,
        agent_id: &str,
        graph: &BridgeWitnessGraph,
        claim: BridgeHopClaim,
    ) -> Result<VersionedLocality, RegistryError> {
        graph.validate()?;
        claim.validate()?;
        let bound = self.bound_locality(agent_id).await?;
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
        self.update_locality(agent_id, claim.observed_at_ms, |current, _| {
            let mut c = require_bound(agent_id, current)?;
            if c.home_neighborhood_id != home {
                return Err(RegistryError::Conflict(format!(
                    "agent '{agent_id}' moved home while hop '{}' was witnessed",
                    claim.hop_id
                )));
            }
            if let Some(prior) = c.bridge_hops.iter().find(|h| h.hop_id == claim.hop_id) {
                return replay(prior.matches_claim(&claim), &claim.hop_id).map(|()| None);
            }
            c.push_hop(hop.clone())?;
            Ok(Some(c))
        })
        .await
    }

    /// Delete the agent's locality record and its postings. Returns `false` if absent.
    pub async fn clear_locality(&self, agent_id: &str) -> Result<bool, RegistryError> {
        let Some(stored) = self.locality(agent_id).await? else {
            return Ok(false);
        };
        self.client()
            .remove_indexed(
                self.namespace(),
                &locality_key(agent_id)?,
                self.ack(),
                ExpectedVersion::Version(stored.kv_version),
                None,
            )
            .await
            .map_err(RegistryError::from_membus)?;
        Ok(true)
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
            match self.commit_locality(&agent, &key, expected, &next).await {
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
    ) -> Result<u64, RegistryError> {
        let namespace = self.namespace().to_owned();
        let value = serde_json::to_vec(locality)
            .map_err(|e| RegistryError::Corrupt(format!("locality record encode: {e}")))?;
        let guards = vec![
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
        let mutations = vec![IndexedMutation {
            mutation: WriteMutation {
                namespace,
                key: key.to_vec(),
                op: MutationOp::Put { value },
            },
            indexes: Some(build_locality_index_mutations(locality)?),
            search_op: None,
        }];
        let ack = if locality.bridge_hops.is_empty() {
            self.ack()
        } else {
            // Other agents act on witnessed hops; make them durable before reporting them.
            Ack::Flush
        };
        let commit = self
            .client()
            .commit_indexed_tx(guards, mutations, ack)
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
    let locality: AgentLocality = serde_json::from_slice(bytes)
        .map_err(|e| RegistryError::Corrupt(format!("locality record json decode: {e}")))?;
    locality.validate(agent_id)?;
    Ok(VersionedLocality {
        kv_version,
        locality,
    })
}
