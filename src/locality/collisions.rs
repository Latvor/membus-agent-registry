//! Zone-of-Influence collision advisories over a bounded, resumable page of subject agents.
//!
//! A page examines up to `limit` zone-bearing subjects in scope order (`zone_by_home`). For
//! each live subject it reads the `zone_by_cell` postings of its cells (shared across the
//! page), accumulates `sum(min)` per partner, and derives weighted Jaccard overlap from the
//! zone totals carried in each posting. Partners at or above the threshold are then checked
//! live (agent `Up` in the posting's generation, zone unexpired) at the same snapshot.
//!
//! Each pair is reported once: on the page of whichever agent the scope orders first, or on
//! the in-scope agent's page when the partner is homed outside the scope. A full traversal at
//! one snapshot ([`AgentSnapshot::collect_collision_advisories`]) therefore reports every
//! colliding pair exactly once.

use std::collections::BTreeMap;

use membus::{OrderedKeyFilter, OrderedQueryOptions};

use super::views::{no_progress, SliceScope, INDEX_PAGE_MAX_BYTES};
use crate::registry::{AgentRegistryV2, AgentSnapshot};
use crate::types::{
    agent_key, decode_agent_id, decode_locality_agent_id, encode_locality_prefix,
    encode_locality_sort_key, overlap_basis_points, AgentLocality, AgentRecord, AgentState,
    CollisionAdvisory, CollisionAdvisoryPage, CollisionScope, PageCursor, RegistryError,
    ZoneCellPosting, ZoneOfInfluence, IDX_ZONE_BY_CELL, IDX_ZONE_BY_HOME, MAX_PAGE_LIMIT,
};

/// Maximum `zone_by_cell` postings read for one cell (bounds a page's work on a hot cell).
pub const MAX_CELL_POSTINGS: usize = 4096;

struct Subject {
    locality: AgentLocality,
    zone: ZoneOfInfluence,
    sort_key: Vec<u8>,
}

struct PartnerOverlap {
    posting: ZoneCellPosting,
    shared_weight: u64,
    shared_cells: Vec<String>,
}

type CellCache = BTreeMap<String, Vec<ZoneCellPosting>>;

impl AgentSnapshot {
    /// One bounded page of collision advisories for `scope`, resuming after `cursor`.
    ///
    /// Zone expiry is evaluated at `now_ms`. Coverage counts subjects examined.
    pub async fn collision_advisories(
        &self,
        scope: &CollisionScope,
        cursor: Option<&PageCursor>,
        limit: usize,
        now_ms: u64,
    ) -> Result<CollisionAdvisoryPage, RegistryError> {
        scope.validate()?;
        let slice_scope = SliceScope {
            index_id: IDX_ZONE_BY_HOME,
            prefix: scope.index_prefix(),
            digest: scope.digest(self.namespace()),
            label: scope.label(),
        };
        let slice = self.index_slice(slice_scope, cursor, limit).await?;
        let localities = self.hydrate_localities(&slice.hits).await?;
        let mut subjects = Vec::with_capacity(localities.len());
        for (hit, versioned) in slice.hits.iter().zip(localities) {
            let locality = versioned.locality;
            let Some(zone) = locality.zone_of_influence.clone() else {
                return Err(RegistryError::Corrupt(format!(
                    "zone posting for agent '{}' without a zone",
                    locality.agent_id
                )));
            };
            if zone.is_active_at(now_ms) {
                subjects.push(Subject {
                    locality,
                    zone,
                    sort_key: hit.sort_key.clone(),
                });
            }
        }
        let live = self
            .live_generations(subjects.iter().map(|s| s.locality.agent_id.clone()))
            .await?;
        let mut cells = CellCache::new();
        let mut advisories = Vec::new();
        for subject in &subjects {
            let id = &subject.locality.agent_id;
            if live.get(id) != Some(&subject.locality.agent_generation) {
                continue;
            }
            advisories.extend(
                self.subject_advisories(scope, subject, now_ms, &mut cells)
                    .await?,
            );
        }
        Ok(CollisionAdvisoryPage {
            scope: scope.label(),
            threshold_bp: scope.threshold_bp,
            evaluated_at_ms: now_ms,
            advisories,
            next_cursor: slice.next_cursor,
            truncated: slice.coverage.truncated,
            covered_count: slice.coverage.covered_count,
            total_or_more: slice.coverage.total_or_more,
            snapshot_seq: slice.snapshot_seq,
        })
    }

    /// Every collision advisory in `scope` at this snapshot (complete coverage or an error).
    pub async fn collect_collision_advisories(
        &self,
        scope: &CollisionScope,
        now_ms: u64,
    ) -> Result<CollisionAdvisoryPage, RegistryError> {
        let mut page = self
            .collision_advisories(scope, None, MAX_PAGE_LIMIT, now_ms)
            .await?;
        while let Some(cursor) = page.next_cursor.take() {
            let next = self
                .collision_advisories(scope, Some(&cursor), MAX_PAGE_LIMIT, now_ms)
                .await?;
            if next.covered_count <= page.covered_count {
                return Err(no_progress(&page.scope, page.covered_count));
            }
            page.advisories.extend(next.advisories);
            page.next_cursor = next.next_cursor;
            page.truncated = next.truncated;
            page.covered_count = next.covered_count;
            page.total_or_more = next.total_or_more;
        }
        Ok(page)
    }

    async fn subject_advisories(
        &self,
        scope: &CollisionScope,
        subject: &Subject,
        now_ms: u64,
        cells: &mut CellCache,
    ) -> Result<Vec<CollisionAdvisory>, RegistryError> {
        let mut partners: BTreeMap<String, PartnerOverlap> = BTreeMap::new();
        for (cell, weight) in &subject.zone.cells {
            if !cells.contains_key(cell) {
                let postings = self.cell_postings(cell).await?;
                cells.insert(cell.clone(), postings);
            }
            for posting in cells.get(cell).into_iter().flatten() {
                if posting.agent_id == subject.locality.agent_id
                    || !posting.expires_at_ms.is_none_or(|expiry| now_ms < expiry)
                    || !reported_here(scope, subject, posting)
                {
                    continue;
                }
                let partner =
                    partners
                        .entry(posting.agent_id.clone())
                        .or_insert_with(|| PartnerOverlap {
                            posting: posting.clone(),
                            shared_weight: 0,
                            shared_cells: Vec::new(),
                        });
                partner.shared_weight += u64::from((*weight).min(posting.cell_weight));
                partner.shared_cells.push(cell.clone());
            }
        }
        let subject_total = subject.zone.total_weight();
        partners.retain(|_, p| {
            overlap_basis_points(p.shared_weight, subject_total, p.posting.zone_total_weight)
                >= scope.threshold_bp
        });
        let live = self.live_generations(partners.keys().cloned()).await?;
        Ok(partners
            .into_values()
            .filter(|p| live.get(&p.posting.agent_id) == Some(&p.posting.agent_generation))
            .map(|p| advisory(subject, subject_total, p))
            .collect())
    }

    /// Every `zone_by_cell` posting of `cell` at this snapshot.
    async fn cell_postings(&self, cell: &str) -> Result<Vec<ZoneCellPosting>, RegistryError> {
        let prefix = encode_locality_prefix(Some(cell));
        let mut postings = Vec::new();
        let mut after_cursor = None;
        loop {
            let page = self
                .membus_snapshot()
                .query_ordered_index(
                    self.namespace(),
                    IDX_ZONE_BY_CELL,
                    OrderedQueryOptions {
                        filter: OrderedKeyFilter::Prefix(prefix.clone()),
                        after_cursor,
                        limit: MAX_PAGE_LIMIT,
                        max_bytes: INDEX_PAGE_MAX_BYTES,
                    },
                )
                .await
                .map_err(RegistryError::from_membus)?;
            for hit in &page.entries {
                let posting: ZoneCellPosting =
                    serde_json::from_slice(&hit.summary).map_err(|e| {
                        RegistryError::Corrupt(format!("zone cell posting decode: {e}"))
                    })?;
                if posting.agent_id != decode_locality_agent_id(&hit.primary_key)? {
                    return Err(RegistryError::Corrupt(format!(
                        "zone cell posting for '{}' under another record",
                        posting.agent_id
                    )));
                }
                postings.push(posting);
            }
            if postings.len() > MAX_CELL_POSTINGS {
                return Err(RegistryError::Capacity(format!(
                    "zone cell '{cell}' holds more than {MAX_CELL_POSTINGS} postings"
                )));
            }
            if !page.truncated {
                return Ok(postings);
            }
            after_cursor = Some(page.next_cursor.ok_or_else(|| {
                RegistryError::Corrupt(format!("zone cell '{cell}' truncated without a cursor"))
            })?);
        }
    }

    /// Generation of each named agent whose record is `Up` at this snapshot.
    async fn live_generations(
        &self,
        ids: impl Iterator<Item = String>,
    ) -> Result<BTreeMap<String, u64>, RegistryError> {
        let keys = ids
            .map(|id| agent_key(&id))
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Ok(BTreeMap::new());
        }
        let records = self
            .membus_snapshot()
            .get_many(self.namespace(), keys.clone())
            .await
            .map_err(RegistryError::from_membus)?;
        let mut live = BTreeMap::new();
        for (key, stored) in keys.iter().zip(records) {
            let Some(stored) = stored else { continue };
            let id = decode_agent_id(key)?;
            let record: AgentRecord = serde_json::from_slice(&stored.value)
                .map_err(|e| RegistryError::Corrupt(format!("agent record json decode: {e}")))?;
            record.validate(&id)?;
            if record.state == AgentState::Up {
                live.insert(id, record.generation);
            }
        }
        Ok(live)
    }
}

/// Whether the pair `(subject, partner)` is reported on the subject's page.
fn reported_here(scope: &CollisionScope, subject: &Subject, partner: &ZoneCellPosting) -> bool {
    let partner_in_scope = scope
        .home_neighborhood_id
        .as_deref()
        .is_none_or(|home| home == partner.home_neighborhood_id);
    !partner_in_scope
        || encode_locality_sort_key(&partner.home_neighborhood_id, &partner.agent_id)
            > subject.sort_key
}

fn advisory(subject: &Subject, subject_total: u64, partner: PartnerOverlap) -> CollisionAdvisory {
    let PartnerOverlap {
        posting,
        shared_weight,
        shared_cells,
    } = partner;
    let union_weight = (subject_total + posting.zone_total_weight).saturating_sub(shared_weight);
    let home = &subject.locality.home_neighborhood_id;
    CollisionAdvisory {
        subject_agent_id: subject.locality.agent_id.clone(),
        partner_agent_id: posting.agent_id,
        subject_zone_id: subject.zone.zone_id.clone(),
        partner_zone_id: posting.zone_id,
        subject_home_neighborhood_id: home.clone(),
        cross_neighborhood: *home != posting.home_neighborhood_id,
        partner_home_neighborhood_id: posting.home_neighborhood_id,
        overlap_bp: overlap_basis_points(shared_weight, subject_total, posting.zone_total_weight),
        shared_weight,
        union_weight,
        shared_cells,
    }
}

impl AgentRegistryV2 {
    /// One bounded page of Zone-of-Influence collision advisories at its own snapshot.
    pub async fn collision_advisories(
        &self,
        scope: &CollisionScope,
        cursor: Option<&PageCursor>,
        limit: usize,
        now_ms: u64,
    ) -> Result<CollisionAdvisoryPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap
            .collision_advisories(scope, cursor, limit, now_ms)
            .await;
        let _ = snap.close().await;
        page
    }

    /// Every collision advisory in `scope` at one pinned snapshot.
    pub async fn collect_collision_advisories(
        &self,
        scope: &CollisionScope,
        now_ms: u64,
    ) -> Result<CollisionAdvisoryPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap.collect_collision_advisories(scope, now_ms).await;
        let _ = snap.close().await;
        page
    }
}
