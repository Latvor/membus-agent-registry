//! Scoped, resumable pages over locality records.
//!
//! [`IndexSlice`] applies the registry's page contract to any locality index: a scope-bound
//! cursor, explicit coverage, and a truncated page that must hand back a resumable cursor.

use membus::{OrderedIndexHit, OrderedKeyFilter, OrderedQueryOptions};

use super::decode_locality;
use crate::registry::{AgentRegistryV2, AgentSnapshot};
use crate::types::{
    decode_locality_agent_id, LocalityPage, LocalityScope, PageCoverage, PageCursor, RegistryError,
    VersionedLocality, DEFAULT_PAGE_LIMIT, IDX_LOCALITY_BY_HOME, MAX_PAGE_LIMIT,
};

/// Byte budget for one ordered index page.
pub(super) const INDEX_PAGE_MAX_BYTES: usize = 1024 * 1024;

/// One bounded page of an ordered locality index with its coverage and resumable cursor.
pub(super) struct IndexSlice {
    pub(super) hits: Vec<OrderedIndexHit>,
    pub(super) coverage: PageCoverage,
    pub(super) next_cursor: Option<PageCursor>,
    pub(super) snapshot_seq: u64,
}

/// Which index rows a slice reads and the scope its cursor is bound to.
pub(super) struct SliceScope<'a> {
    pub(super) index_id: &'a str,
    pub(super) prefix: Option<Vec<u8>>,
    pub(super) digest: u64,
    pub(super) label: String,
}

impl AgentSnapshot {
    pub(super) async fn index_slice(
        &self,
        scope: SliceScope<'_>,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> Result<IndexSlice, RegistryError> {
        let (prior, after_cursor) = match cursor {
            Some(cursor) => (
                cursor.covered_count(),
                Some(cursor.resume_bound(scope.digest, &scope.label, self.namespace())?),
            ),
            None => (0, None),
        };
        let limit = if limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            limit.min(MAX_PAGE_LIMIT)
        };
        let page = self
            .membus_snapshot()
            .query_ordered_index(
                self.namespace(),
                scope.index_id,
                OrderedQueryOptions {
                    filter: scope
                        .prefix
                        .map_or(OrderedKeyFilter::All, OrderedKeyFilter::Prefix),
                    after_cursor,
                    limit,
                    max_bytes: INDEX_PAGE_MAX_BYTES,
                },
            )
            .await
            .map_err(RegistryError::from_membus)?;
        let coverage = PageCoverage::after_page(prior, page.entries.len(), page.truncated);
        let next_cursor = if coverage.truncated {
            let after = page
                .next_cursor
                .filter(|_| !page.entries.is_empty())
                .ok_or_else(|| {
                    RegistryError::Corrupt(format!(
                        "scope '{}' reported more rows without a resumable cursor",
                        scope.label
                    ))
                })?;
            Some(PageCursor::new(scope.digest, coverage.covered_count, after))
        } else {
            None
        };
        Ok(IndexSlice {
            hits: page.entries,
            coverage,
            next_cursor,
            snapshot_seq: page.snapshot_seq,
        })
    }

    /// Point-read locality records named by index hits at this snapshot.
    pub(super) async fn hydrate_localities(
        &self,
        hits: &[OrderedIndexHit],
    ) -> Result<Vec<VersionedLocality>, RegistryError> {
        if hits.is_empty() {
            return Ok(Vec::new());
        }
        let keys = hits.iter().map(|h| h.primary_key.clone()).collect();
        let records = self
            .membus_snapshot()
            .get_many(self.namespace(), keys)
            .await
            .map_err(RegistryError::from_membus)?;
        hits.iter()
            .zip(records)
            .map(|(hit, stored)| {
                let id = decode_locality_agent_id(&hit.primary_key)?;
                let stored = stored.ok_or_else(|| {
                    RegistryError::Corrupt(format!("dangling locality posting for agent '{id}'"))
                })?;
                decode_locality(&id, stored.meta.version, &stored.value)
            })
            .collect()
    }

    /// One bounded page of locality records in `scope`, resuming after `cursor`.
    pub async fn locality_page(
        &self,
        scope: &LocalityScope,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> Result<LocalityPage, RegistryError> {
        scope.validate()?;
        let slice_scope = SliceScope {
            index_id: IDX_LOCALITY_BY_HOME,
            prefix: scope.index_prefix(),
            digest: scope.digest(self.namespace()),
            label: scope.label(),
        };
        let slice = self.index_slice(slice_scope, cursor, limit).await?;
        Ok(LocalityPage {
            scope: scope.label(),
            items: self.hydrate_localities(&slice.hits).await?,
            next_cursor: slice.next_cursor,
            truncated: slice.coverage.truncated,
            covered_count: slice.coverage.covered_count,
            total_or_more: slice.coverage.total_or_more,
            snapshot_seq: slice.snapshot_seq,
        })
    }

    /// Every page of `scope` at this snapshot merged into one complete page, or an error.
    pub async fn collect_localities(
        &self,
        scope: &LocalityScope,
    ) -> Result<LocalityPage, RegistryError> {
        let mut page = self.locality_page(scope, None, MAX_PAGE_LIMIT).await?;
        while let Some(cursor) = page.next_cursor.take() {
            let next = self
                .locality_page(scope, Some(&cursor), MAX_PAGE_LIMIT)
                .await?;
            if next.items.is_empty() {
                return Err(no_progress(&page.scope, page.covered_count));
            }
            page.items.extend(next.items);
            page.next_cursor = next.next_cursor;
            page.truncated = next.truncated;
            page.covered_count = next.covered_count;
            page.total_or_more = next.total_or_more;
        }
        Ok(page)
    }
}

pub(super) fn no_progress(scope: &str, covered: usize) -> RegistryError {
    RegistryError::Corrupt(format!(
        "scope '{scope}' page after {covered} rows made no progress"
    ))
}

impl AgentRegistryV2 {
    /// One bounded page of locality records in `scope` at its own snapshot.
    pub async fn locality_page(
        &self,
        scope: &LocalityScope,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> Result<LocalityPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap.locality_page(scope, cursor, limit).await;
        let _ = snap.close().await;
        page
    }

    /// Every locality record in `scope` at one pinned snapshot (complete coverage or an error).
    pub async fn collect_localities(
        &self,
        scope: &LocalityScope,
    ) -> Result<LocalityPage, RegistryError> {
        let snap = self.open_snapshot().await?;
        let page = snap.collect_localities(scope).await;
        let _ = snap.close().await;
        page
    }
}
