//! Zones of Influence: a bounded, weighted field over graph cells and its pairwise overlap.
//!
//! A zone states how strongly an agent's active work radiates onto each cell (an information
//! node or region identifier) of a caller-owned graph. Two zones collide when their weighted
//! Jaccard overlap `sum(min) / sum(max)` reaches a threshold. Overlap is reported in integer
//! basis points (`0..=10_000`) so thresholds compare exactly and deterministically.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{validate_locality_id, RegistryError};

/// Maximum cells in one zone (bounds the `zone_by_cell` postings per record).
pub const MAX_ZONE_CELLS: usize = 64;

/// Maximum influence weight of one cell.
pub const MAX_ZONE_CELL_WEIGHT: u32 = 1_000_000;

/// Basis points in a whole (`10_000` = complete overlap).
pub const BASIS_POINTS: u32 = 10_000;

/// Weighted field of influence an agent's active work radiates over graph cells.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneOfInfluence {
    /// Caller-assigned zone identifier (for example the edit or change set it describes).
    pub zone_id: String,
    /// Cell identifier to influence weight (`1..=MAX_ZONE_CELL_WEIGHT`).
    pub cells: BTreeMap<String, u32>,
    /// Unix milliseconds after which the zone no longer counts as active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

impl ZoneOfInfluence {
    pub fn new(zone_id: impl Into<String>) -> Self {
        Self {
            zone_id: zone_id.into(),
            cells: BTreeMap::new(),
            expires_at_ms: None,
        }
    }

    /// Add (or replace) one cell's weight.
    pub fn with_cell(mut self, cell_id: impl Into<String>, weight: u32) -> Self {
        self.cells.insert(cell_id.into(), weight);
        self
    }

    pub fn with_expiry(mut self, expires_at_ms: u64) -> Self {
        self.expires_at_ms = Some(expires_at_ms);
        self
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        validate_locality_id("zone_id", &self.zone_id)?;
        if self.cells.is_empty() || self.cells.len() > MAX_ZONE_CELLS {
            return Err(RegistryError::InvalidArgument(format!(
                "zone '{}' must hold 1..={MAX_ZONE_CELLS} cells",
                self.zone_id
            )));
        }
        for (cell, weight) in &self.cells {
            validate_locality_id("zone cell", cell)?;
            if *weight == 0 || *weight > MAX_ZONE_CELL_WEIGHT {
                return Err(RegistryError::InvalidArgument(format!(
                    "zone cell '{cell}' weight must be 1..={MAX_ZONE_CELL_WEIGHT}"
                )));
            }
        }
        Ok(())
    }

    /// Sum of every cell weight.
    pub fn total_weight(&self) -> u64 {
        self.cells.values().map(|w| u64::from(*w)).sum()
    }

    /// Whether the zone counts as active at `now_ms`.
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_none_or(|expiry| now_ms < expiry)
    }
}

/// Weighted overlap between two zones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneOverlap {
    /// `sum(min(w_a, w_b))` over shared cells.
    pub shared_weight: u64,
    /// `sum(max(w_a, w_b))` over every cell of either zone.
    pub union_weight: u64,
    /// `floor(shared_weight * 10_000 / union_weight)`; `0` for an empty union.
    pub overlap_bp: u32,
    /// Shared cells in ascending order.
    pub shared_cells: Vec<String>,
}

/// Weighted Jaccard overlap in basis points from the shared minimum and both zone totals.
///
/// `union = total_a + total_b - shared_min`, so overlap needs only the shared cells.
pub fn overlap_basis_points(shared_min: u64, total_a: u64, total_b: u64) -> u32 {
    let union = total_a.saturating_add(total_b).saturating_sub(shared_min);
    if union == 0 {
        return 0;
    }
    let bp = u128::from(shared_min) * u128::from(BASIS_POINTS) / u128::from(union);
    u32::try_from(bp.min(u128::from(BASIS_POINTS))).unwrap_or(BASIS_POINTS)
}

/// Weighted Jaccard overlap between two zones.
pub fn zone_overlap(a: &ZoneOfInfluence, b: &ZoneOfInfluence) -> ZoneOverlap {
    let mut shared_weight = 0u64;
    let mut shared_cells = Vec::new();
    for (cell, weight_a) in &a.cells {
        if let Some(weight_b) = b.cells.get(cell) {
            shared_weight += u64::from((*weight_a).min(*weight_b));
            shared_cells.push(cell.clone());
        }
    }
    let (total_a, total_b) = (a.total_weight(), b.total_weight());
    ZoneOverlap {
        shared_weight,
        union_weight: total_a + total_b - shared_weight,
        overlap_bp: overlap_basis_points(shared_weight, total_a, total_b),
        shared_cells,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(id: &str, cells: &[(&str, u32)]) -> ZoneOfInfluence {
        cells
            .iter()
            .fold(ZoneOfInfluence::new(id), |z, (c, w)| z.with_cell(*c, *w))
    }

    #[test]
    fn identical_zones_overlap_completely_and_disjoint_zones_not_at_all() {
        let a = zone("a", &[("n1", 3), ("n2", 5)]);
        let b = zone("b", &[("n1", 3), ("n2", 5)]);
        assert_eq!(zone_overlap(&a, &b).overlap_bp, BASIS_POINTS);
        let c = zone("c", &[("n9", 4)]);
        let disjoint = zone_overlap(&a, &c);
        assert_eq!(disjoint.overlap_bp, 0);
        assert!(disjoint.shared_cells.is_empty());
        assert_eq!(disjoint.union_weight, 12);
    }

    #[test]
    fn weighted_overlap_uses_min_over_max() {
        // shared min = min(4,2) = 2; union = (4+6) + (2+8) - 2 = 18 -> 1111 bp.
        let a = zone("a", &[("hot", 4), ("only-a", 6)]);
        let b = zone("b", &[("hot", 2), ("only-b", 8)]);
        let overlap = zone_overlap(&a, &b);
        assert_eq!(overlap.shared_weight, 2);
        assert_eq!(overlap.union_weight, 18);
        assert_eq!(overlap.overlap_bp, 1111);
        assert_eq!(overlap.shared_cells, vec!["hot".to_owned()]);
        assert_eq!(overlap_basis_points(2, 10, 10), overlap.overlap_bp);
        assert_eq!(zone_overlap(&b, &a).overlap_bp, overlap.overlap_bp);
    }

    #[test]
    fn overlap_of_empty_union_is_zero() {
        assert_eq!(overlap_basis_points(0, 0, 0), 0);
    }

    #[test]
    fn zones_are_bounded_and_expire() {
        assert!(ZoneOfInfluence::new("empty").validate().is_err());
        assert!(zone("z", &[("c", 0)]).validate().is_err());
        assert!(zone("z", &[("c", MAX_ZONE_CELL_WEIGHT + 1)])
            .validate()
            .is_err());
        let too_many = (0..=MAX_ZONE_CELLS).fold(ZoneOfInfluence::new("z"), |z, i| {
            z.with_cell(format!("c{i}"), 1)
        });
        assert!(too_many.validate().is_err());
        let z = zone("z", &[("c", 1)]).with_expiry(100);
        assert!(z.validate().is_ok());
        assert!(z.is_active_at(99));
        assert!(!z.is_active_at(100));
    }
}
