//! Scoped, resumable fleet views over locality records and Zone-of-Influence collisions.
//!
//! Both views follow the [`super::AgentPage`] coverage contract: a page states its scope,
//! `covered_count`, `total_or_more` and `truncated`, and hands back an opaque [`PageCursor`]
//! bound to the scope (and, for collisions, the threshold) in one namespace.

use serde::{Deserialize, Serialize};

use super::paging::scope_digest;
use super::{
    encode_locality_prefix, validate_locality_id, PageCursor, RegistryError, VersionedLocality,
    BASIS_POINTS, IDX_LOCALITY_BY_HOME, IDX_ZONE_BY_HOME,
};

/// Locality records of every home neighborhood, or of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalityScope {
    All,
    Home(String),
}

impl LocalityScope {
    fn home(&self) -> Option<&str> {
        match self {
            Self::All => None,
            Self::Home(home) => Some(home),
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        self.home().map_or(Ok(()), |home| {
            validate_locality_id("home_neighborhood_id", home)
        })
    }

    pub fn index_prefix(&self) -> Option<Vec<u8>> {
        self.home().map(|home| encode_locality_prefix(Some(home)))
    }

    pub fn label(&self) -> String {
        format!("{IDX_LOCALITY_BY_HOME}:{}", self.home().unwrap_or("*"))
    }

    pub fn digest(&self, namespace: &str) -> u64 {
        scope_digest(
            namespace,
            IDX_LOCALITY_BY_HOME,
            self.index_prefix().as_deref(),
            &[],
        )
    }
}

/// Zone-bearing agents to examine for collisions (all, or those homed in one neighborhood),
/// reporting partners whose overlap reaches `threshold_bp` basis points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionScope {
    pub home_neighborhood_id: Option<String>,
    pub threshold_bp: u32,
}

impl CollisionScope {
    pub fn fleet(threshold_bp: u32) -> Self {
        Self {
            home_neighborhood_id: None,
            threshold_bp,
        }
    }

    pub fn home(home_neighborhood_id: impl Into<String>, threshold_bp: u32) -> Self {
        Self {
            home_neighborhood_id: Some(home_neighborhood_id.into()),
            threshold_bp,
        }
    }

    /// A threshold of `0` would pair every agent; it must be `1..=10_000`.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.threshold_bp == 0 || self.threshold_bp > BASIS_POINTS {
            return Err(RegistryError::InvalidArgument(format!(
                "threshold_bp must be 1..={BASIS_POINTS}"
            )));
        }
        self.home_neighborhood_id.as_deref().map_or(Ok(()), |home| {
            validate_locality_id("home_neighborhood_id", home)
        })
    }

    pub fn index_prefix(&self) -> Option<Vec<u8>> {
        self.home_neighborhood_id
            .as_deref()
            .map(|home| encode_locality_prefix(Some(home)))
    }

    pub fn label(&self) -> String {
        format!(
            "{IDX_ZONE_BY_HOME}:{}@{}bp",
            self.home_neighborhood_id.as_deref().unwrap_or("*"),
            self.threshold_bp
        )
    }

    pub fn digest(&self, namespace: &str) -> u64 {
        scope_digest(
            namespace,
            IDX_ZONE_BY_HOME,
            self.index_prefix().as_deref(),
            &[b"threshold_bp", &self.threshold_bp.to_be_bytes()],
        )
    }
}

/// One page of locality records with explicit scoped coverage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalityPage {
    pub scope: String,
    pub items: Vec<VersionedLocality>,
    pub next_cursor: Option<PageCursor>,
    pub truncated: bool,
    pub covered_count: usize,
    pub total_or_more: usize,
    pub snapshot_seq: u64,
}

/// Two concurrently active agents whose Zones of Influence overlap at or above threshold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollisionAdvisory {
    pub subject_agent_id: String,
    pub partner_agent_id: String,
    pub subject_zone_id: String,
    pub partner_zone_id: String,
    pub subject_home_neighborhood_id: String,
    pub partner_home_neighborhood_id: String,
    /// The two agents are homed in different neighborhoods.
    pub cross_neighborhood: bool,
    pub overlap_bp: u32,
    pub shared_weight: u64,
    pub union_weight: u64,
    /// Shared cells in ascending order.
    pub shared_cells: Vec<String>,
}

/// One page of collision advisories.
///
/// Coverage counts zone-bearing *subject* agents examined in scope, not advisories: each
/// colliding pair is reported once, on the page of whichever agent the scope orders first
/// (or on the in-scope agent's page when its partner lies outside the scope).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollisionAdvisoryPage {
    pub scope: String,
    pub threshold_bp: u32,
    /// Instant against which zone expiry was evaluated (unix milliseconds).
    pub evaluated_at_ms: u64,
    pub advisories: Vec<CollisionAdvisory>,
    pub next_cursor: Option<PageCursor>,
    pub truncated: bool,
    pub covered_count: usize,
    pub total_or_more: usize,
    pub snapshot_seq: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_cursor_is_bound_to_threshold_and_home() {
        let fleet = CollisionScope::fleet(5_000);
        let digest = fleet.digest("ns");
        let cursor = PageCursor::new(digest, 10, vec![1, 2]);
        assert_eq!(
            cursor.resume_bound(digest, &fleet.label(), "ns").unwrap(),
            vec![1, 2]
        );
        for other in [
            CollisionScope::fleet(4_999).digest("ns"),
            CollisionScope::home("west", 5_000).digest("ns"),
            fleet.digest("other-ns"),
            LocalityScope::All.digest("ns"),
        ] {
            assert_ne!(other, digest);
            assert!(cursor.resume_bound(other, "x", "ns").is_err());
        }
    }

    #[test]
    fn scopes_validate_and_label() {
        assert!(CollisionScope::fleet(0).validate().is_err());
        assert!(CollisionScope::fleet(BASIS_POINTS + 1).validate().is_err());
        assert!(CollisionScope::fleet(BASIS_POINTS).validate().is_ok());
        assert!(CollisionScope::home("", 1).validate().is_err());
        assert_eq!(
            CollisionScope::fleet(2_500).label(),
            "zone_by_home:*@2500bp"
        );
        assert_eq!(
            LocalityScope::Home("west".to_owned()).label(),
            "locality_by_home:west"
        );
        assert!(LocalityScope::Home(String::new()).validate().is_err());
        assert_ne!(
            LocalityScope::All.digest("ns"),
            LocalityScope::Home("west".to_owned()).digest("ns")
        );
    }
}
