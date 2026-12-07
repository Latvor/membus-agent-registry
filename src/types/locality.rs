//! Per-agent context locality: home neighborhood, witnessed bridge hops, read locality and the
//! agent's active Zone of Influence.
//!
//! A locality record lives beside the agent record at `locality/<hex_id>` and is bound to one
//! agent generation, so a replacement incarnation never inherits an earlier one's telemetry
//! and existing agent-record readers are unaffected. Neighborhood, cell, node and predicate
//! identifiers belong to a caller-owned graph; this module never names or assumes one.
//!
//! A bridge hop is recorded only with a [`WitnessedEdge`], which the crate constructs only
//! after reading the claimed directed edge and both endpoint memberships from the witness
//! graph at a pinned snapshot.

use serde::{Deserialize, Serialize};

use membus::index::encode_order_preserving;
use membus::{IndexMutations, OrderedIndexEntry};

use super::keys::{hex_decode, hex_encode};
use super::paging::Fnv64;
use super::{validate_id, RegistryError, ZoneOfInfluence, MAX_ZONE_CELLS};

/// Protocol version recorded in persisted [`AgentLocality`] values.
pub const LOCALITY_PROTOCOL_VERSION: &str = "membus.agent-registry.locality/1";

/// Prefix for per-agent locality keys (`locality/<hex-id>`).
pub const LOCALITY_KEY_PREFIX: &[u8] = b"locality/";

/// Prefix for window-independent witnessed bridge-hop replay receipts
/// (`locality_hop/<hex-agent>/<16-hex-gen>/<hex-hop-id>`).
pub const LOCALITY_HOP_RECEIPT_PREFIX: &[u8] = b"locality_hop/";

/// Prefix for idempotent home-read batch receipts
/// (`locality_home_batch/<hex-agent>/<16-hex-gen>/<hex-batch-id>`).
pub const LOCALITY_HOME_BATCH_PREFIX: &[u8] = b"locality_home_batch/";

/// Ordered index of locality records by `(home_neighborhood_id, agent_id)`.
pub const IDX_LOCALITY_BY_HOME: &str = "locality_by_home";

/// Ordered index of zone-bearing locality records by `(home_neighborhood_id, agent_id)`.
pub const IDX_ZONE_BY_HOME: &str = "zone_by_home";

/// Ordered index of zone cells by `(cell_id, agent_id)`.
pub const IDX_ZONE_BY_CELL: &str = "zone_by_cell";

/// Recent bridge hops retained per record (oldest dropped first).
pub const MAX_RECENT_BRIDGE_HOPS: usize = 32;

/// Maximum UTF-8 byte length of a neighborhood, zone, cell, node, predicate or hop identifier.
pub const MAX_LOCALITY_ID_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a hop reason or edition reference.
pub const MAX_HOP_TEXT_BYTES: usize = 1024;

const EDGE_ID_TAG: &str = "bx1";

/// Validate a caller-owned graph identifier (`1..=256` bytes, no control characters).
pub fn validate_locality_id(field: &str, value: &str) -> Result<(), RegistryError> {
    if value.is_empty()
        || value.len() > MAX_LOCALITY_ID_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(RegistryError::InvalidArgument(format!(
            "{field} must be 1..={MAX_LOCALITY_ID_BYTES} UTF-8 bytes without control characters"
        )));
    }
    Ok(())
}

fn validate_text(field: &str, value: &str) -> Result<(), RegistryError> {
    if value.is_empty() || value.len() > MAX_HOP_TEXT_BYTES || value.contains('\0') {
        return Err(RegistryError::InvalidArgument(format!(
            "{field} must be 1..={MAX_HOP_TEXT_BYTES} UTF-8 bytes without NUL"
        )));
    }
    Ok(())
}

/// Membus graph index that witnesses bridge edges and neighborhood membership.
///
/// A bridge edge `source -[predicate]-> destination` is witnessed when the index holds that
/// directed edge, `source -[membership_predicate]-> from_neighborhood` and
/// `destination -[membership_predicate]-> to_neighborhood`, with distinct neighborhoods.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeWitnessGraph {
    pub namespace: String,
    pub index_id: String,
    pub membership_predicate: String,
}

impl BridgeWitnessGraph {
    pub fn new(
        namespace: impl Into<String>,
        index_id: impl Into<String>,
        membership_predicate: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            index_id: index_id.into(),
            membership_predicate: membership_predicate.into(),
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        validate_locality_id("witness graph namespace", &self.namespace)?;
        validate_locality_id("witness graph index_id", &self.index_id)?;
        validate_locality_id("membership_predicate", &self.membership_predicate)
    }
}

/// A claimed directed dependency edge between two graph nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeEdgeRef {
    pub source_node: String,
    pub predicate: String,
    pub destination_node: String,
}

impl BridgeEdgeRef {
    pub fn new(
        source_node: impl Into<String>,
        predicate: impl Into<String>,
        destination_node: impl Into<String>,
    ) -> Self {
        Self {
            source_node: source_node.into(),
            predicate: predicate.into(),
            destination_node: destination_node.into(),
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        validate_locality_id("edge source_node", &self.source_node)?;
        validate_locality_id("edge predicate", &self.predicate)?;
        validate_locality_id("edge destination_node", &self.destination_node)
    }
}

/// Stable identifier of a directed edge within one witness graph (`bx1-<16 hex>`).
pub fn bridge_edge_id(graph_namespace: &str, graph_index: &str, edge: &BridgeEdgeRef) -> String {
    let mut hash = Fnv64::new();
    for field in [
        graph_namespace,
        graph_index,
        &edge.source_node,
        &edge.predicate,
        &edge.destination_node,
    ] {
        hash.field(field.as_bytes());
    }
    format!("{EDGE_ID_TAG}-{:016x}", hash.finish())
}

/// A cross-neighborhood edge the registry read from the witness graph at `witness_snapshot_seq`.
///
/// Only the crate constructs one, after verifying the edge and both memberships. External crates
/// cannot construct or deserialize a `WitnessedEdge`:
///
/// ```compile_fail
/// use membus_agent_registry::WitnessedEdge;
/// let _: WitnessedEdge = serde_json::from_str("{}").unwrap();
/// ```
///
/// Persisted `locality/<hex>` records in Membus rely on `AgentRegistryV2` being the trusted
/// writer for that namespace; on load, structural invariants and the derived `edge_id` are
/// re-verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessedEdge {
    edge_id: String,
    graph_namespace: String,
    graph_index: String,
    membership_predicate: String,
    edge: BridgeEdgeRef,
    witness_snapshot_seq: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessedEdgeWire {
    edge_id: String,
    graph_namespace: String,
    graph_index: String,
    membership_predicate: String,
    edge: BridgeEdgeRef,
    witness_snapshot_seq: u64,
}

impl From<WitnessedEdgeWire> for WitnessedEdge {
    fn from(wire: WitnessedEdgeWire) -> Self {
        Self {
            edge_id: wire.edge_id,
            graph_namespace: wire.graph_namespace,
            graph_index: wire.graph_index,
            membership_predicate: wire.membership_predicate,
            edge: wire.edge,
            witness_snapshot_seq: wire.witness_snapshot_seq,
        }
    }
}

impl WitnessedEdge {
    pub(crate) fn witnessed(
        graph: &BridgeWitnessGraph,
        edge: BridgeEdgeRef,
        witness_snapshot_seq: u64,
    ) -> Self {
        Self {
            edge_id: bridge_edge_id(&graph.namespace, &graph.index_id, &edge),
            graph_namespace: graph.namespace.clone(),
            graph_index: graph.index_id.clone(),
            membership_predicate: graph.membership_predicate.clone(),
            edge,
            witness_snapshot_seq,
        }
    }

    pub fn edge_id(&self) -> &str {
        &self.edge_id
    }

    pub fn edge(&self) -> &BridgeEdgeRef {
        &self.edge
    }

    pub fn graph_namespace(&self) -> &str {
        &self.graph_namespace
    }

    pub fn graph_index(&self) -> &str {
        &self.graph_index
    }

    pub fn membership_predicate(&self) -> &str {
        &self.membership_predicate
    }

    /// Membus snapshot sequence at which the edge and memberships were read.
    pub fn witness_snapshot_seq(&self) -> u64 {
        self.witness_snapshot_seq
    }

    fn validate(&self) -> Result<(), RegistryError> {
        validate_locality_id("witness graph namespace", &self.graph_namespace)
            .map_err(|e| RegistryError::Corrupt(format!("witnessed edge: {e}")))?;
        validate_locality_id("witness graph index_id", &self.graph_index)
            .map_err(|e| RegistryError::Corrupt(format!("witnessed edge: {e}")))?;
        validate_locality_id("membership_predicate", &self.membership_predicate)
            .map_err(|e| RegistryError::Corrupt(format!("witnessed edge: {e}")))?;
        if self.witness_snapshot_seq == 0 {
            return Err(RegistryError::Corrupt(
                "witnessed edge missing witness_snapshot_seq".to_owned(),
            ));
        }
        self.edge.validate()?;
        if self.edge_id != bridge_edge_id(&self.graph_namespace, &self.graph_index, &self.edge) {
            return Err(RegistryError::Corrupt(format!(
                "bridge edge id '{}' does not match its witnessed edge",
                self.edge_id
            )));
        }
        Ok(())
    }
}

/// A caller's report of one completed cross-neighborhood read or handoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeHopClaim {
    /// Caller-unique event identifier; replaying an identical claim is idempotent.
    pub hop_id: String,
    pub to_neighborhood_id: String,
    pub edge: BridgeEdgeRef,
    pub reason: String,
    #[serde(default)]
    pub requested_edition: Option<String>,
    #[serde(default)]
    pub returned_edition: Option<String>,
    /// Grant expiry (unix milliseconds).
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub granted_tokens: u64,
    #[serde(default)]
    pub used_tokens: u64,
    /// Authorized cross-neighborhood reads the hop performed (at least one).
    #[serde(default = "one_read")]
    pub reads: u32,
    /// Whether a bounded summary was handed back to the home neighborhood.
    #[serde(default)]
    pub handed_back: bool,
    pub observed_at_ms: u64,
}

const fn one_read() -> u32 {
    1
}

impl BridgeHopClaim {
    pub fn new(
        hop_id: impl Into<String>,
        to_neighborhood_id: impl Into<String>,
        edge: BridgeEdgeRef,
        reason: impl Into<String>,
        observed_at_ms: u64,
    ) -> Self {
        Self {
            hop_id: hop_id.into(),
            to_neighborhood_id: to_neighborhood_id.into(),
            edge,
            reason: reason.into(),
            requested_edition: None,
            returned_edition: None,
            expires_at_ms: None,
            granted_tokens: 0,
            used_tokens: 0,
            reads: 1,
            handed_back: false,
            observed_at_ms,
        }
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        validate_locality_id("hop_id", &self.hop_id)?;
        validate_locality_id("to_neighborhood_id", &self.to_neighborhood_id)?;
        self.edge.validate()?;
        validate_text("hop reason", &self.reason)?;
        for edition in [&self.requested_edition, &self.returned_edition]
            .into_iter()
            .flatten()
        {
            validate_text("edition reference", edition)?;
        }
        if self.reads == 0 {
            return Err(RegistryError::InvalidArgument(
                "a bridge hop performs at least one read".to_owned(),
            ));
        }
        if self.used_tokens > self.granted_tokens {
            return Err(RegistryError::InvalidArgument(format!(
                "used_tokens {} exceeds granted_tokens {}",
                self.used_tokens, self.granted_tokens
            )));
        }
        if let Some(expires_at_ms) = self.expires_at_ms {
            if expires_at_ms <= self.observed_at_ms {
                return Err(RegistryError::InvalidArgument(format!(
                    "bridge hop grant expired at {expires_at_ms} <= observed_at_ms {}",
                    self.observed_at_ms
                )));
            }
        }
        Ok(())
    }

    /// The recorded hop for this claim from `from_neighborhood_id` over a witnessed edge.
    pub(crate) fn into_hop(self, from_neighborhood_id: String, edge: WitnessedEdge) -> BridgeHop {
        BridgeHop {
            hop_id: self.hop_id,
            from_neighborhood_id,
            to_neighborhood_id: self.to_neighborhood_id,
            edge,
            reason: self.reason,
            requested_edition: self.requested_edition,
            returned_edition: self.returned_edition,
            expires_at_ms: self.expires_at_ms,
            granted_tokens: self.granted_tokens,
            used_tokens: self.used_tokens,
            reads: self.reads,
            handed_back: self.handed_back,
            observed_at_ms: self.observed_at_ms,
        }
    }
}

/// One recorded cross-neighborhood hop over a witnessed edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BridgeHop {
    pub hop_id: String,
    pub from_neighborhood_id: String,
    pub to_neighborhood_id: String,
    pub edge: WitnessedEdge,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_edition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned_edition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub granted_tokens: u64,
    pub used_tokens: u64,
    pub reads: u32,
    pub handed_back: bool,
    pub observed_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeHopWire {
    hop_id: String,
    from_neighborhood_id: String,
    to_neighborhood_id: String,
    edge: WitnessedEdgeWire,
    reason: String,
    #[serde(default)]
    requested_edition: Option<String>,
    #[serde(default)]
    returned_edition: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    granted_tokens: u64,
    used_tokens: u64,
    reads: u32,
    handed_back: bool,
    observed_at_ms: u64,
}

impl From<BridgeHopWire> for BridgeHop {
    fn from(wire: BridgeHopWire) -> Self {
        Self {
            hop_id: wire.hop_id,
            from_neighborhood_id: wire.from_neighborhood_id,
            to_neighborhood_id: wire.to_neighborhood_id,
            edge: wire.edge.into(),
            reason: wire.reason,
            requested_edition: wire.requested_edition,
            returned_edition: wire.returned_edition,
            expires_at_ms: wire.expires_at_ms,
            granted_tokens: wire.granted_tokens,
            used_tokens: wire.used_tokens,
            reads: wire.reads,
            handed_back: wire.handed_back,
            observed_at_ms: wire.observed_at_ms,
        }
    }
}

/// Persisted replay receipt for one accepted bridge hop (independent of the 32-hop ring window).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BridgeHopReceipt {
    pub from_neighborhood_id: String,
    pub to_neighborhood_id: String,
    pub edge: BridgeEdgeRef,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_edition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned_edition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub granted_tokens: u64,
    pub used_tokens: u64,
    pub reads: u32,
    pub handed_back: bool,
    pub observed_at_ms: u64,
}

impl BridgeHopReceipt {
    pub(crate) fn from_claim(from_neighborhood_id: String, claim: &BridgeHopClaim) -> Self {
        Self {
            from_neighborhood_id,
            to_neighborhood_id: claim.to_neighborhood_id.clone(),
            edge: claim.edge.clone(),
            reason: claim.reason.clone(),
            requested_edition: claim.requested_edition.clone(),
            returned_edition: claim.returned_edition.clone(),
            expires_at_ms: claim.expires_at_ms,
            granted_tokens: claim.granted_tokens,
            used_tokens: claim.used_tokens,
            reads: claim.reads,
            handed_back: claim.handed_back,
            observed_at_ms: claim.observed_at_ms,
        }
    }

    pub(crate) fn matches_claim(&self, home: &str, claim: &BridgeHopClaim) -> bool {
        self.from_neighborhood_id == home
            && self.to_neighborhood_id == claim.to_neighborhood_id
            && self.edge == claim.edge
            && self.reason == claim.reason
            && self.requested_edition == claim.requested_edition
            && self.returned_edition == claim.returned_edition
            && self.expires_at_ms == claim.expires_at_ms
            && self.granted_tokens == claim.granted_tokens
            && self.used_tokens == claim.used_tokens
            && self.reads == claim.reads
            && self.handed_back == claim.handed_back
            && self.observed_at_ms == claim.observed_at_ms
    }
}

/// Persisted replay receipt for one idempotent home-read batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HomeReadBatchReceipt {
    pub home_neighborhood_id: String,
    pub reads: u64,
}

impl BridgeHop {
    /// Whether this hop records exactly `claim` (idempotent replay).
    pub fn matches_claim(&self, claim: &BridgeHopClaim) -> bool {
        self.hop_id == claim.hop_id
            && self.to_neighborhood_id == claim.to_neighborhood_id
            && *self.edge.edge() == claim.edge
            && self.reason == claim.reason
            && self.requested_edition == claim.requested_edition
            && self.returned_edition == claim.returned_edition
            && self.expires_at_ms == claim.expires_at_ms
            && self.granted_tokens == claim.granted_tokens
            && self.used_tokens == claim.used_tokens
            && self.reads == claim.reads
            && self.handed_back == claim.handed_back
            && self.observed_at_ms == claim.observed_at_ms
    }

    fn validate(&self) -> Result<(), RegistryError> {
        self.edge.validate()?;
        if self.from_neighborhood_id == self.to_neighborhood_id {
            return Err(RegistryError::Corrupt(format!(
                "bridge hop '{}' does not cross neighborhoods",
                self.hop_id
            )));
        }
        if let Some(expires_at_ms) = self.expires_at_ms {
            if expires_at_ms <= self.observed_at_ms {
                return Err(RegistryError::Corrupt(format!(
                    "bridge hop '{}' grant expired at {expires_at_ms} <= observed_at_ms {}",
                    self.hop_id, self.observed_at_ms
                )));
            }
        }
        Ok(())
    }
}

/// Context-locality telemetry of one agent generation, stored at `locality/<hex_id>`.
///
/// Telemetry is home-relative: moving an agent to a different home neighborhood starts fresh
/// read counts, recent bridge hops, and active zone while advancing `revision` monotonically.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AgentLocality {
    pub protocol: String,
    pub agent_id: String,
    /// Agent record generation this telemetry belongs to.
    pub agent_generation: u64,
    pub revision: u64,
    pub home_neighborhood_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_of_influence: Option<ZoneOfInfluence>,
    /// Most recent witnessed hops, oldest first (at most [`MAX_RECENT_BRIDGE_HOPS`]).
    #[serde(default)]
    pub bridge_hops: Vec<BridgeHop>,
    /// Authorized reads inside the home neighborhood.
    pub home_reads: u64,
    /// Authorized reads over witnessed bridge hops.
    pub cross_island_reads: u64,
    /// `home_reads / (home_reads + cross_island_reads)`; `None` (unavailable) with no reads.
    pub locality_ratio: Option<f64>,
    pub updated_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentLocalityWire {
    protocol: String,
    agent_id: String,
    agent_generation: u64,
    revision: u64,
    home_neighborhood_id: String,
    #[serde(default)]
    zone_of_influence: Option<ZoneOfInfluence>,
    #[serde(default)]
    bridge_hops: Vec<BridgeHopWire>,
    home_reads: u64,
    cross_island_reads: u64,
    locality_ratio: Option<f64>,
    updated_at_ms: u64,
}

impl From<AgentLocalityWire> for AgentLocality {
    fn from(wire: AgentLocalityWire) -> Self {
        Self {
            protocol: wire.protocol,
            agent_id: wire.agent_id,
            agent_generation: wire.agent_generation,
            revision: wire.revision,
            home_neighborhood_id: wire.home_neighborhood_id,
            zone_of_influence: wire.zone_of_influence,
            bridge_hops: wire.bridge_hops.into_iter().map(Into::into).collect(),
            home_reads: wire.home_reads,
            cross_island_reads: wire.cross_island_reads,
            locality_ratio: wire.locality_ratio,
            updated_at_ms: wire.updated_at_ms,
        }
    }
}

impl AgentLocality {
    pub(crate) fn from_stored_bytes(bytes: &[u8]) -> Result<Self, RegistryError> {
        let wire: AgentLocalityWire = serde_json::from_slice(bytes)
            .map_err(|e| RegistryError::Corrupt(format!("locality record json decode: {e}")))?;
        Ok(wire.into())
    }

    pub(crate) fn new(agent_id: &str, agent_generation: u64, home: String, now_ms: u64) -> Self {
        Self {
            protocol: LOCALITY_PROTOCOL_VERSION.to_owned(),
            agent_id: agent_id.to_owned(),
            agent_generation,
            revision: 0,
            home_neighborhood_id: home,
            zone_of_influence: None,
            bridge_hops: Vec::new(),
            home_reads: 0,
            cross_island_reads: 0,
            locality_ratio: None,
            updated_at_ms: now_ms,
        }
    }

    /// Re-anchor the agent in a different home neighborhood with fresh home-relative telemetry.
    pub(crate) fn move_home(&mut self, home_neighborhood_id: String) {
        self.home_neighborhood_id = home_neighborhood_id;
        self.zone_of_influence = None;
        self.bridge_hops.clear();
        self.home_reads = 0;
        self.cross_island_reads = 0;
        self.locality_ratio = None;
    }

    /// Active zone identifier, if the agent holds a zone.
    pub fn zone_of_influence_id(&self) -> Option<&str> {
        self.zone_of_influence.as_ref().map(|z| z.zone_id.as_str())
    }

    /// Read locality from the counters; `None` when no read has been recorded.
    pub fn compute_locality_ratio(home_reads: u64, cross_island_reads: u64) -> Option<f64> {
        let total = home_reads.checked_add(cross_island_reads)?;
        (total > 0).then(|| home_reads as f64 / total as f64)
    }

    /// Append a hop, retire the oldest beyond [`MAX_RECENT_BRIDGE_HOPS`] and count its reads.
    pub(crate) fn push_hop(&mut self, hop: BridgeHop) -> Result<(), RegistryError> {
        self.cross_island_reads = self
            .cross_island_reads
            .checked_add(u64::from(hop.reads))
            .ok_or_else(|| RegistryError::Capacity("cross_island_reads overflow".to_owned()))?;
        self.bridge_hops.push(hop);
        let excess = self
            .bridge_hops
            .len()
            .saturating_sub(MAX_RECENT_BRIDGE_HOPS);
        self.bridge_hops.drain(..excess);
        Ok(())
    }

    /// Advance the revision, refresh the derived ratio and monotonically advance `updated_at_ms`.
    pub(crate) fn seal(&mut self, now_ms: u64) -> Result<(), RegistryError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| RegistryError::Capacity("locality revision overflow".to_owned()))?;
        self.locality_ratio =
            Self::compute_locality_ratio(self.home_reads, self.cross_island_reads);
        self.updated_at_ms = self.updated_at_ms.max(now_ms);
        Ok(())
    }

    pub fn validate(&self, expected_agent_id: &str) -> Result<(), RegistryError> {
        let corrupt = |what: &str| RegistryError::Corrupt(format!("locality record: {what}"));
        if self.protocol != LOCALITY_PROTOCOL_VERSION {
            return Err(corrupt("unsupported protocol"));
        }
        if self.agent_id != expected_agent_id || self.agent_generation == 0 || self.revision == 0 {
            return Err(corrupt("invalid identity or counters"));
        }
        validate_locality_id("home_neighborhood_id", &self.home_neighborhood_id)?;
        if let Some(zone) = &self.zone_of_influence {
            zone.validate()?;
        }
        if self.bridge_hops.len() > MAX_RECENT_BRIDGE_HOPS {
            return Err(corrupt("too many recent bridge hops"));
        }
        for hop in &self.bridge_hops {
            hop.validate()?;
        }
        let expected = Self::compute_locality_ratio(self.home_reads, self.cross_island_reads);
        let consistent = match (expected, self.locality_ratio) {
            (None, None) => true,
            (Some(a), Some(b)) => (a - b).abs() <= 1e-9,
            _ => false,
        };
        if !consistent {
            return Err(corrupt("locality_ratio does not match read counters"));
        }
        Ok(())
    }

    /// Compact summary embedded in `locality_by_home` postings.
    pub fn summary(&self) -> LocalitySummary {
        LocalitySummary {
            agent_id: self.agent_id.clone(),
            agent_generation: self.agent_generation,
            revision: self.revision,
            home_neighborhood_id: self.home_neighborhood_id.clone(),
            zone_of_influence_id: self.zone_of_influence_id().map(str::to_owned),
            locality_ratio: self.locality_ratio,
            recent_bridge_hops: self.bridge_hops.len(),
            last_bridge_edge_id: self
                .bridge_hops
                .last()
                .map(|hop| hop.edge.edge_id().to_owned()),
        }
    }
}

/// Compact locality summary embedded in `locality_by_home` postings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalitySummary {
    pub agent_id: String,
    pub agent_generation: u64,
    pub revision: u64,
    pub home_neighborhood_id: String,
    pub zone_of_influence_id: Option<String>,
    pub locality_ratio: Option<f64>,
    pub recent_bridge_hops: usize,
    pub last_bridge_edge_id: Option<String>,
}

/// One cell of an agent's zone, embedded in `zone_by_cell` postings so pairwise overlap is
/// computed from postings alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneCellPosting {
    pub agent_id: String,
    pub agent_generation: u64,
    pub home_neighborhood_id: String,
    pub zone_id: String,
    pub cell_weight: u32,
    pub zone_total_weight: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

/// An [`AgentLocality`] paired with its Membus `CF_KV` version.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct VersionedLocality {
    pub kv_version: u64,
    pub locality: AgentLocality,
}

/// Encode the locality key `locality/<hex_id>` for an agent.
pub fn locality_key(agent_id: &str) -> Result<Vec<u8>, RegistryError> {
    validate_id(agent_id)?;
    let mut out = LOCALITY_KEY_PREFIX.to_vec();
    out.extend_from_slice(hex_encode(agent_id.as_bytes()).as_bytes());
    Ok(out)
}

fn locality_receipt_prefix(prefix: &[u8], agent_id: &str) -> Result<Vec<u8>, RegistryError> {
    validate_id(agent_id)?;
    let mut out = prefix.to_vec();
    out.extend_from_slice(hex_encode(agent_id.as_bytes()).as_bytes());
    out.push(b'/');
    Ok(out)
}

fn locality_receipt_key(
    prefix: &[u8],
    agent_id: &str,
    generation: u64,
    item_id: &str,
    field_name: &str,
) -> Result<Vec<u8>, RegistryError> {
    validate_locality_id(field_name, item_id)?;
    let mut out = locality_receipt_prefix(prefix, agent_id)?;
    out.extend_from_slice(hex_encode(&generation.to_be_bytes()).as_bytes());
    out.push(b'/');
    out.extend_from_slice(hex_encode(item_id.as_bytes()).as_bytes());
    Ok(out)
}

pub(crate) fn locality_hop_receipt_prefix(agent_id: &str) -> Result<Vec<u8>, RegistryError> {
    locality_receipt_prefix(LOCALITY_HOP_RECEIPT_PREFIX, agent_id)
}

pub(crate) fn locality_hop_receipt_key(
    agent_id: &str,
    generation: u64,
    hop_id: &str,
) -> Result<Vec<u8>, RegistryError> {
    locality_receipt_key(
        LOCALITY_HOP_RECEIPT_PREFIX,
        agent_id,
        generation,
        hop_id,
        "hop_id",
    )
}

pub(crate) fn locality_home_batch_prefix(agent_id: &str) -> Result<Vec<u8>, RegistryError> {
    locality_receipt_prefix(LOCALITY_HOME_BATCH_PREFIX, agent_id)
}

pub(crate) fn locality_home_batch_key(
    agent_id: &str,
    generation: u64,
    batch_id: &str,
) -> Result<Vec<u8>, RegistryError> {
    locality_receipt_key(
        LOCALITY_HOME_BATCH_PREFIX,
        agent_id,
        generation,
        batch_id,
        "batch_id",
    )
}

/// Decode the agent identifier from a `locality/<hex_id>` key.
pub fn decode_locality_agent_id(key: &[u8]) -> Result<String, RegistryError> {
    let hex = key
        .strip_prefix(LOCALITY_KEY_PREFIX)
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .ok_or_else(|| RegistryError::Corrupt("invalid locality key".to_owned()))?;
    let id = String::from_utf8(hex_decode(hex)?)
        .map_err(|_| RegistryError::Corrupt("non-utf8 locality agent id".to_owned()))?;
    validate_id(&id).map_err(|_| {
        RegistryError::Corrupt("locality key does not name a valid agent id".to_owned())
    })?;
    Ok(id)
}

/// Ordered key `esc(group) || agent_id` used by the home and cell indexes.
pub fn encode_locality_sort_key(group: &str, agent_id: &str) -> Vec<u8> {
    let mut out = encode_locality_prefix(Some(group));
    out.extend_from_slice(agent_id.as_bytes());
    out
}

/// Prefix filter for one home neighborhood or cell (`None` scans the whole index).
pub fn encode_locality_prefix(group: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(group) = group {
        encode_order_preserving(group.as_bytes(), &mut out);
    }
    out
}

fn posting(
    index_id: &str,
    sort_key: Vec<u8>,
    summary: &impl Serialize,
) -> Result<OrderedIndexEntry, RegistryError> {
    Ok(OrderedIndexEntry {
        index_id: index_id.to_owned(),
        sort_key,
        summary: serde_json::to_vec(summary)
            .map_err(|e| RegistryError::Corrupt(format!("locality summary encode: {e}")))?,
    })
}

/// Secondary postings written atomically with a locality record.
pub fn build_locality_index_mutations(
    locality: &AgentLocality,
) -> Result<IndexMutations, RegistryError> {
    let id = &locality.agent_id;
    let home = &locality.home_neighborhood_id;
    let home_key = encode_locality_sort_key(home, id);
    let mut ordered = Vec::with_capacity(2 + MAX_ZONE_CELLS);
    ordered.push(posting(
        IDX_LOCALITY_BY_HOME,
        home_key.clone(),
        &locality.summary(),
    )?);
    if let Some(zone) = &locality.zone_of_influence {
        ordered.push(posting(IDX_ZONE_BY_HOME, home_key, &locality.summary())?);
        let zone_total_weight = zone.total_weight();
        for (cell, weight) in &zone.cells {
            let cell_posting = ZoneCellPosting {
                agent_id: id.clone(),
                agent_generation: locality.agent_generation,
                home_neighborhood_id: home.clone(),
                zone_id: zone.zone_id.clone(),
                cell_weight: *weight,
                zone_total_weight,
                expires_at_ms: zone.expires_at_ms,
            };
            ordered.push(posting(
                IDX_ZONE_BY_CELL,
                encode_locality_sort_key(cell, id),
                &cell_posting,
            )?);
        }
    }
    Ok(IndexMutations {
        ordered,
        edges: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph() -> BridgeWitnessGraph {
        BridgeWitnessGraph::new("graph-ns", "deps", "member-of")
    }

    fn hop(n: u32) -> BridgeHop {
        let edge = BridgeEdgeRef::new(format!("src-{n}"), "depends-on", format!("dst-{n}"));
        let claim =
            BridgeHopClaim::new(format!("hop-{n}"), "east", edge.clone(), "needs input", 10);
        claim.into_hop(
            "west".to_owned(),
            WitnessedEdge::witnessed(&graph(), edge, 7),
        )
    }

    #[test]
    fn edge_id_is_stable_and_bound_to_graph_and_direction() {
        let edge = BridgeEdgeRef::new("a", "depends-on", "b");
        let id = bridge_edge_id("graph-ns", "deps", &edge);
        assert!(id.starts_with("bx1-") && id.len() == 20);
        assert_eq!(id, bridge_edge_id("graph-ns", "deps", &edge));
        let reversed = BridgeEdgeRef::new("b", "depends-on", "a");
        assert_ne!(id, bridge_edge_id("graph-ns", "deps", &reversed));
        assert_ne!(id, bridge_edge_id("other-ns", "deps", &edge));
    }

    #[test]
    fn tampered_edge_id_and_invalid_witness_fields_are_rejected_on_load() {
        let mut locality = AgentLocality::new("agent-1", 1, "west".to_owned(), 5);
        locality.push_hop(hop(1)).unwrap();
        locality.seal(6).unwrap();
        assert!(locality.validate("agent-1").is_ok());

        let mut json = serde_json::to_value(&locality).unwrap();
        json["bridge_hops"][0]["edge"]["edge_id"] = "bx1-0000000000000000".into();
        let forged =
            AgentLocality::from_stored_bytes(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert!(matches!(
            forged.validate("agent-1"),
            Err(RegistryError::Corrupt(_))
        ));

        let mut zero_seq = serde_json::to_value(&locality).unwrap();
        zero_seq["bridge_hops"][0]["edge"]["witness_snapshot_seq"] = 0.into();
        let decoded =
            AgentLocality::from_stored_bytes(&serde_json::to_vec(&zero_seq).unwrap()).unwrap();
        assert!(matches!(
            decoded.validate("agent-1"),
            Err(RegistryError::Corrupt(_))
        ));

        let mut empty_pred = serde_json::to_value(&locality).unwrap();
        empty_pred["bridge_hops"][0]["edge"]["membership_predicate"] = "".into();
        let decoded =
            AgentLocality::from_stored_bytes(&serde_json::to_vec(&empty_pred).unwrap()).unwrap();
        assert!(matches!(
            decoded.validate("agent-1"),
            Err(RegistryError::Corrupt(_))
        ));
    }

    #[test]
    fn hop_ring_keeps_the_most_recent_and_counts_every_read() {
        let mut locality = AgentLocality::new("agent-1", 1, "west".to_owned(), 5);
        let total = u32::try_from(MAX_RECENT_BRIDGE_HOPS).unwrap() + 3;
        for n in 0..total {
            locality.push_hop(hop(n)).unwrap();
        }
        assert_eq!(locality.bridge_hops.len(), MAX_RECENT_BRIDGE_HOPS);
        assert_eq!(locality.bridge_hops[0].hop_id, "hop-3");
        assert_eq!(locality.cross_island_reads, u64::from(total));
    }

    #[test]
    fn locality_ratio_is_unavailable_without_reads() {
        assert_eq!(AgentLocality::compute_locality_ratio(0, 0), None);
        assert_eq!(AgentLocality::compute_locality_ratio(3, 1), Some(0.75));
        assert_eq!(AgentLocality::compute_locality_ratio(0, 4), Some(0.0));
        let mut locality = AgentLocality::new("agent-1", 1, "west".to_owned(), 5);
        locality.home_reads = 3;
        locality.seal(6).unwrap();
        assert_eq!(locality.locality_ratio, Some(1.0));
        locality.locality_ratio = Some(0.5);
        assert!(locality.validate("agent-1").is_err());
    }

    #[test]
    fn claims_are_validated() {
        let edge = BridgeEdgeRef::new("a", "depends-on", "b");
        let mut claim = BridgeHopClaim::new("hop", "east", edge, "why", 1);
        assert!(claim.validate().is_ok());
        claim.granted_tokens = 10;
        claim.used_tokens = 11;
        assert!(claim.validate().is_err());
        claim.used_tokens = 10;
        claim.reads = 0;
        assert!(claim.validate().is_err());
        claim.reads = 1;
        claim.observed_at_ms = 100;
        claim.expires_at_ms = Some(99);
        assert!(claim.validate().is_err());
        claim.expires_at_ms = Some(100);
        assert!(claim.validate().is_err());
        claim.expires_at_ms = Some(101);
        assert!(claim.validate().is_ok());
        claim.to_neighborhood_id = String::new();
        assert!(claim.validate().is_err());
        assert!(validate_locality_id("x", "line\nbreak").is_err());
    }

    #[test]
    fn seal_keeps_updated_at_ms_monotone() {
        let mut locality = AgentLocality::new("agent-1", 1, "west".to_owned(), 100);
        locality.seal(120).unwrap();
        assert_eq!(locality.updated_at_ms, 120);
        locality.seal(80).unwrap();
        assert_eq!(locality.updated_at_ms, 120);
        locality.seal(150).unwrap();
        assert_eq!(locality.updated_at_ms, 150);
    }

    #[test]
    fn locality_keys_round_trip_and_index_zone_cells() {
        let key = locality_key("agent/7").unwrap();
        assert!(key.starts_with(LOCALITY_KEY_PREFIX));
        assert_eq!(decode_locality_agent_id(&key).unwrap(), "agent/7");
        let hex = key[LOCALITY_KEY_PREFIX.len()..].to_ascii_uppercase();
        let upper = [LOCALITY_KEY_PREFIX, hex.as_slice()].concat();
        assert_ne!(upper, key);
        assert!(decode_locality_agent_id(&upper).is_err());
        assert!(decode_locality_agent_id(LOCALITY_KEY_PREFIX).is_err());
        let mut locality = AgentLocality::new("agent/7", 2, "west".to_owned(), 5);
        locality.seal(5).unwrap();
        let plain = build_locality_index_mutations(&locality).unwrap();
        assert_eq!(plain.ordered.len(), 1);
        locality.zone_of_influence = Some(
            ZoneOfInfluence::new("z")
                .with_cell("c1", 2)
                .with_cell("c2", 3),
        );
        let zoned = build_locality_index_mutations(&locality).unwrap();
        let cells: Vec<_> = zoned
            .ordered
            .iter()
            .filter(|e| e.index_id == IDX_ZONE_BY_CELL)
            .collect();
        assert_eq!(zoned.ordered.len(), 4);
        assert_eq!(cells.len(), 2);
        let posting: ZoneCellPosting = serde_json::from_slice(&cells[0].summary).unwrap();
        assert_eq!(posting.zone_total_weight, 5);
        assert!(cells[0]
            .sort_key
            .starts_with(&encode_locality_prefix(Some("c1"))));
    }
}
