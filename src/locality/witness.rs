//! Bridge-edge witnessing against a caller-named Membus graph index at one pinned snapshot.

use membus::{GraphDirection, NeighborQueryOptions};

use crate::registry::{AgentRegistryV2, AgentSnapshot};
use crate::types::{
    BridgeEdgeRef, BridgeHopClaim, BridgeWitnessGraph, RegistryError, WitnessedEdge,
};

/// Neighbor postings read per graph query page.
const WITNESS_PAGE_LIMIT: usize = 256;

/// Pages scanned per `(node, predicate)` before the witness check gives up.
const MAX_WITNESS_PAGES: usize = 16;

/// Read the claimed bridge edge and both endpoint memberships from `graph` at one snapshot.
pub(super) async fn witness_bridge_edge(
    registry: &AgentRegistryV2,
    graph: &BridgeWitnessGraph,
    home: &str,
    claim: &BridgeHopClaim,
) -> Result<WitnessedEdge, RegistryError> {
    if home == claim.to_neighborhood_id {
        return Err(RegistryError::Unwitnessed(format!(
            "hop '{}' does not leave home neighborhood '{home}'",
            claim.hop_id
        )));
    }
    let snap = registry.open_snapshot().await?;
    let verified = verify_at(&snap, graph, home, &claim.to_neighborhood_id, &claim.edge).await;
    let seq = snap.snapshot_seq();
    let _ = snap.close().await;
    verified?;
    Ok(WitnessedEdge::witnessed(graph, claim.edge.clone(), seq))
}

async fn verify_at(
    snap: &AgentSnapshot,
    graph: &BridgeWitnessGraph,
    from: &str,
    to: &str,
    edge: &BridgeEdgeRef,
) -> Result<(), RegistryError> {
    let membership = graph.membership_predicate.as_str();
    let checks = [
        (
            "bridge edge",
            edge.source_node.as_str(),
            edge.predicate.as_str(),
            edge.destination_node.as_str(),
        ),
        (
            "source membership",
            edge.source_node.as_str(),
            membership,
            from,
        ),
        (
            "destination membership",
            edge.destination_node.as_str(),
            membership,
            to,
        ),
    ];
    for (what, source, predicate, destination) in checks {
        if !edge_present(snap, graph, source, predicate, destination).await? {
            return Err(RegistryError::Unwitnessed(format!(
                "{what} '{source}' -[{predicate}]-> '{destination}' is absent from graph '{}/{}'",
                graph.namespace, graph.index_id
            )));
        }
    }
    Ok(())
}

/// Whether the directed edge `source -[predicate]-> destination` exists at the snapshot.
async fn edge_present(
    snap: &AgentSnapshot,
    graph: &BridgeWitnessGraph,
    source: &str,
    predicate: &str,
    destination: &str,
) -> Result<bool, RegistryError> {
    let mut after_cursor = None;
    for _ in 0..MAX_WITNESS_PAGES {
        let page = snap
            .membus_snapshot()
            .query_neighbors(
                &graph.namespace,
                &graph.index_id,
                source.as_bytes(),
                NeighborQueryOptions {
                    direction: GraphDirection::Out,
                    rel_filter: Some(predicate.as_bytes().to_vec()),
                    after_cursor,
                    limit: WITNESS_PAGE_LIMIT,
                    max_bytes: None,
                },
            )
            .await
            .map_err(RegistryError::from_membus)?;
        if page.edges.iter().any(|e| {
            e.direction == GraphDirection::Out
                && e.src_id == source.as_bytes()
                && e.rel_label == predicate.as_bytes()
                && e.dst_id == destination.as_bytes()
        }) {
            return Ok(true);
        }
        if !page.truncated {
            return Ok(false);
        }
        after_cursor = Some(page.next_cursor.ok_or_else(|| {
            RegistryError::Corrupt(format!(
                "graph '{}/{}' reported more '{source}' -[{predicate}]-> edges without a cursor",
                graph.namespace, graph.index_id
            ))
        })?);
    }
    Err(RegistryError::Capacity(format!(
        "witness scan of '{source}' -[{predicate}]-> exceeded {} edges",
        WITNESS_PAGE_LIMIT * MAX_WITNESS_PAGES
    )))
}
