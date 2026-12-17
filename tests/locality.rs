//! Context locality, witnessed bridge hops and Zone-of-Influence collision advisories against
//! an ephemeral in-process Membus server. Every neighborhood, node and predicate name below is
//! a test fixture; the library assumes none of them.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use membus::{
    Ack, Client, GraphEdgeEntry, IndexMutations, IndexedMutation, MembusServer, MutationOp,
    RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine, WriteMutation,
};
use membus_agent_registry::{
    bridge_edge_id, zone_overlap, AgentRegistryV2, BridgeEdgeRef, BridgeHopClaim,
    BridgeWitnessGraph, CollisionAdvisoryPage, CollisionScope, LocalityScope, PageCursor,
    ProcessIdentity, RegisterRequest, RegistryError, UnregisterRequest, ZoneOfInfluence,
    BASIS_POINTS,
};
use tempfile::TempDir;

const NAMESPACE: &str = "locality-test";
const GRAPH_NS: &str = "witness-graph";
const GRAPH_INDEX: &str = "deps";
const MEMBER_OF: &str = "member-of";
const DEPENDS_ON: &str = "depends-on";
const NOW: u64 = 1_000_000;

struct TestEnv {
    _dir: TempDir,
    server: ServerHandle,
    client: Client,
    registry: AgentRegistryV2,
}

impl TestEnv {
    async fn start() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .expect("open rocksdb"),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let server = MembusServer::new(
            storage as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        );
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server = server.bind_tcp(addr).await.expect("bind tcp");
        let client = Client::connect(server.endpoint()).await.expect("connect");
        Self {
            _dir: dir,
            server,
            client: client.clone(),
            registry: AgentRegistryV2::new(client, NAMESPACE),
        }
    }

    async fn registry_in(&self, namespace: &str) -> AgentRegistryV2 {
        let client = Client::connect(self.server.endpoint())
            .await
            .expect("connect");
        AgentRegistryV2::new(client, namespace)
    }

    /// Assert `src -[rel]-> dst` in the witness graph, owned by its own assertion record.
    async fn assert_edge(&self, src: &str, rel: &str, dst: &str) {
        let key = format!("assertion/{src}/{rel}/{dst}").into_bytes();
        let mutation = IndexedMutation {
            mutation: WriteMutation {
                namespace: GRAPH_NS.to_owned(),
                key,
                op: MutationOp::Put {
                    value: b"{}".to_vec(),
                },
            },
            indexes: Some(IndexMutations {
                ordered: Vec::new(),
                edges: vec![GraphEdgeEntry {
                    index_id: GRAPH_INDEX.to_owned(),
                    src_id: src.as_bytes().to_vec(),
                    rel_label: rel.as_bytes().to_vec(),
                    dst_id: dst.as_bytes().to_vec(),
                    meta: Vec::new(),
                }],
            }),
            search_op: None,
        };
        self.client
            .commit_indexed_tx(Vec::new(), vec![mutation], Ack::Flush)
            .await
            .expect("assert edge");
    }
}

fn process(n: u32) -> ProcessIdentity {
    ProcessIdentity::new(30_000 + n, 5_000 + u64::from(n))
}

fn agent(n: u32) -> String {
    format!("agent-{n:03}")
}

async fn register(registry: &AgentRegistryV2, n: u32) {
    registry
        .register_host(RegisterRequest::new(agent(n), process(n)))
        .await
        .expect("register host");
}

async fn take_down(registry: &AgentRegistryV2, n: u32) {
    registry
        .unregister(UnregisterRequest::new(agent(n), process(n)))
        .await
        .expect("unregister");
}

fn graph() -> BridgeWitnessGraph {
    BridgeWitnessGraph::new(GRAPH_NS, GRAPH_INDEX, MEMBER_OF)
}

fn claim(hop_id: &str, to: &str, src: &str, dst: &str) -> BridgeHopClaim {
    let mut claim = BridgeHopClaim::new(
        hop_id,
        to,
        BridgeEdgeRef::new(src, DEPENDS_ON, dst),
        "resolve a cross-neighborhood dependency",
        NOW,
    );
    claim.granted_tokens = 4_000;
    claim.used_tokens = 1_200;
    claim.requested_edition = Some("edition-7".to_owned());
    claim.returned_edition = Some("edition-7".to_owned());
    claim.handed_back = true;
    claim
}

/// Two neighborhoods joined by one directed dependency `w-1 -> e-1`.
async fn two_neighborhoods(env: &TestEnv) {
    env.assert_edge("w-1", MEMBER_OF, "west").await;
    env.assert_edge("w-2", MEMBER_OF, "west").await;
    env.assert_edge("e-1", MEMBER_OF, "east").await;
    env.assert_edge("w-1", DEPENDS_ON, "e-1").await;
    env.assert_edge("w-1", DEPENDS_ON, "w-2").await;
}

#[tokio::test]
async fn witnessed_bridge_hop_is_recorded_with_its_edge_id_and_locality_ratio() {
    let env = TestEnv::start().await;
    two_neighborhoods(&env).await;
    let reg = &env.registry;
    register(reg, 1).await;

    let bound = reg
        .bind_home_neighborhood(&agent(1), "west", NOW)
        .await
        .unwrap();
    assert_eq!(bound.locality.home_neighborhood_id, "west");
    assert_eq!(
        bound.locality.locality_ratio, None,
        "no reads: ratio unavailable"
    );
    assert_eq!(bound.locality.zone_of_influence_id(), None);

    reg.record_home_reads(&agent(1), 3, NOW).await.unwrap();
    let hopped = reg
        .record_bridge_hop(&agent(1), &graph(), claim("hop-1", "east", "w-1", "e-1"))
        .await
        .unwrap();
    let locality = &hopped.locality;
    assert_eq!(locality.bridge_hops.len(), 1);
    let hop = &locality.bridge_hops[0];
    assert_eq!(hop.from_neighborhood_id, "west");
    assert_eq!(hop.to_neighborhood_id, "east");
    let edge = BridgeEdgeRef::new("w-1", DEPENDS_ON, "e-1");
    assert_eq!(
        hop.edge.edge_id(),
        bridge_edge_id(GRAPH_NS, GRAPH_INDEX, &edge)
    );
    assert_eq!(hop.edge.edge(), &edge);
    assert!(hop.edge.witness_snapshot_seq() > 0);
    assert_eq!((locality.home_reads, locality.cross_island_reads), (3, 1));
    assert_eq!(locality.locality_ratio, Some(0.75));

    // Replaying the identical event is idempotent; reusing its id for other content is refused.
    let replay = reg
        .record_bridge_hop(&agent(1), &graph(), claim("hop-1", "east", "w-1", "e-1"))
        .await
        .unwrap();
    assert_eq!(replay.kv_version, hopped.kv_version);
    let mut altered = claim("hop-1", "east", "w-1", "e-1");
    altered.used_tokens = 9;
    assert!(matches!(
        reg.record_bridge_hop(&agent(1), &graph(), altered).await,
        Err(RegistryError::Conflict(_))
    ));

    let stored = reg.locality(&agent(1)).await.unwrap().unwrap();
    assert_eq!(stored, hopped);
}

#[tokio::test]
async fn unwitnessed_hops_are_refused_and_record_nothing() {
    let env = TestEnv::start().await;
    two_neighborhoods(&env).await;
    env.assert_edge("x-1", MEMBER_OF, "elsewhere").await;
    env.assert_edge("w-1", DEPENDS_ON, "x-9").await;
    let reg = &env.registry;
    register(reg, 1).await;
    let before = reg
        .bind_home_neighborhood(&agent(1), "west", NOW)
        .await
        .unwrap();

    let fabricated = [
        // No such edge at all.
        claim("f-1", "east", "w-2", "e-1"),
        // The real edge read in the wrong direction.
        claim("f-2", "east", "e-1", "w-1"),
        // A real edge whose destination is not a member of the claimed neighborhood.
        claim("f-3", "elsewhere", "w-1", "e-1"),
        // A real edge whose destination belongs to no neighborhood.
        claim("f-4", "east", "w-1", "x-9"),
        // An edge inside the home neighborhood is not a bridge to another one.
        claim("f-5", "east", "w-1", "w-2"),
        // A hop that never leaves home.
        claim("f-8", "west", "w-1", "w-2"),
    ];
    for bad in fabricated {
        let hop_id = bad.hop_id.clone();
        let outcome = reg.record_bridge_hop(&agent(1), &graph(), bad).await;
        assert!(
            matches!(outcome, Err(RegistryError::Unwitnessed(_))),
            "{hop_id}: {outcome:?}"
        );
    }
    let mut wrong_predicate = claim("f-6", "east", "w-1", "e-1");
    wrong_predicate.edge.predicate = "cites".to_owned();
    assert!(matches!(
        reg.record_bridge_hop(&agent(1), &graph(), wrong_predicate)
            .await,
        Err(RegistryError::Unwitnessed(_))
    ));
    let other_graph = BridgeWitnessGraph::new(GRAPH_NS, "other-index", MEMBER_OF);
    assert!(matches!(
        reg.record_bridge_hop(&agent(1), &other_graph, claim("f-7", "east", "w-1", "e-1"))
            .await,
        Err(RegistryError::Unwitnessed(_))
    ));

    let after = reg.locality(&agent(1)).await.unwrap().unwrap();
    assert_eq!(after, before, "a refused hop leaves the record untouched");
    assert!(after.locality.bridge_hops.is_empty());
    assert_eq!(after.locality.cross_island_reads, 0);
}

#[tokio::test]
async fn locality_is_bound_to_a_live_agent_generation() {
    let env = TestEnv::start().await;
    two_neighborhoods(&env).await;
    let reg = &env.registry;

    assert!(matches!(
        reg.bind_home_neighborhood(&agent(9), "west", NOW).await,
        Err(RegistryError::NotFound(_))
    ));
    register(reg, 1).await;
    assert!(matches!(
        reg.record_home_reads(&agent(1), 1, NOW).await,
        Err(RegistryError::NotFound(_)),
    ));
    let bound = reg
        .bind_home_neighborhood(&agent(1), "west", NOW)
        .await
        .unwrap();
    let same = reg
        .bind_home_neighborhood(&agent(1), "west", NOW + 1)
        .await
        .unwrap();
    assert_eq!(
        same.kv_version, bound.kv_version,
        "unchanged binding writes nothing"
    );

    take_down(reg, 1).await;
    for outcome in [
        reg.record_home_reads(&agent(1), 1, NOW).await,
        reg.bind_home_neighborhood(&agent(1), "east", NOW).await,
        reg.record_bridge_hop(&agent(1), &graph(), claim("h", "east", "w-1", "e-1"))
            .await,
    ] {
        assert!(
            matches!(outcome, Err(RegistryError::Conflict(_))),
            "{outcome:?}"
        );
    }

    assert!(reg.clear_locality(&agent(1)).await.unwrap());
    assert!(!reg.clear_locality(&agent(1)).await.unwrap());
    assert!(reg.locality(&agent(1)).await.unwrap().is_none());
    let page = reg.collect_localities(&LocalityScope::All).await.unwrap();
    assert!(page.items.is_empty() && !page.truncated);
}

#[tokio::test]
async fn locality_pages_never_report_record_fifty_one_as_covered_by_a_fifty_row_page() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    for n in 1..=51 {
        register(reg, n).await;
        let home = if n % 2 == 0 { "east" } else { "west" };
        reg.bind_home_neighborhood(&agent(n), home, NOW)
            .await
            .unwrap();
    }

    let first = reg
        .locality_page(&LocalityScope::All, None, 50)
        .await
        .unwrap();
    assert_eq!(first.scope, "locality_by_home:*");
    assert_eq!(
        (first.items.len(), first.covered_count, first.total_or_more),
        (50, 50, 51)
    );
    assert!(first.truncated);
    let cursor: PageCursor = first
        .next_cursor
        .clone()
        .unwrap()
        .to_string()
        .parse()
        .unwrap();
    let second = reg
        .locality_page(&LocalityScope::All, Some(&cursor), 50)
        .await
        .unwrap();
    assert_eq!(
        (
            second.items.len(),
            second.covered_count,
            second.total_or_more
        ),
        (1, 51, 51)
    );
    assert!(!second.truncated && second.next_cursor.is_none());

    let all = reg.collect_localities(&LocalityScope::All).await.unwrap();
    let ids: BTreeSet<_> = all
        .items
        .iter()
        .map(|l| l.locality.agent_id.clone())
        .collect();
    assert_eq!(ids.len(), 51);
    assert_eq!((all.covered_count, all.total_or_more), (51, 51));

    let west = reg
        .collect_localities(&LocalityScope::Home("west".to_owned()))
        .await
        .unwrap();
    assert_eq!(west.items.len(), 26);
    assert!(west
        .items
        .iter()
        .all(|l| l.locality.home_neighborhood_id == "west"));

    // A cursor resumes only its own scope and namespace.
    let west_scope = LocalityScope::Home("west".to_owned());
    assert!(reg
        .locality_page(&west_scope, Some(&cursor), 50)
        .await
        .is_err());
    let other = env.registry_in("other-locality-ns").await;
    assert!(other
        .locality_page(&LocalityScope::All, Some(&cursor), 50)
        .await
        .is_err());
}

const FLEET: u32 = 60;
const HOMES: [&str; 3] = ["north", "south", "west"];
const THRESHOLD_BP: u32 = 2_500;

fn fleet_zone(n: u32) -> ZoneOfInfluence {
    let cells = [(n * 7) % 13, (n * 5 + 1) % 13, (n * 3 + 2) % 13];
    let mut zone = ZoneOfInfluence::new(format!("change-{n:03}"));
    for (i, cell) in cells.into_iter().enumerate() {
        zone = zone.with_cell(format!("cell-{cell:02}"), 1 + (n + i as u32) % 4);
    }
    if n.is_multiple_of(11) {
        zone = zone.with_expiry(NOW - 1);
    }
    zone
}

fn fleet_home(n: u32) -> &'static str {
    HOMES[(n % 3) as usize]
}

/// Agents that are up with an unexpired zone.
fn fleet_active(n: u32) -> bool {
    !n.is_multiple_of(11) && !n.is_multiple_of(13)
}

/// Every colliding unordered pair, by brute force over the fixtures.
fn oracle(scope_home: Option<&str>) -> BTreeSet<(String, String, u32)> {
    let mut pairs = BTreeSet::new();
    for a in 1..=FLEET {
        for b in (a + 1)..=FLEET {
            if !fleet_active(a) || !fleet_active(b) {
                continue;
            }
            if scope_home.is_some_and(|h| fleet_home(a) != h && fleet_home(b) != h) {
                continue;
            }
            let overlap = zone_overlap(&fleet_zone(a), &fleet_zone(b));
            if overlap.overlap_bp >= THRESHOLD_BP {
                pairs.insert((agent(a), agent(b), overlap.overlap_bp));
            }
        }
    }
    pairs
}

fn reported(pages: &[CollisionAdvisoryPage]) -> Vec<(String, String, u32)> {
    pages
        .iter()
        .flat_map(|p| &p.advisories)
        .map(|a| {
            let (x, y) = if a.subject_agent_id < a.partner_agent_id {
                (a.subject_agent_id.clone(), a.partner_agent_id.clone())
            } else {
                (a.partner_agent_id.clone(), a.subject_agent_id.clone())
            };
            (x, y, a.overlap_bp)
        })
        .collect()
}

async fn fleet(env: &TestEnv) {
    let reg = &env.registry;
    for n in 1..=FLEET {
        register(reg, n).await;
        reg.bind_home_neighborhood(&agent(n), fleet_home(n), NOW)
            .await
            .unwrap();
        reg.set_zone_of_influence(&agent(n), Some(fleet_zone(n)), NOW)
            .await
            .unwrap();
        if n.is_multiple_of(13) {
            take_down(reg, n).await;
        }
    }
}

async fn walk(
    reg: &AgentRegistryV2,
    scope: &CollisionScope,
    limit: usize,
) -> Vec<CollisionAdvisoryPage> {
    let mut pages = Vec::new();
    let mut cursor: Option<PageCursor> = None;
    loop {
        let page = reg
            .collision_advisories(scope, cursor.as_ref(), limit, NOW)
            .await
            .unwrap();
        cursor = page.next_cursor.clone();
        let done = !page.truncated;
        pages.push(page);
        if done {
            return pages;
        }
    }
}

#[tokio::test]
async fn collision_advisories_match_the_oracle_across_resumable_pages() {
    let env = TestEnv::start().await;
    fleet(&env).await;
    let reg = &env.registry;
    let scope = CollisionScope::fleet(THRESHOLD_BP);
    let expected = oracle(None);
    assert!(expected.len() > 10, "fixture must produce real collisions");

    let pages = walk(reg, &scope, 25).await;
    assert_eq!(pages.len(), 3);
    let coverage: Vec<_> = pages
        .iter()
        .map(|p| (p.covered_count, p.total_or_more, p.truncated))
        .collect();
    assert_eq!(
        coverage,
        vec![(25, 26, true), (50, 51, true), (60, 60, false)]
    );
    let found = reported(&pages);
    let distinct: BTreeSet<_> = found.iter().cloned().collect();
    assert_eq!(found.len(), distinct.len(), "each pair is reported once");
    assert_eq!(distinct, expected);
    for advisory in pages.iter().flat_map(|p| &p.advisories) {
        assert!(advisory.overlap_bp >= THRESHOLD_BP && advisory.overlap_bp <= BASIS_POINTS);
        assert!(!advisory.shared_cells.is_empty());
        assert_eq!(
            advisory.cross_neighborhood,
            advisory.subject_home_neighborhood_id != advisory.partner_home_neighborhood_id
        );
    }

    let collected = reg.collect_collision_advisories(&scope, NOW).await.unwrap();
    assert_eq!(
        reported(std::slice::from_ref(&collected))
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    assert_eq!((collected.covered_count, collected.total_or_more), (60, 60));
    assert!(!collected.truncated && collected.next_cursor.is_none());
}

#[tokio::test]
async fn home_scoped_collisions_include_partners_homed_elsewhere_exactly_once() {
    let env = TestEnv::start().await;
    fleet(&env).await;
    let reg = &env.registry;
    for home in HOMES {
        let scope = CollisionScope::home(home, THRESHOLD_BP);
        let pages = walk(reg, &scope, 7).await;
        let last = pages.last().unwrap();
        assert_eq!(
            last.covered_count, 20,
            "{home}: every zone holder homed there"
        );
        let found = reported(&pages);
        let distinct: BTreeSet<_> = found.iter().cloned().collect();
        assert_eq!(found.len(), distinct.len(), "{home}: no duplicate pair");
        assert_eq!(distinct, oracle(Some(home)), "{home}");
        assert!(pages
            .iter()
            .flat_map(|p| &p.advisories)
            .all(|a| a.subject_home_neighborhood_id == home));
    }
}

#[tokio::test]
async fn collision_cursors_are_bound_to_threshold_scope_and_namespace() {
    let env = TestEnv::start().await;
    fleet(&env).await;
    let reg = &env.registry;
    let scope = CollisionScope::fleet(THRESHOLD_BP);
    let first = reg
        .collision_advisories(&scope, None, 10, NOW)
        .await
        .unwrap();
    let cursor = first.next_cursor.unwrap();

    for other in [
        CollisionScope::fleet(THRESHOLD_BP + 1),
        CollisionScope::home("north", THRESHOLD_BP),
    ] {
        assert!(matches!(
            reg.collision_advisories(&other, Some(&cursor), 10, NOW)
                .await,
            Err(RegistryError::InvalidArgument(_))
        ));
    }
    let other_ns = env.registry_in("other-locality-ns").await;
    assert!(other_ns
        .collision_advisories(&scope, Some(&cursor), 10, NOW)
        .await
        .is_err());
    assert!(reg
        .collision_advisories(&CollisionScope::fleet(0), None, 10, NOW)
        .await
        .is_err());

    // Retiring a zone removes its pairs from the next traversal.
    let busiest = oracle(None)
        .iter()
        .next()
        .map(|(a, _, _)| a.clone())
        .unwrap();
    reg.set_zone_of_influence(&busiest, None, NOW)
        .await
        .unwrap();
    let after = reg.collect_collision_advisories(&scope, NOW).await.unwrap();
    assert!(after
        .advisories
        .iter()
        .all(|a| a.subject_agent_id != busiest && a.partner_agent_id != busiest));
    assert_eq!(after.covered_count, 59);
}

#[tokio::test]
async fn moving_home_neighborhood_resets_foreign_telemetry_and_postings() {
    let env = TestEnv::start().await;
    two_neighborhoods(&env).await;
    let reg = &env.registry;
    register(reg, 1).await;

    reg.bind_home_neighborhood(&agent(1), "west", NOW)
        .await
        .unwrap();
    reg.record_home_reads(&agent(1), 3, NOW + 1).await.unwrap();
    reg.record_bridge_hop(&agent(1), &graph(), claim("hop-west", "east", "w-1", "e-1"))
        .await
        .unwrap();
    let zone = ZoneOfInfluence::new("west-zone").with_cell("cell-w", 4);
    let before_move = reg
        .set_zone_of_influence(&agent(1), Some(zone), NOW + 2)
        .await
        .unwrap();
    assert_eq!(before_move.locality.home_reads, 3);
    assert_eq!(before_move.locality.cross_island_reads, 1);
    assert_eq!(before_move.locality.bridge_hops.len(), 1);
    assert!(before_move.locality.zone_of_influence.is_some());

    // Move home from west -> east: telemetry resets so east never reports west-era reads or hops.
    let moved = reg
        .bind_home_neighborhood(&agent(1), "east", NOW + 10)
        .await
        .unwrap();
    assert_eq!(moved.locality.home_neighborhood_id, "east");
    assert_eq!(moved.locality.home_reads, 0);
    assert_eq!(moved.locality.cross_island_reads, 0);
    assert_eq!(moved.locality.locality_ratio, None);
    assert!(moved.locality.bridge_hops.is_empty());
    assert!(moved.locality.zone_of_influence.is_none());
    assert!(moved.locality.revision > before_move.locality.revision);
    assert_eq!(moved.locality.updated_at_ms, NOW + 10);

    let west_page = reg
        .collect_localities(&LocalityScope::Home("west".to_owned()))
        .await
        .unwrap();
    assert!(west_page.items.is_empty());

    let east_page = reg
        .collect_localities(&LocalityScope::Home("east".to_owned()))
        .await
        .unwrap();
    assert_eq!(east_page.items.len(), 1);
    let summary = east_page.items[0].locality.summary();
    assert_eq!(summary.home_neighborhood_id, "east");
    assert_eq!(summary.locality_ratio, None);
    assert_eq!(summary.recent_bridge_hops, 0);
    assert_eq!(summary.last_bridge_edge_id, None);
    assert_eq!(summary.zone_of_influence_id, None);
}

#[tokio::test]
async fn hop_grant_expiry_is_enforced_and_updated_at_ms_is_monotone() {
    let env = TestEnv::start().await;
    two_neighborhoods(&env).await;
    let reg = &env.registry;
    register(reg, 1).await;
    reg.bind_home_neighborhood(&agent(1), "west", NOW)
        .await
        .unwrap();

    // Expired grant (expires_at_ms <= observed_at_ms) is refused and writes nothing.
    for exp in [NOW - 1, NOW] {
        let mut expired = claim("hop-expired", "east", "w-1", "e-1");
        expired.expires_at_ms = Some(exp);
        let err = reg
            .record_bridge_hop(&agent(1), &graph(), expired)
            .await
            .expect_err("expired hop claim must be refused");
        assert!(matches!(err, RegistryError::InvalidArgument(_)));
    }
    let untouched = reg.locality(&agent(1)).await.unwrap().unwrap();
    assert_eq!(untouched.locality.cross_island_reads, 0);
    assert!(untouched.locality.bridge_hops.is_empty());

    // Unexpired grant succeeds.
    let mut valid = claim("hop-valid", "east", "w-1", "e-1");
    valid.expires_at_ms = Some(NOW + 1);
    let first = reg
        .record_bridge_hop(&agent(1), &graph(), valid)
        .await
        .unwrap();
    assert_eq!(first.locality.updated_at_ms, NOW);

    // Late claim with an older observed_at_ms does not move updated_at_ms backwards.
    let mut late = claim("hop-late", "east", "w-1", "e-1");
    late.observed_at_ms = NOW - 50;
    late.expires_at_ms = Some(NOW - 10);
    let second = reg
        .record_bridge_hop(&agent(1), &graph(), late)
        .await
        .unwrap();
    assert_eq!(second.locality.updated_at_ms, NOW);
    assert_eq!(second.locality.cross_island_reads, 2);
}

#[tokio::test]
async fn locality_counters_are_replay_stable_for_home_batches_and_aged_out_hops() {
    let env = TestEnv::start().await;
    two_neighborhoods(&env).await;
    let reg = &env.registry;
    register(reg, 1).await;
    reg.bind_home_neighborhood(&agent(1), "west", NOW)
        .await
        .unwrap();

    // 1. Idempotent home-read batches deduplicate retries and reject conflicting reuse.
    let first_batch = reg
        .record_home_reads_idempotent(&agent(1), "batch-1", 5, NOW + 1)
        .await
        .unwrap();
    assert_eq!(first_batch.locality.home_reads, 5);
    let replay_batch = reg
        .record_home_reads_idempotent(&agent(1), "batch-1", 5, NOW + 2)
        .await
        .unwrap();
    assert_eq!(replay_batch.kv_version, first_batch.kv_version);
    assert_eq!(replay_batch.locality.home_reads, 5);
    let conflict_batch = reg
        .record_home_reads_idempotent(&agent(1), "batch-1", 6, NOW + 3)
        .await;
    assert!(matches!(conflict_batch, Err(RegistryError::Conflict(_))));

    // 2. Bridge hop replay stays idempotent and conflict-checked after aging out of the 32-hop ring.
    let hop0 = claim("hop-0", "east", "w-1", "e-1");
    reg.record_bridge_hop(&agent(1), &graph(), hop0.clone())
        .await
        .unwrap();
    let total_extra = membus_agent_registry::MAX_RECENT_BRIDGE_HOPS + 4;
    for i in 1..=total_extra {
        let c = claim(&format!("hop-{i}"), "east", "w-1", "e-1");
        reg.record_bridge_hop(&agent(1), &graph(), c).await.unwrap();
    }
    let after_ring = reg.locality(&agent(1)).await.unwrap().unwrap();
    assert!(
        !after_ring
            .locality
            .bridge_hops
            .iter()
            .any(|h| h.hop_id == "hop-0"),
        "hop-0 must have aged out of the recent ring"
    );
    let expected_cross = (total_extra + 1) as u64;
    assert_eq!(after_ring.locality.cross_island_reads, expected_cross);

    // Replaying identical aged-out hop-0 returns unchanged without incrementing cross_island_reads.
    let replayed = reg
        .record_bridge_hop(&agent(1), &graph(), hop0.clone())
        .await
        .unwrap();
    assert_eq!(replayed.kv_version, after_ring.kv_version);
    assert_eq!(replayed.locality.cross_island_reads, expected_cross);

    // Reusing aged-out hop-0 with different content is refused with Conflict.
    let mut altered = hop0;
    altered.used_tokens += 1;
    assert!(matches!(
        reg.record_bridge_hop(&agent(1), &graph(), altered).await,
        Err(RegistryError::Conflict(_))
    ));
}
