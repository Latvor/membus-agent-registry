//! Machine coverage across fixed page boundaries: machine #51 must never vanish behind a
//! 50-row page, every page must state its coverage, and an off-page revision must be
//! discoverable through the resumable cursor or a full traversal.

use std::net::SocketAddr;
use std::sync::Arc;

use membus::{
    Client, Endpoint, MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker,
    SignalConfig, SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use membus_agent_registry::{
    AgentPage, AgentRegistryV2, AgentScope, AgentState, PageCursor, ProcessIdentity,
    RegisterRequest, RegistryError, NODE_ID_TAG_KEY,
};
use serde_json::json;
use tempfile::TempDir;

const NAMESPACE: &str = "machine-pages-test";
const PAGE: usize = 50;

struct TestEnv {
    _dir: TempDir,
    server: ServerHandle,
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
            registry: AgentRegistryV2::new(client, NAMESPACE),
        }
    }

    async fn registry_in(&self, namespace: &str) -> AgentRegistryV2 {
        let client = Client::connect(self.server.endpoint())
            .await
            .expect("connect");
        AgentRegistryV2::new(client, namespace)
    }
}

fn machine(n: usize) -> String {
    format!("machine-{n:03}")
}

fn agent(n: usize) -> String {
    format!("agent-{n:03}")
}

fn machine_request(n: usize, eligible: bool) -> RegisterRequest {
    let pid = 20_000 + u32::try_from(n).expect("small machine number");
    let mut req = RegisterRequest::new(agent(n), ProcessIdentity::new(pid, 1_000 + n as u64));
    req.tags
        .insert(NODE_ID_TAG_KEY.to_owned(), json!(machine(n)));
    req.tags.insert("eligible".to_owned(), json!(eligible));
    req
}

/// One agent per machine, `count` machines, all initially eligible.
async fn seed_machines(registry: &AgentRegistryV2, count: usize) {
    for n in 1..=count {
        registry
            .register_host(machine_request(n, true))
            .await
            .expect("register machine agent");
    }
}

fn machines_on(page: &AgentPage) -> Vec<String> {
    page.items
        .iter()
        .map(|item| {
            item.record.tags[NODE_ID_TAG_KEY]
                .as_str()
                .expect("node_id tag")
                .to_owned()
        })
        .collect()
}

fn find(page: &AgentPage, n: usize) -> Option<&membus_agent_registry::VersionedAgent> {
    page.items.iter().find(|item| item.record.id == agent(n))
}

fn assert_coverage(page: &AgentPage, covered: usize, total_or_more: usize, truncated: bool) {
    assert_eq!(
        page.covered_count, covered,
        "covered_count on {}",
        page.scope
    );
    assert_eq!(
        page.total_or_more, total_or_more,
        "total_or_more on {}",
        page.scope
    );
    assert_eq!(page.truncated, truncated, "truncated on {}", page.scope);
    assert_eq!(
        page.next_cursor.is_some(),
        truncated,
        "next_cursor on {}",
        page.scope
    );
}

#[tokio::test]
async fn machines_50_51_and_150_are_covered_across_fifty_row_pages() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    seed_machines(reg, 150).await;
    let fleet = AgentScope::all_nodes();

    let first = reg.page(&fleet, None, PAGE).await.expect("page 1");
    assert_eq!(first.scope, "by_tag:node_id");
    assert_eq!(first.items.len(), PAGE);
    assert_eq!(
        machines_on(&first).last().map(String::as_str),
        Some("machine-050")
    );
    assert!(find(&first, 50).is_some());
    assert!(
        find(&first, 51).is_none(),
        "machine #51 lies past the first page"
    );
    // The first page must say it is not complete coverage.
    assert_coverage(&first, 50, 51, true);
    assert!(!first.is_complete());

    let second = reg
        .page(&fleet, first.next_cursor.as_ref(), PAGE)
        .await
        .expect("page 2");
    assert_eq!(
        machines_on(&second).first().map(String::as_str),
        Some("machine-051")
    );
    assert!(find(&second, 51).is_some());
    assert_coverage(&second, 100, 101, true);

    let third = reg
        .page(&fleet, second.next_cursor.as_ref(), PAGE)
        .await
        .expect("page 3");
    assert!(find(&third, 150).is_some());
    assert_eq!(
        machines_on(&third).last().map(String::as_str),
        Some("machine-150")
    );
    assert_coverage(&third, 150, 150, false);
    assert!(third.is_complete());

    let mut walked: Vec<String> = Vec::new();
    for page in [&first, &second, &third] {
        walked.extend(machines_on(page));
    }
    let expected: Vec<String> = (1..=150).map(machine).collect();
    assert_eq!(walked, expected, "every machine exactly once, in order");

    let all = reg.collect(&fleet).await.expect("collect fleet");
    assert_eq!(machines_on(&all), expected);
    assert_coverage(&all, 150, 150, false);
}

#[tokio::test]
async fn exactly_fifty_machines_fit_one_complete_page() {
    let env = TestEnv::start().await;
    seed_machines(&env.registry, 50).await;
    let page = env
        .registry
        .page(&AgentScope::all_nodes(), None, PAGE)
        .await
        .expect("page");
    assert_eq!(page.items.len(), 50);
    assert!(find(&page, 50).is_some());
    assert_coverage(&page, 50, 50, false);
}

#[tokio::test]
async fn off_page_eligibility_revision_becomes_discoverable() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    seed_machines(reg, 150).await;
    let fleet = AgentScope::all_nodes();

    let before = reg.page(&fleet, None, PAGE).await.expect("page 1 before");
    let cursor_before = before.next_cursor.clone().expect("page 1 cursor");
    let baseline_51 = reg.get(&agent(51)).await.expect("get").expect("machine 51");

    // Revise eligibility of two off-page machines.
    for n in [51, 150] {
        reg.register_host(machine_request(n, false))
            .await
            .expect("revise eligibility");
    }

    // The default first page is byte-for-byte the same: the revision is off-page. What
    // must differ from a silent stale view is the explicit coverage indicator.
    let after = reg.page(&fleet, None, PAGE).await.expect("page 1 after");
    assert_eq!(after.items, before.items, "revisions are not on page 1");
    assert_coverage(&after, 50, 51, true);
    assert!(after.total_or_more > after.covered_count);

    // Resuming from the cursor captured *before* the revision reaches the revised machine.
    let second = reg
        .page(&fleet, Some(&cursor_before), PAGE)
        .await
        .expect("page 2 after");
    let revised_51 = find(&second, 51).expect("machine 51 on page 2");
    assert_eq!(revised_51.record.tags["eligible"], json!(false));
    assert!(revised_51.kv_version > baseline_51.kv_version);
    assert!(revised_51.record.revision > baseline_51.record.revision);

    // A full traversal and the per-machine scope both see both revisions.
    let all = reg.collect(&fleet).await.expect("collect");
    assert_coverage(&all, 150, 150, false);
    for n in [51, 150] {
        let item = find(&all, n).expect("revised machine in full traversal");
        assert_eq!(item.record.tags["eligible"], json!(false));
        let single = reg
            .list_by_node_id(&machine(n), None, PAGE)
            .await
            .expect("by node");
        assert_eq!(single.scope, format!("by_tag:node_id={}", machine(n)));
        assert_eq!(single.items.len(), 1);
        assert_eq!(single.items[0].record.tags["eligible"], json!(false));
        assert_coverage(&single, 1, 1, false);
    }

    // The eligibility scope itself reports exactly the revised machines.
    let ineligible = reg
        .collect(&AgentScope::Tag {
            key: "eligible".to_owned(),
            value: Some("false".to_owned()),
        })
        .await
        .expect("ineligible");
    assert_eq!(machines_on(&ineligible), vec![machine(51), machine(150)]);
    let eligible = reg
        .by_tag("eligible", Some("true"), None, PAGE)
        .await
        .expect("eligible");
    assert_coverage(&eligible, 50, 51, true);
    assert!(find(&eligible, 51).is_none());
}

#[tokio::test]
async fn pinned_snapshot_traversal_is_complete_despite_concurrent_revision() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    seed_machines(reg, 150).await;
    let fleet = AgentScope::all_nodes();

    let snap = reg.open_snapshot().await.expect("snapshot");
    let first = snap.page(&fleet, None, PAGE).await.expect("page 1");
    reg.register_host(machine_request(51, false))
        .await
        .expect("revise after snapshot");
    let rest = snap.collect(&fleet).await.expect("collect pinned");
    let second = snap
        .page(&fleet, first.next_cursor.as_ref(), PAGE)
        .await
        .expect("page 2 pinned");
    snap.close().await.expect("close");

    assert_coverage(&rest, 150, 150, false);
    assert_eq!(
        find(&rest, 51).unwrap().record.tags["eligible"],
        json!(true)
    );
    assert_eq!(
        find(&second, 51).unwrap().record.tags["eligible"],
        json!(true)
    );
    assert_coverage(&second, 100, 101, true);
}

#[tokio::test]
async fn cursors_are_scoped_to_their_namespace_and_query() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    seed_machines(reg, 51).await;

    let first = reg
        .page(&AgentScope::all_nodes(), None, PAGE)
        .await
        .expect("page 1");
    let cursor = first.next_cursor.expect("cursor");

    let wrong_scope = reg
        .list_by_state(Some(AgentState::Up), Some(cursor.clone()), PAGE)
        .await;
    assert!(matches!(
        wrong_scope,
        Err(RegistryError::InvalidArgument(_))
    ));

    let other = env.registry_in("machine-pages-other").await;
    let wrong_ns = other
        .page(&AgentScope::all_nodes(), Some(&cursor), PAGE)
        .await;
    assert!(matches!(wrong_ns, Err(RegistryError::InvalidArgument(_))));

    // The cursor survives a JSON round trip as an opaque string.
    let text = serde_json::to_value(&cursor).expect("json");
    assert!(text.is_string());
    let parsed: PageCursor = serde_json::from_value(text).expect("parse");
    let second = reg
        .page(&AgentScope::all_nodes(), Some(&parsed), PAGE)
        .await
        .expect("page 2");
    assert_eq!(machines_on(&second), vec![machine(51)]);
    assert_coverage(&second, 51, 51, false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_pages_machines_with_cursor_and_explicit_coverage() {
    let env = TestEnv::start().await;
    seed_machines(&env.registry, 51).await;
    let Endpoint::Tcp(addr) = env.server.endpoint() else {
        panic!("tcp endpoint expected");
    };
    let endpoint = format!("tcp://{addr}");

    let run = |args: Vec<String>| {
        let endpoint = endpoint.clone();
        tokio::task::spawn_blocking(move || run_cli(&endpoint, &args))
    };

    let first = run(strings(&["by-node", "--limit", "50"]))
        .await
        .expect("join");
    assert_eq!(first["scope"], "by_tag:node_id");
    assert_eq!(first["items"].as_array().expect("items").len(), 50);
    assert_eq!(first["covered_count"], 50);
    assert_eq!(first["total_or_more"], 51);
    assert_eq!(first["truncated"], true);
    let cursor = first["next_cursor"]
        .as_str()
        .expect("string cursor")
        .to_owned();

    let second = run(strings(&["by-node", "--limit", "50", "--cursor", &cursor]))
        .await
        .expect("join");
    let items = second["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["record"]["tags"][NODE_ID_TAG_KEY], machine(51));
    assert_eq!(second["covered_count"], 51);
    assert_eq!(second["total_or_more"], 51);
    assert_eq!(second["truncated"], false);
    assert!(second["next_cursor"].is_null());

    let all = run(strings(&["list", "--state", "up", "--all"]))
        .await
        .expect("join");
    assert_eq!(all["scope"], "by_state:up");
    assert_eq!(all["items"].as_array().expect("items").len(), 51);
    assert_eq!(all["covered_count"], 51);
    assert_eq!(all["total_or_more"], 51);
    assert_eq!(all["truncated"], false);

    let one = run(strings(&["by-node", &machine(51)]))
        .await
        .expect("join");
    assert_eq!(one["scope"], format!("by_tag:node_id={}", machine(51)));
    assert_eq!(one["covered_count"], 1);
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn run_cli(endpoint: &str, args: &[String]) -> serde_json::Value {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_membus-agent-registry"));
    cmd.args(["--endpoint", endpoint, "--namespace", NAMESPACE])
        .args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().expect("run cli");
    assert!(
        out.status.success(),
        "cli {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("cli json")
}
