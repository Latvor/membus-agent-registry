use std::collections::BTreeMap;
use std::sync::Arc;

use membus::{
    MembusServer, RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine,
};
use membus_agent_registry::{
    node_lease_resource, validate_node_id, AgentRegistryV2, Client, ProcessIdentity,
    RegisterRequest, NODE_ID_TAG_KEY,
};

#[test]
fn node_id_validation_rejects_traversal_and_separators() {
    assert_eq!(node_lease_resource("workstation-01").unwrap(), "node/workstation-01");
    for bad in ["", "../x", "a/b", "a:b", "-bad", "a..b", "trail."] {
        assert!(validate_node_id(bad).is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn multi_machine_node_heartbeat_and_atomic_lease_fencing_work_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind tcp");

    let client = Client::connect(bound.endpoint()).await.expect("connect");
    let reg = AgentRegistryV2::new(client, "agents");

    // 1. Acquire, inspect (token-free), and renew a multi-machine node heartbeat lease.
    let grant = reg
        .acquire_node_lease("macbook-pro-1", "node-daemon-1", 60_000)
        .await
        .expect("acquire node lease");
    let info = reg
        .inspect_node_lease("macbook-pro-1")
        .await
        .expect("inspect")
        .expect("lease exists");
    assert_eq!(info.holder, "node-daemon-1");
    assert_eq!(info.generation, grant.generation);

    let renewed = reg
        .renew_node_lease(&grant, 60_000)
        .await
        .expect("renew node lease");
    assert_eq!(renewed.generation, grant.generation);

    // 2. Register an agent tagged with `node_id` fenced atomically by the node lease (`T_L`).
    let mut tags = BTreeMap::new();
    tags.insert(
        NODE_ID_TAG_KEY.to_owned(),
        serde_json::Value::String("macbook-pro-1".to_owned()),
    );
    let req = RegisterRequest {
        id: "agent-node-1".to_owned(),
        process: ProcessIdentity {
            pid: 4242,
            creation_filetime: 100_000,
        },
        socket: None,
        codec_id: Some("claude-code".to_owned()),
        tags,
        compute_continuation: Some(membus_agent_registry::ComputeContinuation {
            job_key: "1".repeat(64),
            request_digest: "2".repeat(64),
            continuation: membus_agent_registry::ComputeTaskRef {
                graph_id: "compute-graph".into(),
                node_id: "follow-up".into(),
            },
        }),
        caller_exit_custody: Some(membus_agent_registry::CallerExitCustody {
            job_key: "1".repeat(64),
            namespace: "compute-custody".into(),
            record_id: "original-1".into(),
            generation: 8,
        }),
        registration_id: Some("node-host".to_owned()),
        expected_kv_version: None,
        expected_revision: None,
        logical_id: Some("worker-1".to_owned()),
        canonical_harness: Some("claude".to_owned()),
        headless_capable: true,
    };
    let registered = reg
        .register_host_fenced(req.clone(), &renewed)
        .await
        .expect("fenced registration succeeds");
    assert_eq!(registered.record.id, "agent-node-1");
    assert_eq!(
        registered.record.registrations[0].compute_continuation,
        req.compute_continuation
    );
    assert_eq!(
        registered.record.registrations[0].caller_exit_custody,
        req.caller_exit_custody
    );

    // 3. Query agents belonging to `macbook-pro-1` in O(log N) via `list_by_node_id`.
    let page = reg
        .list_by_node_id("macbook-pro-1", None, 20)
        .await
        .expect("list_by_node_id");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].record.id, "agent-node-1");

    // 4. Forged lease token fails closed atomically without advancing kv_version.
    let mut forged = renewed.clone();
    forged.token = "0".repeat(64);
    assert!(reg.register_host_fenced(req, &forged).await.is_err());

    bound.shutdown().await;
}
