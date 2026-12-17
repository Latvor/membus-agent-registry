use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use membus::{
    AclGrant, AuthConfig, Client, ExpectedVersion, MembusServer, Permission, Principal,
    RocksDbStorage, ServerConfig, ServerHandle, TokenBinding,
    SignalBroker, SignalConfig, SignalKind, SignalPublisher, SignalRing, StorageConfig,
    StorageEngine,
};
use membus_agent_registry::{
    current_process_identity, inspect_live_pid, native_handle_count, AgentRegistryV2, AgentState,
    CallerExitCustody, ComputeContinuation, ComputeTaskRef, DownBasis, EventKind, ProcessIdentity,
    ProcessWatcher, RegisterRequest, RegistryError, UnregisterRequest, WatcherConfig,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::time::timeout;

const OMITTED_V2_FIELDS: &[u8] = concat!(
    r#"{"protocol":"membus.agent-registry/2","id":"wire-fixture","generation":1,"revision":1,"#,
    r#""state":"up","process":{"pid":42,"creation_filetime":123456},"registrations":["#,
    r#"{"registration_id":"caller","kind":"host","state":"up","#,
    r#""process":{"pid":42,"creation_filetime":123456}}],"last_event":"agent_up"}"#
)
.as_bytes();
const DEFAULT_V2_FIELDS: &[u8] = concat!(
    r#"{"protocol":"membus.agent-registry/2","id":"wire-fixture","generation":1,"revision":1,"#,
    r#""state":"up","process":{"pid":42,"creation_filetime":123456},"tags":{},"registrations":["#,
    r#"{"registration_id":"caller","kind":"host","state":"up","#,
    r#""process":{"pid":42,"creation_filetime":123456},"tags":{}}],"#,
    r#""last_event":"agent_up","headless_capable":false,"headless_policy_version":1}"#
)
.as_bytes();
const EXPLICIT_V2_FIELDS: &[u8] = concat!(
    r#"{"protocol":"membus.agent-registry/2","id":"wire-fixture","generation":1,"revision":1,"#,
    r#""state":"up","process":{"pid":42,"creation_filetime":123456},"#,
    r#""socket":"fixture-socket","codec_id":"fixture-codec","tags":{"a":"λ","z":true},"#,
    r#""registrations":[{"registration_id":"fixture-registration","kind":"host","state":"up","#,
    r#""process":{"pid":42,"creation_filetime":123456},"socket":"fixture-socket","#,
    r#""codec_id":"fixture-codec","tags":{"a":"λ","z":true}}],"last_event":"agent_up","#,
    r#""logical_id":"fixture-logical","canonical_harness":"codex","#,
    r#""headless_capable":true,"headless_policy_version":1}"#
)
.as_bytes();
/// What registry 0.2.0 writes for the `DEFAULT_V2_FIELDS` record.
const EDITION_0_2_0_DEFAULT_FIELDS: &[u8] = concat!(
    r#"{"protocol":"membus.agent-registry/2","id":"wire-fixture","generation":1,"revision":1,"#,
    r#""state":"up","process":{"pid":42,"creation_filetime":123456},"tags":{},"registrations":["#,
    r#"{"registration_id":"caller","kind":"host","state":"up","#,
    r#""process":{"pid":42,"creation_filetime":123456},"tags":{}}],"last_event":"agent_up"}"#
)
.as_bytes();

/// The registry 0.2.0 record schema (types only), frozen as deployed 0.2.0 readers decode it.
mod edition_0_2_0 {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    pub struct ProcessIdentity {
        pub pid: u32,
        pub creation_filetime: u64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum AgentState {
        Up,
        Pending,
        Down,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum RegistrationKind {
        Host,
        Launcher,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum DownBasis {
        CallerReported,
        KernelWaitExactIdentity,
        KernelCreationTimeMismatch,
        KernelProcessAbsent,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum EventKind {
        AgentUp,
        LauncherPending,
        RegistrationDown,
        KernelDown,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RegistrationEntry {
        pub registration_id: String,
        pub kind: RegistrationKind,
        pub state: AgentState,
        pub process: ProcessIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub socket: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub codec_id: Option<String>,
        #[serde(default)]
        pub tags: BTreeMap<String, serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub down_basis: Option<DownBasis>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct AgentRecord {
        pub protocol: String,
        pub id: String,
        pub generation: u64,
        pub revision: u64,
        pub state: AgentState,
        pub process: ProcessIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub socket: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub codec_id: Option<String>,
        #[serde(default)]
        pub tags: BTreeMap<String, serde_json::Value>,
        pub registrations: Vec<RegistrationEntry>,
        pub last_event: EventKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub down_basis: Option<DownBasis>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lease_resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lease_generation: Option<u64>,
    }
}

struct TestEnv {
    _dir: TempDir,
    storage: Arc<RocksDbStorage>,
    _server_handle: ServerHandle,
    registry: AgentRegistryV2,
}

impl TestEnv {
    async fn start() -> Self {
        Self::start_with_auth(None).await
    }

    async fn start_with_auth(auth: Option<AuthConfig>) -> Self {
        let dir = TempDir::new().expect("tempdir");
        Self::start_in(dir, auth).await
    }

    async fn start_in(dir: TempDir, auth: Option<AuthConfig>) -> Self {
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
        let mut server = MembusServer::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        );
        if let Some(auth) = auth {
            server = server.with_auth(auth);
        }
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server_handle = server.bind_tcp(addr).await.expect("bind tcp");
        let client = Client::connect(server_handle.endpoint())
            .await
            .expect("connect client");
        let registry = AgentRegistryV2::new(client, "agents-test");
        Self {
            _dir: dir,
            storage,
            _server_handle: server_handle,
            registry,
        }
    }
}

fn compute_request(id: &str, process: ProcessIdentity, job: u64) -> RegisterRequest {
    let job_key = format!("{job:064x}");
    let mut request = RegisterRequest::new(id, process);
    request.compute_continuation = Some(ComputeContinuation {
        job_key: job_key.clone(),
        request_digest: "a".repeat(64),
        continuation: ComputeTaskRef {
            graph_id: "compute-graph".into(),
            node_id: format!("follow-up-{job}"),
        },
    });
    request.caller_exit_custody = Some(CallerExitCustody {
        job_key,
        namespace: "compute-custody".into(),
        record_id: format!("original-{job}"),
        generation: job + 1,
    });
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_register_accepts_compute_references() {
    let env = TestEnv::start().await;
    let process = ProcessIdentity::new(42, 100);
    let req = compute_request("compute-cli", process, 9);
    let membus::Endpoint::Tcp(addr) = env._server_handle.endpoint() else {
        panic!("expected TCP fixture");
    };
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_membus-agent-registry"));
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    cmd.args([
        "--endpoint",
        &format!("tcp://{addr}"),
        "--namespace",
        env.registry.namespace(),
        "register-launcher",
        &req.id,
        &process.pid.to_string(),
        "--creation-filetime",
        &process.creation_filetime.to_string(),
        "--compute-continuation-json",
        &serde_json::to_string(req.compute_continuation.as_ref().unwrap()).unwrap(),
        "--caller-exit-custody-json",
        &serde_json::to_string(req.caller_exit_custody.as_ref().unwrap()).unwrap(),
    ]);
    let output = tokio::task::spawn_blocking(move || cmd.output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: membus_agent_registry::VersionedAgent =
        serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result.record.state, AgentState::Pending);
    assert_eq!(
        result.record.registrations[0].compute_continuation,
        req.compute_continuation
    );
    assert_eq!(
        result.record.registrations[0].caller_exit_custody,
        req.caller_exit_custody
    );
    assert_eq!(env.registry.get(&req.id).await.unwrap(), Some(result));
}

#[tokio::test]
async fn compute_references_survive_legacy_refresh_caller_exit_and_resident_reopen() {
    let env = TestEnv::start().await;
    let registry = env.registry.clone().with_ack(membus::Ack::Fast);
    let id = "compute-caller";
    let caller = ProcessIdentity::new(42, 100);
    let request = compute_request(id, caller, 1);
    let initial = registry.register_host(request.clone()).await.unwrap();
    assert_eq!(
        registry.register_host(request.clone()).await.unwrap(),
        initial
    );
    assert_eq!(
        registry
            .register_host(RegisterRequest::new(id, caller))
            .await
            .unwrap(),
        initial
    );

    let launcher = ProcessIdentity::new(43, 200);
    let contribution = registry
        .register_launcher(compute_request(id, launcher, 2))
        .await
        .unwrap();
    assert_eq!(contribution.record.registrations.len(), 2);
    let unregistered = registry
        .unregister(UnregisterRequest::new(id, caller))
        .await
        .unwrap();
    assert_eq!(unregistered.record.state, AgentState::Pending);
    assert_eq!(unregistered.record.registrations[0].state, AgentState::Down);
    assert_eq!(
        unregistered.record.registrations[0].compute_continuation,
        request.compute_continuation
    );
    assert_eq!(
        unregistered.record.registrations[0].caller_exit_custody,
        request.caller_exit_custody
    );
    assert_eq!(
        unregistered.record.registrations[1],
        contribution.record.registrations[1]
    );

    drop(registry);
    let TestEnv {
        _dir: dir,
        storage,
        _server_handle: server,
        registry,
    } = env;
    drop(registry);
    server
        .shutdown_with_timeout(Duration::from_secs(10))
        .await
        .unwrap();
    drop(storage);

    let reopened = TestEnv::start_in(dir, None).await;
    assert_eq!(reopened.registry.get(id).await.unwrap(), Some(unregistered));
    let next_caller = ProcessIdentity::new(caller.pid, 300);
    let replacement = reopened
        .registry
        .register_host(RegisterRequest::new(id, next_caller))
        .await
        .unwrap();
    assert_eq!(replacement.record.generation, 2);
    assert_eq!(
        replacement.record.registrations[0],
        contribution.record.registrations[1]
    );
    let entry = &replacement.record.registrations[1];
    assert_eq!(entry.process, next_caller);
    assert_eq!(entry.compute_continuation, None);
    assert_eq!(entry.caller_exit_custody, None);
    assert!(reopened
        .registry
        .publish_kernel_down(id, caller, DownBasis::KernelCreationTimeMismatch)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn invalid_compute_references_never_change_the_registration() {
    let env = TestEnv::start().await;
    let id = "compute-invalid";
    let caller = ProcessIdentity::new(42, 100);
    let mut invalid = compute_request(id, caller, 3);
    invalid
        .compute_continuation
        .as_mut()
        .unwrap()
        .request_digest = "A".repeat(64);
    assert!(matches!(
        env.registry.register_host(invalid).await,
        Err(RegistryError::InvalidArgument(_))
    ));
    assert!(env.registry.get(id).await.unwrap().is_none());

    let accepted = compute_request(id, caller, 3);
    let registered = env.registry.register_host(accepted.clone()).await.unwrap();
    let mut different_job = compute_request(id, caller, 4);
    different_job.caller_exit_custody = None;
    let mut bad_generation = accepted.clone();
    bad_generation
        .caller_exit_custody
        .as_mut()
        .unwrap()
        .generation = 0;
    let mut oversized = accepted.clone();
    oversized
        .compute_continuation
        .as_mut()
        .unwrap()
        .continuation
        .graph_id = "é".repeat(129);
    let mut control_character = accepted.clone();
    control_character
        .caller_exit_custody
        .as_mut()
        .unwrap()
        .record_id = "a\0b".into();
    for request in [different_job, bad_generation, oversized, control_character] {
        assert!(matches!(
            env.registry.register_host(request).await,
            Err(RegistryError::InvalidArgument(_))
        ));
    }
    assert_eq!(
        env.registry.get(id).await.unwrap(),
        Some(registered.clone())
    );

    let mut corrupt = serde_json::to_value(registered.record).unwrap();
    let key = membus_agent_registry::agent_key(id).unwrap();
    let custody = &mut corrupt["registrations"][0]["caller_exit_custody"];
    custody["generation"] = json!(0);
    env.registry
        .client()
        .put(
            env.registry.namespace(),
            &key,
            &serde_json::to_vec(&corrupt).unwrap(),
            membus::Ack::Flush,
        )
        .await
        .unwrap();
    assert!(matches!(
        env.registry.get(id).await,
        Err(RegistryError::Corrupt(_))
    ));
}

#[tokio::test]
async fn compute_reference_updates_use_registration_compare_and_swap() {
    let env = TestEnv::start().await;
    let id = "compute-updated";
    let process = ProcessIdentity::new(42, 100);
    let initial = env
        .registry
        .register_host(compute_request(id, process, 5))
        .await
        .unwrap();
    let update = |job| {
        let mut request = compute_request(id, process, job);
        request.expected_kv_version = Some(initial.kv_version);
        request
    };
    let (first, second) = tokio::join!(
        env.registry.register_host(update(6)),
        env.registry.register_host(update(7))
    );
    let winner = match (first, second) {
        (Ok(winner), Err(RegistryError::Conflict(_)))
        | (Err(RegistryError::Conflict(_)), Ok(winner)) => winner,
        other => panic!("expected one CAS winner, got {other:?}"),
    };
    assert_eq!(winner.record.revision, initial.record.revision + 1);
    assert_eq!(winner.record.generation, initial.record.generation);
    let entry = &winner.record.registrations[0];
    assert_eq!(
        entry.compute_continuation.as_ref().unwrap().job_key,
        entry.caller_exit_custody.as_ref().unwrap().job_key
    );
    assert_eq!(env.registry.get(id).await.unwrap(), Some(winner));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compute_registrations_scale_to_50_and_120_concurrent_agents() {
    let env = TestEnv::start().await;
    for count in [50, 120] {
        let registry =
            AgentRegistryV2::new(env.registry.client().clone(), format!("agents-{count}"));
        let barrier = Arc::new(tokio::sync::Barrier::new(count));
        let mut workers = tokio::task::JoinSet::new();
        for index in 0..count {
            let registry = registry.clone();
            let barrier = Arc::clone(&barrier);
            workers.spawn(async move {
                let id = format!("compute-agent-{index:03}");
                let process = ProcessIdentity::new(index as u32 + 1, 100);
                let request = compute_request(&id, process, index as u64);
                barrier.wait().await;
                let registered = registry.register_host(request.clone()).await.unwrap();
                assert_eq!(
                    registry.register_host(request.clone()).await.unwrap(),
                    registered
                );
                registry
                    .publish_kernel_down(&id, process, DownBasis::KernelWaitExactIdentity)
                    .await
                    .unwrap()
                    .unwrap();
                (id, request)
            });
        }
        let expected: BTreeMap<_, _> = timeout(Duration::from_secs(45), async {
            let mut expected = BTreeMap::new();
            while let Some(result) = workers.join_next().await {
                let (id, request) = result.unwrap();
                assert!(expected.insert(id, request).is_none());
            }
            expected
        })
        .await
        .unwrap();
        assert_eq!(expected.len(), count);

        let snapshot = registry.open_snapshot().await.unwrap();
        assert_eq!(snapshot.counts().await.unwrap().down, count);
        let mut cursor = None;
        let mut remaining = expected;
        loop {
            let page = snapshot
                .list_by_state(Some(AgentState::Down), cursor, 31)
                .await
                .unwrap();
            for item in page.items {
                let req = remaining.remove(&item.record.id).unwrap();
                let entry = &item.record.registrations[0];
                assert_eq!(entry.process, req.process);
                assert_eq!(entry.compute_continuation, req.compute_continuation);
                assert_eq!(entry.caller_exit_custody, req.caller_exit_custody);
            }
            if !page.truncated {
                break;
            }
            cursor = Some(page.next_cursor.expect("truncated page cursor"));
        }
        assert!(remaining.is_empty());
        snapshot.close().await.unwrap();
    }
}

#[tokio::test]
async fn registration_wire_editions_preserve_bytes_and_refuse_incompatible_records() {
    let env = TestEnv::start().await;
    let registry = &env.registry;
    let id = "wire-fixture";
    let key = membus_agent_registry::types::agent_key(id).unwrap();
    assert_eq!(key, b"agent/776972652d66697874757265");
    assert_eq!(membus_agent_registry::decode_agent_id(&key).unwrap(), id);
    assert_eq!(
        membus_agent_registry::lease_fence_key("node/wire").unwrap(),
        b"lease_fence/6e6f64652f77697265"
    );
    let namespace = registry.namespace();
    let client = registry.client();
    let identity = ProcessIdentity::new(42, 123456);

    let mut explicit = RegisterRequest::new(id, identity);
    explicit.registration_id = Some("fixture-registration".into());
    explicit.socket = Some("fixture-socket".into());
    explicit.codec_id = Some("fixture-codec".into());
    explicit.tags = BTreeMap::from([("z".into(), json!(true)), ("a".into(), json!("λ"))]);
    explicit.logical_id = Some("fixture-logical".into());
    explicit.canonical_harness = Some("codex".into());
    explicit.headless_capable = true;
    let registered = registry.register_host(explicit).await.unwrap();
    assert_eq!(registry.get(id).await.unwrap().unwrap(), registered);
    let committed = client.get(namespace, &key).await.unwrap().unwrap();
    assert_eq!(committed.meta.version, registered.kv_version);
    assert_eq!(committed.value, EXPLICIT_V2_FIELDS);
    assert_eq!(
        serde_json::to_vec(&registered.record).unwrap(),
        EXPLICIT_V2_FIELDS
    );
    let postings = membus_agent_registry::build_index_mutations(&registered.record).unwrap();
    let ordered: Vec<_> = postings
        .ordered
        .iter()
        .map(|row| (row.index_id.as_str(), row.sort_key.as_slice()))
        .collect();
    assert_eq!(
        ordered,
        [
            ("by_state", b"up\x1fwire-fixture".as_slice()),
            ("by_pid", b"\0\0\0\x2a\0\0\0\0\0\x01\xe2\x40wire-fixture"),
            ("by_tag", b"a\0\0\xce\xbb\0\0wire-fixture"),
            ("by_tag", b"z\0\0true\0\0wire-fixture"),
        ]
    );
    let summary = concat!(
        r#"{"id":"wire-fixture","state":"up","generation":1,"revision":1,"#,
        r#""process":{"pid":42,"creation_filetime":123456},"socket":"fixture-socket","#,
        r#""logical_id":"fixture-logical","canonical_harness":"codex","#,
        r#""headless_capable":true,"headless_policy_version":1}"#
    )
    .as_bytes();
    assert!(postings.ordered.iter().all(|row| row.summary == summary));

    for input in [OMITTED_V2_FIELDS, DEFAULT_V2_FIELDS] {
        client
            .put(namespace, &key, input, membus::Ack::Flush)
            .await
            .unwrap();
        let received = registry.get(id).await.unwrap().unwrap();
        let record: &membus_agent_registry::types::AgentRecord = &received.record;
        assert_eq!(serde_json::to_vec(record).unwrap(), EDITION_0_2_0_DEFAULT_FIELDS);
        assert_eq!(
            registry
                .register_host(RegisterRequest::new(id, identity))
                .await
                .unwrap(),
            received
        );
        let stored = client.get(namespace, &key).await.unwrap().unwrap();
        assert_eq!(stored.meta.version, received.kv_version);
        assert_eq!(stored.value, input);
    }

    let defaults = serde_json::from_slice::<serde_json::Value>(DEFAULT_V2_FIELDS).unwrap();
    let mut old_protocol = defaults.clone();
    old_protocol["protocol"] = json!("membus.registry/1");
    let mut future_protocol = defaults.clone();
    future_protocol["protocol"] = json!("membus.agent-registry/3");
    let mut missing_protocol = defaults.clone();
    missing_protocol.as_object_mut().unwrap().remove("protocol");
    let mut missing_birth = defaults.clone();
    missing_birth["registrations"][0]["process"]
        .as_object_mut()
        .unwrap()
        .remove("creation_filetime");
    let mut unknown_field = defaults;
    unknown_field["registrations"][0]["future_field"] = json!(true);

    for (input, message) in [
        (old_protocol, "unsupported protocol 'membus.registry/1'"),
        (future_protocol, "unsupported protocol 'membus.agent-registry/3'"),
        (missing_protocol, "missing field `protocol`"),
        (missing_birth, "missing field `creation_filetime`"),
        (unknown_field, "unknown field `future_field`"),
    ] {
        let raw = serde_json::to_vec(&input).unwrap();
        client
            .put(namespace, &key, &raw, membus::Ack::Flush)
            .await
            .unwrap();
        let before = client.get(namespace, &key).await.unwrap().unwrap();
        for result in [
            registry.get(id).await.map(|record| record.unwrap()),
            registry.register_host(RegisterRequest::new(id, identity)).await,
        ] {
            assert!(
                matches!(result, Err(RegistryError::Corrupt(detail)) if detail.contains(message))
            );
        }
        let after = client.get(namespace, &key).await.unwrap().unwrap();
        assert_eq!(after.meta.version, before.meta.version);
        assert_eq!(after.value, raw);
    }
}

#[test]
fn default_records_are_written_in_the_0_2_0_wire_edition() {
    use membus_agent_registry::types::AgentRecord;

    let default_record = serde_json::from_slice::<AgentRecord>(DEFAULT_V2_FIELDS).unwrap();
    for input in [
        OMITTED_V2_FIELDS,
        DEFAULT_V2_FIELDS,
        EDITION_0_2_0_DEFAULT_FIELDS,
    ] {
        let record = serde_json::from_slice::<AgentRecord>(input).unwrap();
        assert_eq!(record, default_record);
        assert!(!record.headless_capable);
        assert_eq!(
            record.headless_policy_version,
            membus_agent_registry::types::HEADLESS_POLICY_VERSION
        );
        assert_eq!(
            serde_json::to_vec(&record).unwrap(),
            EDITION_0_2_0_DEFAULT_FIELDS
        );
    }

    let deployed =
        serde_json::from_slice::<edition_0_2_0::AgentRecord>(EDITION_0_2_0_DEFAULT_FIELDS).unwrap();
    assert_eq!(
        serde_json::to_vec(&deployed).unwrap(),
        EDITION_0_2_0_DEFAULT_FIELDS
    );
    let refused =
        serde_json::from_slice::<edition_0_2_0::AgentRecord>(DEFAULT_V2_FIELDS).unwrap_err();
    assert!(refused
        .to_string()
        .starts_with("unknown field `headless_capable`"));

    for input in [OMITTED_V2_FIELDS, DEFAULT_V2_FIELDS, EXPLICIT_V2_FIELDS] {
        let record = serde_json::from_slice::<AgentRecord>(input).unwrap();
        let encoded = serde_json::to_vec(&record).unwrap();
        assert_eq!(
            serde_json::from_slice::<AgentRecord>(&encoded).unwrap(),
            record
        );
    }
    let explicit = serde_json::from_slice::<AgentRecord>(EXPLICIT_V2_FIELDS).unwrap();
    assert_eq!(serde_json::to_vec(&explicit).unwrap(), EXPLICIT_V2_FIELDS);
}

#[test]
fn records_using_post_0_2_0_fields_keep_their_headless_policy_fields() {
    use membus_agent_registry::types::AgentRecord;

    let base = serde_json::from_slice::<AgentRecord>(DEFAULT_V2_FIELDS).unwrap();
    let continuation = ComputeContinuation {
        job_key: "b".repeat(64),
        request_digest: "a".repeat(64),
        continuation: ComputeTaskRef {
            graph_id: "compute-graph".into(),
            node_id: "follow-up".into(),
        },
    };
    let custody = CallerExitCustody {
        job_key: "b".repeat(64),
        namespace: "compute-custody".into(),
        record_id: "original".into(),
        generation: 2,
    };
    let with = |edit: &dyn Fn(&mut AgentRecord)| {
        let mut record = base.clone();
        edit(&mut record);
        record
    };
    let default_suffix = r#","headless_capable":false,"headless_policy_version":1}"#;
    let cases = [
        (
            "logical_id",
            with(&|r| r.logical_id = Some("fixture-logical".into())),
            default_suffix,
        ),
        (
            "canonical_harness",
            with(&|r| r.canonical_harness = Some("codex".into())),
            default_suffix,
        ),
        (
            "headless_capable",
            with(&|r| r.headless_capable = true),
            r#","headless_capable":true,"headless_policy_version":1}"#,
        ),
        (
            "headless_policy_version",
            with(&|r| r.headless_policy_version = 2),
            r#","headless_capable":false,"headless_policy_version":2}"#,
        ),
        (
            "record lease_lapsed",
            with(&|r| r.down_basis = Some(DownBasis::LeaseLapsed)),
            default_suffix,
        ),
        (
            "registration lease_lapsed",
            with(&|r| r.registrations[0].down_basis = Some(DownBasis::LeaseLapsed)),
            default_suffix,
        ),
        (
            "compute_continuation",
            with(&|r| r.registrations[0].compute_continuation = Some(continuation.clone())),
            default_suffix,
        ),
        (
            "caller_exit_custody",
            with(&|r| r.registrations[0].caller_exit_custody = Some(custody.clone())),
            default_suffix,
        ),
    ];

    for (name, record, suffix) in cases {
        let encoded = serde_json::to_vec(&record).unwrap();
        assert!(encoded.ends_with(suffix.as_bytes()), "{name}");
        assert_eq!(
            serde_json::from_slice::<AgentRecord>(&encoded).unwrap(),
            record,
            "{name}"
        );
    }
}

#[tokio::test]
async fn refused_fence_write_releases_only_the_failed_acquisition() {
    let resource = "fixture-lease";
    let fence_key = membus_agent_registry::lease_fence_key(resource).unwrap();
    let credential_source = TempDir::new().unwrap();
    let credential = credential_source.path().file_name().unwrap().to_str().unwrap();
    let grants = vec![
        AclGrant {
            namespace_pattern: "agents-test".into(),
            key_prefix: resource.as_bytes().to_vec(),
            permissions: vec![Permission::Read, Permission::Write],
        },
        AclGrant {
            namespace_pattern: "agents-test".into(),
            key_prefix: fence_key.clone(),
            permissions: vec![Permission::Read],
        },
    ];
    let env = TestEnv::start_with_auth(Some(AuthConfig::enforced(vec![TokenBinding {
        token: credential.to_owned(),
        principal: Principal { id: "fixture-writer".into(), grants },
    }]))).await;
    let registry = &env.registry;
    registry.client().authenticate(credential).await.unwrap();
    assert!(matches!(
        registry.acquire_lease(resource, "first-holder", 30_000).await,
        Err(RegistryError::Membus(membus::MembusError::Unauthorized(_)))
    ));
    assert!(registry.inspect_lease(resource).await.unwrap().is_none());
    assert!(registry.client().get(registry.namespace(), &fence_key).await.unwrap().is_none());
    let next = registry.client().acquire_lease(registry.namespace(), resource, "second-holder", 30_000)
        .await.unwrap();
    assert_eq!(next.generation, 2, "the first grant was acquired before refusal");
    assert_eq!(registry.inspect_lease(resource).await.unwrap().unwrap().holder, "second-holder");
    registry.release_lease(&next).await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn immediate_and_sharded_exit_reconcile_after_publisher_queue_saturation() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let env = TestEnv::start().await;
    let registry = &env.registry;
    let watcher = ProcessWatcher::spawn(registry.clone(), WatcherConfig::default()).unwrap();
    let spawn = || Command::new("cmd.exe")
        .args(["/D", "/Q", "/C", "set /p fixture="])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
        .creation_flags(0x0800_0000).spawn().unwrap();
    let mut child = spawn();
    let identity = inspect_live_pid(child.id()).unwrap();
    for id in ["sharded-exit", "immediate-exit"] {
        let written = registry.register_host(RegisterRequest::new(id, identity)).await.unwrap();
        assert_eq!(written.record.state, AgentState::Up);
    }
    let mut sub = registry.resync_and_subscribe().await.unwrap().1;
    watcher.watch("sharded-exit", identity).unwrap();

    // This current-thread runtime cannot drain notices until the next await.
    let me = current_process_identity().unwrap();
    let stale = ProcessIdentity::new(me.pid, me.creation_filetime.saturating_add(1));
    for _ in 0..1024 {
        watcher.watch("queue-filler", stale).unwrap();
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while watcher.stats().watched_processes != 0 {
        assert!(std::time::Instant::now() < deadline, "shard did not observe exit");
        std::thread::yield_now();
    }
    watcher.watch("immediate-exit", identity).unwrap();
    let mut receipts = BTreeMap::new();
    timeout(Duration::from_secs(15), async {
        while receipts.len() < 2 {
            let event = sub.next_event().await.unwrap().unwrap();
            if let Some(record) = event.record_hint {
                assert_eq!(record.process, identity);
                assert_eq!(record.last_event, EventKind::KernelDown);
                receipts.insert(event.agent_id, event.kv_version);
            }
        }
    }).await.unwrap();
    for id in ["sharded-exit", "immediate-exit"] {
        let current = registry.get(id).await.unwrap().unwrap();
        assert_eq!(current.kv_version, receipts[id]);
        assert_eq!(current.record.state, AgentState::Down);
        assert_eq!(current.record.registrations[0].process, identity);
        assert_eq!(current.record.registrations[0].state, AgentState::Down);
    }
    assert_eq!(watcher.stats().published_downs, 2);
    timeout(Duration::from_secs(15), watcher.shutdown()).await.unwrap();
}

#[cfg(any(windows, target_os = "linux"))]
fn spawn_exit_test_child() -> std::process::Child {
    use std::process::{Command, Stdio};

    #[cfg(windows)]
    let mut child = {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut child = Command::new("cmd.exe");
        child.args(["/D", "/Q", "/C", "set /p fixture="]);
        child.creation_flags(CREATE_NO_WINDOW);
        child
    };
    #[cfg(target_os = "linux")]
    let mut child = {
        let mut child = Command::new("sh");
        child.args(["-c", "read fixture"]);
        child
    };
    child
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn ar1_watched_unleased_exit_retries_after_membus_outage() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use membus::protocol::{
        decode_request, encode_frame_into, encode_response, read_frame, Frame, FrameKind,
        Request, Response,
        DEFAULT_MAX_FRAME_BODY,
    };
    use membus::MembusError;
    use membus_agent_registry::{classify_roster_entry, RosterPolicy, RosterStatus};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let env = TestEnv::start().await;
    let membus::Endpoint::Tcp(addr) = env._server_handle.endpoint() else {
        panic!("expected TCP fixture");
    };
    let mut upstream = TcpStream::connect(addr).await.unwrap();
    let (stream, mut relay) = tokio::io::duplex(16 * 1024);
    let unavailable = Arc::new(AtomicBool::new(true));
    let relay_unavailable = Arc::clone(&unavailable);
    // Only the watcher's endpoint is faulted. Direct reads verify the real persisted record.
    let relay_task = tokio::spawn(async move {
        let mut incoming = Default::default();
        let mut outgoing = Default::default();
        let mut upstream_input = Default::default();
        while let Some(request) = read_frame(&mut relay, &mut incoming, DEFAULT_MAX_FRAME_BODY)
            .await
            .unwrap()
        {
            let response = if relay_unavailable.load(Ordering::Acquire) {
                Frame::new(
                    FrameKind::Response,
                    request.stream_id,
                    encode_response(&Response::Error(MembusError::Busy {
                        retry_after_ms: 10,
                        reason: "fixture membus outage".into(),
                    })),
                )
            } else {
                if let Request::CommitIndexedTx { ack, .. } = decode_request(&request.payload).unwrap() {
                    assert_eq!(ack, membus::Ack::Flush, "kernel-down needs a durable write");
                }
                encode_frame_into(&request, &mut outgoing, DEFAULT_MAX_FRAME_BODY).unwrap();
                upstream.write_all(&outgoing).await.unwrap();
                outgoing.clear();
                read_frame(&mut upstream, &mut upstream_input, DEFAULT_MAX_FRAME_BODY)
                    .await
                    .unwrap()
                    .unwrap()
            };
            encode_frame_into(&response, &mut outgoing, DEFAULT_MAX_FRAME_BODY).unwrap();
            relay.write_all(&outgoing).await.unwrap();
            outgoing.clear();
        }
    });

    let registry = &env.registry;
    let client = Client::from_stream(stream, DEFAULT_MAX_FRAME_BODY);
    let watcher = ProcessWatcher::spawn(
        AgentRegistryV2::new(client, registry.namespace()).with_ack(membus::Ack::Fast),
        WatcherConfig::default(),
    )
    .unwrap();
    let id = "unleased-exit-during-outage";
    let mut child = spawn_exit_test_child();
    let identity = inspect_live_pid(child.id()).unwrap();
    let registered = registry.register_host(RegisterRequest::new(id, identity)).await.unwrap();
    assert!(registered.record.lease_resource.is_none());
    watcher.watch(id, identity).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    let policy = RosterPolicy::new(1_000);
    timeout(Duration::from_secs(5), async {
        while watcher.stats().wait_errors == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watcher should observe the exit while Membus is unavailable");
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(watcher.stats().wait_errors >= 5);
    assert_eq!(watcher.stats().watched_processes, 0);
    assert_eq!(watcher.stats().published_downs, 0);
    let during_outage = registry.get(id).await.unwrap().unwrap();
    assert_eq!(during_outage.record.state, AgentState::Up);
    assert_eq!(classify_roster_entry(&during_outage.record, None, &policy).0, RosterStatus::Active);

    unavailable.store(false, Ordering::Release);
    let down = timeout(Duration::from_secs(5), async {
        loop {
            let current = registry.get(id).await.unwrap().unwrap();
            if current.record.state == AgentState::Down {
                break current;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("retained exit should reach Membus after recovery");
    assert_eq!(down.record.down_basis, Some(DownBasis::KernelWaitExactIdentity));

    // Duplicate exit evidence is acknowledged without another revision.
    watcher.watch(id, identity).unwrap();
    timeout(Duration::from_secs(5), watcher.shutdown()).await.unwrap();
    relay_task.await.unwrap();
    assert_eq!(registry.get(id).await.unwrap().unwrap(), down);
    assert_eq!(down.record.last_event, EventKind::KernelDown);
    assert_eq!(down.record.revision, registered.record.revision + 1);
    assert_eq!(classify_roster_entry(&down.record, None, &policy).0, RosterStatus::Down);
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn ar1_pending_exit_drains_after_membus_connection_is_reopened() {
    let env = TestEnv::start().await;
    let (endpoint_tx, endpoint_rx) = tokio::sync::watch::channel(None::<membus::Endpoint>);
    let watcher = ProcessWatcher::spawn_with_reconnect(
        env.registry.clone(),
        WatcherConfig::default(),
        move || {
            let endpoint = endpoint_rx.borrow().clone();
            async move {
                Client::connect(&endpoint.ok_or(membus::MembusError::Closed)?).await
            }
        },
    )
    .unwrap();
    let id = "unleased-exit-during-restart";
    let mut child = spawn_exit_test_child();
    let identity = inspect_live_pid(child.id()).unwrap();
    let registered = env.registry.register_host(RegisterRequest::new(id, identity)).await.unwrap();
    assert!(registered.record.lease_resource.is_none());
    watcher.watch(id, identity).unwrap();

    let TestEnv {
        _dir: dir,
        storage,
        _server_handle: server,
        registry,
    } = env;
    server.shutdown_with_timeout(Duration::from_secs(5)).await.unwrap();
    assert!(registry.client().is_closed() || registry.client().ping().await.is_err());
    drop(registry);
    drop(storage);

    child.kill().unwrap();
    child.wait().unwrap();
    timeout(Duration::from_secs(5), async {
        while watcher.stats().wait_errors == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watcher should observe the exit during the restart");

    let mut shutdown = std::pin::pin!(watcher.shutdown());
    assert!(timeout(Duration::from_millis(450), &mut shutdown).await.is_err());
    let reopened = TestEnv::start_in(dir, None).await;
    endpoint_tx.send(Some(reopened._server_handle.endpoint().clone())).unwrap();
    timeout(Duration::from_secs(5), shutdown).await.unwrap();
    let down = reopened.registry.get(id).await.unwrap().unwrap();
    assert_eq!(down.record.state, AgentState::Down);
    assert_eq!(down.record.last_event, EventKind::KernelDown);
    assert_eq!(down.record.revision, registered.record.revision + 1);
}

#[tokio::test]
async fn atomic_register_transition_cas_and_host_supersession() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    // 1. Register launcher -> Pending.
    let launcher_proc = ProcessIdentity::new(1001, 555_001);
    let mut launcher_req = RegisterRequest::new("agent-alpha", launcher_proc);
    launcher_req.tags.insert("role".into(), json!("worker"));
    launcher_req.tags.insert("pool".into(), json!("blue"));
    let v1 = reg
        .register_launcher(launcher_req)
        .await
        .expect("register launcher");
    assert_eq!(v1.record.state, AgentState::Pending);
    assert_eq!(v1.record.revision, 1);
    assert_eq!(v1.record.last_event, EventKind::LauncherPending);

    // 2. Host joins -> Up, merges tags without losing launcher tags.
    let host_proc = ProcessIdentity::new(2002, 555_002);
    let mut host_req = RegisterRequest::new("agent-alpha", host_proc);
    host_req.socket = Some("tcp://127.0.0.1:9001".into());
    host_req.codec_id = Some("jsonrpc/2".into());
    host_req.tags.insert("pool".into(), json!("green"));
    host_req.tags.insert("model".into(), json!("fast"));
    host_req.expected_kv_version = Some(v1.kv_version);
    let v2 = reg.register_host(host_req).await.expect("register host");
    assert_eq!(v2.record.state, AgentState::Up);
    assert_eq!(v2.record.revision, 2);
    assert_eq!(v2.record.tags.get("role"), Some(&json!("worker")));
    assert_eq!(v2.record.tags.get("pool"), Some(&json!("green")));
    assert_eq!(v2.record.tags.get("model"), Some(&json!("fast")));
    assert_eq!(v2.record.socket.as_deref(), Some("tcp://127.0.0.1:9001"));

    // 3. Stale CAS precondition fails cleanly with Conflict.
    let mut stale_req = RegisterRequest::new("agent-alpha", host_proc);
    stale_req.expected_kv_version = Some(v1.kv_version);
    let err = reg
        .register_host(stale_req)
        .await
        .expect_err("stale kv_version must fail");
    assert!(matches!(err, RegistryError::Conflict(_)));

    // 4. Unregister host while launcher is still Up -> transitions cleanly back to Pending.
    let mut unreg_host = UnregisterRequest::new("agent-alpha", host_proc);
    unreg_host.expected_revision = Some(v2.record.revision);
    let v3 = reg.unregister(unreg_host).await.expect("unregister host");
    assert_eq!(v3.record.state, AgentState::Pending);
    assert_eq!(v3.record.revision, 3);

    // 5. Replacement host supersedes now-down host, incrementing generation while keeping live launcher.
    let host2_proc = ProcessIdentity::new(3003, 555_003);
    let v4 = reg
        .register_host(RegisterRequest::new("agent-alpha", host2_proc))
        .await
        .expect("supersede dead host");
    assert_eq!(v4.record.state, AgentState::Up);
    assert_eq!(v4.record.generation, 2);
    assert_eq!(v4.record.process, host2_proc);
    assert_eq!(v4.record.registrations.len(), 2);

    // 6. Unregister both host2 and launcher -> Down with CallerReported.
    let v5 = reg
        .unregister(UnregisterRequest::new("agent-alpha", host2_proc))
        .await
        .expect("unregister host2");
    assert_eq!(v5.record.state, AgentState::Pending);

    let mut unreg_launcher = UnregisterRequest::new("agent-alpha", launcher_proc);
    unreg_launcher.registration_id = Some("launcher".into());
    let v6 = reg
        .unregister(unreg_launcher)
        .await
        .expect("unregister launcher");
    assert_eq!(v6.record.state, AgentState::Down);
    assert_eq!(v6.record.down_basis, Some(DownBasis::CallerReported));
}

#[tokio::test]
async fn registration_retry_and_replay_preserve_the_exact_trace() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let mut live = reg.subscribe(0, 0).await.unwrap();
    let start_seq = live.last_seq();
    let epoch = live.epoch();
    let process = ProcessIdentity::new(7101, 7102);
    let id = "trace-agent";

    let invalid = RegisterRequest::new("trace\0agent", ProcessIdentity::new(0, 0));
    assert!(matches!(
        reg.register_host(invalid).await,
        Err(RegistryError::InvalidArgument(message)) if message.starts_with("agent id")
    ));
    assert!(matches!(
        reg.register_host(RegisterRequest::new(id, ProcessIdentity::new(0, 0)))
            .await,
        Err(RegistryError::ProcessUnknown(_))
    ));

    let launcher = reg
        .register_launcher(RegisterRequest::new(id, process))
        .await
        .unwrap();
    let mut request = RegisterRequest::new(id, process);
    request.registration_id = Some("primary".into());
    let first = reg.register_host(request.clone()).await.unwrap();
    assert_eq!(reg.register_host(request.clone()).await.unwrap(), first);

    let mut malformed = request.clone();
    malformed.registration_id = Some("primary\0".into());
    malformed.expected_revision = Some(launcher.record.revision);
    assert!(matches!(
        reg.register_host(malformed).await,
        Err(RegistryError::InvalidArgument(message)) if message.starts_with("registration_id")
    ));
    let mut stale = request.clone();
    stale.expected_revision = Some(launcher.record.revision);
    assert!(matches!(
        reg.register_host(stale).await,
        Err(RegistryError::Conflict(message)) if message.starts_with("expected revision")
    ));

    request.tags.insert("variant".into(), json!("changed"));
    let changed = reg.register_host(request).await.unwrap();
    assert_eq!(changed.record.generation, first.record.generation);
    assert_eq!(changed.record.registrations.len(), 2);
    assert_eq!(changed.record.tags.get("variant"), Some(&json!("changed")));
    assert_eq!(changed.record.process, process);
    assert!(reg.get("Trace-agent").await.unwrap().is_none());
    let other_scope = AgentRegistryV2::new(reg.client().clone(), "other-test-scope");
    assert!(other_scope.get(id).await.unwrap().is_none());

    assert_eq!(
        reg.client().health().await.unwrap().latest_seq,
        start_seq + 3
    );
    let mut replay = reg.subscribe(epoch, start_seq).await.unwrap();
    for (offset, (written, event_kind, state)) in [
        (&launcher, EventKind::LauncherPending, AgentState::Pending),
        (&first, EventKind::AgentUp, AgentState::Up),
        (&changed, EventKind::AgentUp, AgentState::Up),
    ]
    .into_iter()
    .enumerate()
    {
        let event = timeout(Duration::from_secs(2), live.next_event())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let replayed = timeout(Duration::from_secs(2), replay.next_event())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let revision = offset as u64 + 1;
        assert_eq!(event.seq, start_seq + revision);
        assert_eq!(event.kind, SignalKind::Put);
        assert_eq!(event.agent_id, id);
        assert_eq!(event.kv_version, written.kv_version);
        assert_eq!(event.record_hint.as_ref(), Some(&written.record));
        assert_eq!(written.record.last_event, event_kind);
        assert_eq!(written.record.state, state);
        assert_eq!(written.record.revision, revision);
        assert_eq!(replayed, event);
    }
    assert_eq!(reg.get(id).await.unwrap(), Some(changed));
}

#[tokio::test]
async fn ordered_indexes_by_pid_by_state_by_tag_pagination_and_retraction() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    let shared_proc = ProcessIdentity::new(4242, 999_001);
    for i in 1..=5u32 {
        let id = format!("svc-{i:02}");
        let mut req = RegisterRequest::new(&id, if i <= 2 { shared_proc } else { ProcessIdentity::new(4242, 999_000 + u64::from(i)) });
        req.tags.insert("tier".into(), json!(if i % 2 == 0 { "even" } else { "odd" }));
        req.tags.insert("env".into(), json!("prod"));
        if i == 5 {
            reg.register_launcher(req).await.expect("register launcher");
        } else {
            reg.register_host(req).await.expect("register host");
        }
    }

    // 1. `by_pid` exact `(pid, creation_filetime)` finds only svc-01 & svc-02.
    let exact = reg
        .by_process(4242, Some(999_001), None, 10)
        .await
        .expect("by_process exact");
    let exact_ids: Vec<&str> = exact.items.iter().map(|v| v.record.id.as_str()).collect();
    assert_eq!(exact_ids, vec!["svc-01", "svc-02"]);

    // 2. `by_pid` with PID-only prefix paginates all 5 records (limit=2 per page).
    let snap = reg.open_snapshot().await.expect("open snap");
    let mut collected = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let p = snap
            .by_process(4242, None, cursor, 2)
            .await
            .expect("by_process page");
        pages += 1;
        collected.extend(p.items.into_iter().map(|v| v.record.id));
        if !p.truncated {
            break;
        }
        cursor = p.next_cursor;
    }
    assert_eq!(pages, 3);
    assert_eq!(collected, vec!["svc-01", "svc-02", "svc-03", "svc-04", "svc-05"]);

    // 3. `by_state` counts and filtered listing.
    let counts = snap.counts().await.expect("counts");
    assert_eq!(counts.up, 4);
    assert_eq!(counts.pending, 1);
    assert_eq!(counts.down, 0);
    assert_eq!(counts.total, 5);

    let pending_page = snap
        .list_by_state(Some(AgentState::Pending), None, 10)
        .await
        .expect("list pending");
    assert_eq!(pending_page.items.len(), 1);
    assert_eq!(pending_page.items[0].record.id, "svc-05");

    // 4. `by_tag` key-only and exact `(key, value)` queries.
    let odd = snap
        .by_tag("tier", Some("odd"), None, 10)
        .await
        .expect("by_tag odd");
    let odd_ids: Vec<&str> = odd.items.iter().map(|v| v.record.id.as_str()).collect();
    assert_eq!(odd_ids, vec!["svc-01", "svc-03", "svc-05"]);

    let all_tier = snap
        .by_tag("tier", None, None, 10)
        .await
        .expect("by_tag all tier");
    assert_eq!(all_tier.items.len(), 5);
    snap.close().await.expect("close snap");

    // 5. Mutate svc-01 tags + transition to Down, and delete svc-02 -> zero orphan postings!
    let v1 = reg.get("svc-01").await.expect("get").expect("exists");
    let mut retag = RegisterRequest::new("svc-01", shared_proc);
    retag.tags.insert("tier".into(), json!("retired"));
    retag.expected_kv_version = Some(v1.kv_version);
    reg.register_host(retag).await.expect("retag svc-01");
    reg.unregister(UnregisterRequest::new("svc-01", shared_proc))
        .await
        .expect("down svc-01");
    reg.delete_agent("svc-02", ExpectedVersion::Any)
        .await
        .expect("delete svc-02");

    let odd_after = reg
        .by_tag("tier", Some("odd"), None, 10)
        .await
        .expect("odd after");
    let odd_after_ids: Vec<&str> = odd_after.items.iter().map(|v| v.record.id.as_str()).collect();
    assert_eq!(odd_after_ids, vec!["svc-03", "svc-05"]);

    let counts_after = reg.counts().await.expect("counts after");
    assert_eq!(counts_after.up, 2);
    assert_eq!(counts_after.pending, 1);
    assert_eq!(counts_after.down, 1);
    assert_eq!(counts_after.total, 4);
}

#[tokio::test]
async fn mvcc_snapshot_consistency_across_concurrent_mutations() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    for i in 1..=4u32 {
        reg.register_host(RegisterRequest::new(
            format!("snap-{i}"),
            ProcessIdentity::new(5000 + i, 100 + u64::from(i)),
        ))
        .await
        .expect("register");
    }

    // Pin MVCC snapshot before mutations.
    let snap = reg.open_snapshot().await.expect("open snapshot");
    let p1 = snap
        .list_by_state(Some(AgentState::Up), None, 2)
        .await
        .expect("page 1");
    assert_eq!(p1.items.len(), 2);
    assert!(p1.truncated);

    // Concurrently down snap-3 and insert snap-5 AFTER snapshot opened.
    reg.unregister(UnregisterRequest::new(
        "snap-3",
        ProcessIdentity::new(5003, 103),
    ))
    .await
    .expect("down snap-3");
    reg.register_host(RegisterRequest::new(
        "snap-5",
        ProcessIdentity::new(5005, 105),
    ))
    .await
    .expect("insert snap-5");

    // Page 2 and counts on the pinned snapshot MUST reflect the exact pre-mutation view!
    let p2 = snap
        .list_by_state(Some(AgentState::Up), p1.next_cursor, 10)
        .await
        .expect("page 2");
    let p2_ids: Vec<&str> = p2.items.iter().map(|v| v.record.id.as_str()).collect();
    assert_eq!(p2_ids, vec!["snap-3", "snap-4"]);
    let snap_counts = snap.counts().await.expect("snap counts");
    assert_eq!(snap_counts.up, 4);
    assert_eq!(snap_counts.down, 0);
    snap.close().await.expect("close snap");

    // Fresh read sees the committed post-mutation state.
    let live_counts = reg.counts().await.expect("live counts");
    assert_eq!(live_counts.up, 4);
    assert_eq!(live_counts.down, 1);
    assert_eq!(live_counts.total, 5);
}

#[tokio::test]
async fn lease_manager_fencing_and_token_free_lease_info() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    // 1. Acquire singleton lease -> gen 1.
    let g1 = reg
        .acquire_lease("host:primary", "node-A", 10_000)
        .await
        .expect("acquire gen 1");
    assert_eq!(g1.generation, 1);
    assert!(!g1.token.is_empty());

    // 2. Competing holder rejected with LeaseHeld.
    let held = reg
        .acquire_lease("host:primary", "node-B", 10_000)
        .await
        .expect_err("must reject while held");
    assert!(matches!(
        held,
        RegistryError::LeaseHeld { generation: 1, .. }
    ));

    // 3. inspect_lease returns token-free LeaseInfo (never leaks secret token!).
    let info = reg
        .inspect_lease("host:primary")
        .await
        .expect("inspect")
        .expect("active");
    assert_eq!(info.holder, "node-A");
    assert_eq!(info.generation, 1);
    let info_json = serde_json::to_value(&info).expect("serialize LeaseInfo");
    assert!(info_json.get("token").is_none());
    assert!(!info_json.to_string().contains(&g1.token));

    // 4. Renew lease and perform fenced write under gen 1.
    let g1 = reg.renew_lease(&g1, 10_000).await.expect("renew gen 1");
    let v1 = reg
        .register_host_fenced(
            RegisterRequest::new("fenced-agent", ProcessIdentity::new(7001, 7001)),
            &g1,
        )
        .await
        .expect("fenced write gen 1");
    assert_eq!(v1.record.lease_generation, Some(1));
    assert_eq!(v1.record.lease_resource.as_deref(), Some("host:primary"));

    // 4a. Unfenced overwrite against a lease-fenced agent is rejected!
    let unfenced_err = reg
        .register_host(RegisterRequest::new(
            "fenced-agent",
            ProcessIdentity::new(7001, 7001),
        ))
        .await
        .expect_err("unfenced overwrite against fenced agent must fail");
    assert!(matches!(unfenced_err, RegistryError::Conflict(_)));

    // 4b. Cross-resource grant spoofing is rejected!
    let other_grant = reg
        .acquire_lease("host:other", "attacker", 10_000)
        .await
        .expect("acquire other resource");
    let spoof_err = reg
        .register_host_fenced(
            RegisterRequest::new("fenced-agent", ProcessIdentity::new(7001, 7001)),
            &other_grant,
        )
        .await
        .expect_err("cross-resource lease grant must be rejected");
    assert!(matches!(spoof_err, RegistryError::Conflict(_)));

    // 4c. Cross-namespace lease grant is rejected across renew/release/validate/fenced write!
    let mut foreign_grant = g1.clone();
    foreign_grant.namespace = "other-namespace".to_owned();
    assert!(matches!(
        reg.renew_lease(&foreign_grant, 10_000).await,
        Err(RegistryError::InvalidArgument(_))
    ));
    assert!(matches!(
        reg.release_lease(&foreign_grant).await,
        Err(RegistryError::InvalidArgument(_))
    ));
    assert!(matches!(
        reg.validate_lease(&foreign_grant).await,
        Err(RegistryError::InvalidArgument(_))
    ));
    assert!(matches!(
        reg.register_host_fenced(
            RegisterRequest::new("fenced-agent", ProcessIdentity::new(7001, 7001)),
            &foreign_grant,
        )
        .await,
        Err(RegistryError::InvalidArgument(_))
    ));

    // 5. Release gen 1, node-B acquires gen 2 WITHOUT writing any agent yet ->
    //    `acquire_lease` immediately advances CF_KV fence to 2, closing the TOCTOU window!
    reg.release_lease(&g1).await.expect("release gen 1");
    assert!(reg.inspect_lease("host:primary").await.expect("inspect").is_none());

    let g2 = reg
        .acquire_lease("host:primary", "node-B", 10_000)
        .await
        .expect("acquire gen 2");
    assert_eq!(g2.generation, 2);

    // Verify CF_KV fence already advanced to 2 BEFORE node-B performs any agent write!
    let fence_raw = env
        .storage
        .get(
            reg.namespace(),
            &membus_agent_registry::lease_fence_key("host:primary").expect("fence key"),
        )
        .expect("get fence")
        .expect("fence exists");
    assert_eq!(fence_raw.value, 2u64.to_be_bytes());

    // Zombie node-A trying to write with stale gen 1 BEFORE node-B writes MUST fail closed!
    let mut early_zombie = RegisterRequest::new("fenced-agent", ProcessIdentity::new(7001, 7001));
    early_zombie.tags.insert("owner".into(), json!("zombie-early"));
    let early_err = reg
        .register_host_fenced(early_zombie, &g1)
        .await
        .expect_err("post-acquire pre-write stale holder must be rejected");
    assert!(matches!(early_err, RegistryError::Conflict(_)));

    // Now node-B writes cleanly with gen 2.
    let mut req2 = RegisterRequest::new("fenced-agent", ProcessIdentity::new(7001, 7001));
    req2.tags.insert("owner".into(), json!("node-B"));
    let v2 = reg
        .register_host_fenced(req2, &g2)
        .await
        .expect("fenced write gen 2");
    assert_eq!(v2.record.lease_generation, Some(2));

    // 6. Zombie node-A still rejected after node-B writes.
    let mut zombie = RegisterRequest::new("fenced-agent", ProcessIdentity::new(7001, 7001));
    zombie.tags.insert("owner".into(), json!("zombie-A"));
    let err = reg
        .register_host_fenced(zombie, &g1)
        .await
        .expect_err("stale lease generation must be rejected");
    assert!(matches!(err, RegistryError::Conflict(_)));

    // Stored record remains owned by node-B.
    let current = reg
        .get("fenced-agent")
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(current.record.tags.get("owner"), Some(&json!("node-B")));
    assert_eq!(current.record.lease_generation, Some(2));
}

#[tokio::test]
async fn signal_broker_push_wakes_and_gap_resync() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    // 1. Live push subscription receives Put & Delete events immediately.
    let mut sub = reg.subscribe(0, 0).await.expect("subscribe live");
    let initial_epoch = sub.epoch();

    let v1 = reg
        .register_host(RegisterRequest::new(
            "push-1",
            ProcessIdentity::new(8001, 8001),
        ))
        .await
        .expect("register push-1");

    let ev1 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout ev1")
        .expect("ok ev1")
        .expect("some ev1");
    assert_eq!(ev1.agent_id, "push-1");
    assert_eq!(ev1.kind, SignalKind::Put);
    assert_eq!(ev1.kv_version, v1.kv_version);
    assert_eq!(
        ev1.record_hint.as_ref().map(|r| r.state),
        Some(AgentState::Up)
    );
    let seq_after_first = ev1.seq;

    // 2. Emit 15 more writes and trim CF_LOG past `seq_after_first`.
    let mut latest_seq = seq_after_first;
    for i in 2..=16u32 {
        reg.register_host(RegisterRequest::new(
            format!("push-{i:02}"),
            ProcessIdentity::new(8000 + i, 8000 + u64::from(i)),
        ))
        .await
        .expect("register burst");
        latest_seq = env.storage.latest_seq();
    }

    // Trim log right up to latest_seq so `seq_after_first` is strictly behind the horizon.
    env.storage
        .trim_log_before(latest_seq)
        .expect("trim log before latest");

    // Attempting to resume behind the trimmed horizon returns explicit Gap.
    let gap_err = reg
        .subscribe(initial_epoch, seq_after_first)
        .await
        .err()
        .expect("expected explicit Gap on trimmed horizon");
    assert!(matches!(
        gap_err,
        RegistryError::Gap {
            earliest_available_seq,
            current_epoch,
        } if earliest_available_seq == latest_seq && current_epoch == initial_epoch
    ));

    // Wrong epoch also returns explicit Gap.
    let epoch_gap = reg
        .subscribe(initial_epoch.wrapping_add(99), 0)
        .await
        .err()
        .expect("expected explicit Gap on epoch mismatch");
    assert!(matches!(epoch_gap, RegistryError::Gap { .. }));

    // 3. Recover cleanly via MVCC snapshot resync and resume receiving live push events.
    let (resync, mut resumed) = reg
        .resync_and_subscribe()
        .await
        .expect("resync_and_subscribe");
    assert_eq!(resync.agents.len(), 16);

    reg.delete_agent("push-1", ExpectedVersion::Any)
        .await
        .expect("delete push-1");

    let post_resync = timeout(Duration::from_secs(2), resumed.next_event())
        .await
        .expect("timeout post resync")
        .expect("ok post resync")
        .expect("some post resync");
    assert_eq!(post_resync.agent_id, "push-1");
    assert_eq!(post_resync.kind, SignalKind::Delete);

    // In-place `resync_from_snapshot()` on an existing handle also reflects the updated 15-agent state.
    let resync2 = resumed
        .resync_from_snapshot()
        .await
        .expect("in-place resync_from_snapshot");
    assert_eq!(resync2.agents.len(), 15);

    // `subscribe(0, 0)` starts from current head (does NOT replay the 15 prior agents!).
    let mut head_sub = reg.subscribe(0, 0).await.expect("subscribe from head");
    reg.register_host(RegisterRequest::new(
        "post-head",
        ProcessIdentity::new(8999, 8999),
    ))
    .await
    .expect("register post-head");
    let head_ev = timeout(Duration::from_secs(2), head_sub.next_event())
        .await
        .expect("timeout head_ev")
        .expect("ok head_ev")
        .expect("some head_ev");
    assert_eq!(head_ev.agent_id, "post-head");
}

#[tokio::test]
async fn subscribe_cursor_bounds_and_exclusive_delivery() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let put = |i: u32| {
        reg.register_host(RegisterRequest::new(
            format!("cursor-{i}"),
            ProcessIdentity::new(900 + i, 900 + u64::from(i)),
        ))
    };

    timeout(Duration::from_secs(10), async {
        for i in 1..=4 {
            put(i).await.expect("seed log");
        }
        let epoch = env.storage.epoch();
        let head = env.storage.latest_seq();
        assert_ne!(epoch, 0);
        assert!(head <= u64::MAX - 2);
        env.storage.trim_log_before(head).expect("trim log");
        let horizon = env.storage.log_horizon_seq();
        assert!(0 < horizon && horizon < head);

        // The horizon is a valid cursor immediately before the first retained event.
        let floor = reg.subscribe(epoch, horizon).await.expect("at horizon");
        assert_eq!(floor.last_seq(), horizon);
        let mut control = reg.subscribe(epoch, head).await.expect("at head");
        assert_eq!(control.last_seq(), head);
        for (requested_epoch, cursor) in [
            (epoch, horizon - 1),
            (epoch, head + 1),
            (epoch.wrapping_add(1).max(1), head),
            (0, head + 1),
        ] {
            let gap = reg
                .subscribe(requested_epoch, cursor)
                .await
                .err()
                .expect("invalid cursor admitted");
            assert!(!gap.is_permanent());
            assert!(gap.is_retryable());
            assert!(
                matches!(gap, RegistryError::Gap { earliest_available_seq, current_epoch }
                if earliest_available_seq == horizon + 1 && current_epoch == epoch),
                "unexpected error for ({requested_epoch}, {cursor}): {gap:?}"
            );
        }
        assert_eq!(env.storage.latest_seq(), head);

        // The rejected position becomes valid, but a retry skips the write that reached it.
        put(5).await.expect("advance to rejected cursor");
        assert_eq!(env.storage.latest_seq(), head + 1);
        let mut retry = reg
            .subscribe(epoch, head + 1)
            .await
            .expect("retry at new head");
        let (snapshot, _resumed) = reg.resync_and_subscribe().await.expect("recover snapshot");
        assert_eq!((snapshot.epoch, snapshot.snapshot_seq), (epoch, head + 1));
        let mut ids: Vec<_> = snapshot
            .agents
            .iter()
            .map(|a| a.record.id.as_str())
            .collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            ["cursor-1", "cursor-2", "cursor-3", "cursor-4", "cursor-5"]
        );

        put(6).await.expect("write after retry");
        let first = control
            .next_event()
            .await
            .expect("control stream")
            .expect("control event");
        let next = retry
            .next_event()
            .await
            .expect("retry stream")
            .expect("retry event");
        assert_eq!((first.seq, first.agent_id.as_str()), (head + 1, "cursor-5"));
        assert_eq!((next.seq, next.agent_id.as_str()), (head + 2, "cursor-6"));
    })
    .await
    .expect("cursor regression timed out");
}

#[tokio::test]
async fn launcher_last_kernel_down_sets_down_basis_on_pending_to_down() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    let launcher_proc = ProcessIdentity::new(9101, 9101);
    let host_proc = ProcessIdentity::new(9102, 9102);

    reg.register_launcher(RegisterRequest::new("launcher-last", launcher_proc))
        .await
        .expect("register launcher");
    reg.register_host(RegisterRequest::new("launcher-last", host_proc))
        .await
        .expect("register host");

    // Host explicitly unregisters -> Pending (down_basis cleared).
    let pending = reg
        .unregister(UnregisterRequest::new("launcher-last", host_proc))
        .await
        .expect("unregister host");
    assert_eq!(pending.record.state, AgentState::Pending);
    assert_eq!(pending.record.down_basis, None);

    // Launcher dies via kernel observation -> transitions Pending -> Down with kernel down_basis!
    let downed = reg
        .publish_kernel_down(
            "launcher-last",
            launcher_proc,
            DownBasis::KernelWaitExactIdentity,
        )
        .await
        .expect("publish kernel down")
        .expect("updated");
    assert_eq!(downed.record.state, AgentState::Down);
    assert_eq!(downed.record.last_event, EventKind::KernelDown);
    assert_eq!(
        downed.record.down_basis,
        Some(DownBasis::KernelWaitExactIdentity)
    );
}

#[cfg(windows)]
#[tokio::test]
async fn watcher_exit_vs_unwatch_race_and_shard_limit_guard() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // 1. Verify `wait_for_any` returns Err (never panics) when slice exceeds MAX_PROCESSES_PER_SHARD.
    let wake = membus_agent_registry::platform::WakeEvent::new().expect("wake event");
    let me = current_process_identity().expect("current identity");
    let mut too_many = Vec::with_capacity(membus_agent_registry::platform::MAX_PROCESSES_PER_SHARD + 1);
    for _ in 0..=membus_agent_registry::platform::MAX_PROCESSES_PER_SHARD {
        too_many.push(
            membus_agent_registry::ProcessHandle::open(me.pid, Some(me.creation_filetime))
                .expect("open self"),
        );
    }
    let err = membus_agent_registry::platform::wait_for_any(&wake, &too_many)
        .expect_err("must reject > MAX_PROCESSES_PER_SHARD without panicking");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    drop(too_many);

    // 2. Rapid exit-vs-unwatch race must never double-decrement shard count or deadlock on Drop.
    let env = TestEnv::start().await;
    let watcher = ProcessWatcher::spawn(env.registry.clone(), WatcherConfig::default())
        .expect("spawn watcher");

    for round in 0..6u32 {
        let mut child = Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn child");
        let id = format!("race-unwatch-{round}");
        let ident = inspect_live_pid(child.id()).expect("inspect child");
        watcher.watch(&id, ident).expect("watch");
        // Race kill and unwatch concurrently!
        let _ = child.kill();
        watcher.unwatch_agent(&id).expect("unwatch");
        let _ = child.wait();
    }

    // Confirm watcher stays healthy for subsequent watches and shuts down cleanly without deadlock.
    watcher.watch("after-race-self", me).expect("watch self");
    assert_eq!(watcher.stats().watched_processes, 1);
    watcher.unwatch_agent("after-race-self").expect("unwatch self");
    assert_eq!(watcher.stats().watched_processes, 0);
    watcher.shutdown().await;
}

#[cfg(windows)]
#[tokio::test]
async fn real_child_process_watcher_publishes_kernel_down_with_zero_handle_leak() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let env = TestEnv::start().await;
    let reg = env.registry.clone();

    let handles_baseline = native_handle_count();
    let watcher = ProcessWatcher::spawn(
        reg.clone(),
        WatcherConfig {
            max_watched_processes: 16,
            max_agents_per_process: 8,
        },
    )
    .expect("spawn watcher");

    // Subscribe so we get instant push notification of `kernel-down` with zero polling!
    let mut sub = reg.subscribe(0, 0).await.expect("subscribe");

    // Spawn a real quiescent child process with CREATE_NO_WINDOW (never flashes a console window).
    let mut child = Command::new("cmd.exe")
        .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .expect("spawn child process");

    let child_pid = child.id();
    let child_identity = inspect_live_pid(child_pid).expect("inspect live child");
    let current_identity = current_process_identity().expect("current process identity");

    // Agent 1: host-only on child process.
    let compute_caller = compute_request("child-host-only", child_identity, 8);
    reg.register_host(compute_caller.clone())
        .await
        .expect("register child-host-only");

    // Agent 2: launcher on current (still-live) process + host on child process.
    reg.register_launcher(RegisterRequest::new("child-with-launcher", current_identity))
        .await
        .expect("register launcher");
    reg.register_host(RegisterRequest::new("child-with-launcher", child_identity))
        .await
        .expect("register host on child");

    // Watch both agents on the SAME child_identity -> shares ONE kernel handle!
    watcher
        .watch("child-host-only", child_identity)
        .expect("watch host-only");
    watcher
        .watch("child-with-launcher", child_identity)
        .expect("watch with-launcher");

    let stats_active = watcher.stats();
    assert_eq!(stats_active.watched_processes, 1);
    assert_eq!(stats_active.watched_agent_ids, 2);
    assert_eq!(stats_active.shard_threads, 1);

    // Drain initial registration events from subscription.
    for _ in 0..3 {
        let _ = timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("drain initial")
            .expect("ok");
    }

    // Kill child process and wait for OS exit.
    child.kill().expect("kill child");
    let _ = child.wait();

    // Receive BOTH `kernel-down` events via SignalBroker push (no polling sleep!).
    let mut kernel_downs = BTreeMap::new();
    for _ in 0..2 {
        let ev = timeout(Duration::from_secs(5), sub.next_event())
            .await
            .expect("kernel-down push timeout")
            .expect("ok")
            .expect("event");
        if let Some(rec) = ev.record_hint {
            kernel_downs.insert(ev.agent_id, rec);
        }
    }

    let host_only = kernel_downs
        .get("child-host-only")
        .expect("child-host-only kernel-down");
    assert_eq!(host_only.state, AgentState::Down);
    assert_eq!(host_only.last_event, EventKind::KernelDown);
    assert_eq!(host_only.down_basis, Some(DownBasis::KernelWaitExactIdentity));
    assert_eq!(
        host_only.registrations[0].compute_continuation,
        compute_caller.compute_continuation
    );
    assert_eq!(
        host_only.registrations[0].caller_exit_custody,
        compute_caller.caller_exit_custody
    );

    // Agent 2's live launcher survived -> transitions to Pending, NOT Down!
    let with_launcher = kernel_downs
        .get("child-with-launcher")
        .expect("child-with-launcher kernel-down");
    assert_eq!(with_launcher.state, AgentState::Pending);
    assert_eq!(with_launcher.last_event, EventKind::KernelDown);
    assert_eq!(
        with_launcher.down_basis,
        Some(DownBasis::KernelWaitExactIdentity)
    );

    // Verify secondary index `by_state` reflects kernel-down atomically.
    let counts = reg.counts().await.expect("counts after kill");
    assert_eq!(counts.down, 1);
    assert_eq!(counts.pending, 1);
    assert_eq!(counts.up, 0);

    // Stale watcher callback for the exited child MUST NOT down a replacement generation!
    reg.register_host(RegisterRequest::new("child-host-only", current_identity))
        .await
        .expect("supersede dead child with live current process");
    let stale_res = reg
        .publish_kernel_down(
            "child-host-only",
            child_identity,
            DownBasis::KernelWaitExactIdentity,
        )
        .await
        .expect("stale publish no-op");
    assert!(stale_res.is_none());
    let still_up = reg
        .get("child-host-only")
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(still_up.record.state, AgentState::Up);
    assert_eq!(still_up.record.generation, 2);

    // Anti-PID-reuse creation_filetime mismatch publishes KernelCreationTimeMismatch immediately.
    let wrong_created = ProcessIdentity::new(current_identity.pid, current_identity.creation_filetime.wrapping_add(1));
    reg.register_host(RegisterRequest::new("pid-reuse-test", wrong_created))
        .await
        .expect("register synthetic mismatched identity");
    watcher
        .watch("pid-reuse-test", wrong_created)
        .expect("watch mismatched identity");

    let mut reuse_down = None;
    for _ in 0..4 {
        let ev = timeout(Duration::from_secs(3), sub.next_event())
            .await
            .expect("reuse push timeout")
            .expect("ok")
            .expect("event");
        if ev.agent_id == "pid-reuse-test" {
            if let Some(rec) = ev.record_hint {
                if rec.last_event == EventKind::KernelDown {
                    reuse_down = Some(rec);
                    break;
                }
            }
        }
    }
    let reuse_rec = reuse_down.expect("expected KernelCreationTimeMismatch down");
    assert_eq!(reuse_rec.state, AgentState::Down);
    assert_eq!(
        reuse_rec.down_basis,
        Some(DownBasis::KernelCreationTimeMismatch)
    );

    // Shutdown cleanly and verify zero leaked watcher handles.
    let stats_before_shutdown = watcher.stats();
    assert_eq!(stats_before_shutdown.watched_processes, 0);
    assert!(stats_before_shutdown.closed_handles >= 1);
    assert!(stats_before_shutdown.published_downs >= 3);
    watcher.shutdown().await;

    // Allow minor Tokio runtime / socket jitter, but no persistent handle leak. Sibling
    // tests in this binary open and close sockets and stores concurrently, so wait for
    // their transient handles to drain; a leaked watcher handle never drains.
    let settle_deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut handles_after = native_handle_count();
    while handles_after > handles_baseline + 16 && std::time::Instant::now() < settle_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        handles_after = native_handle_count();
    }
    assert!(
        handles_after <= handles_baseline + 16,
        "handle leak detected: baseline={handles_baseline}, after={handles_after}"
    );
}

#[tokio::test]
async fn fail_closed_headless_policy_and_backward_compatible_record_schema() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let proc_id = ProcessIdentity::new(9001, 9_001_000);

    // 1. Default registration is fail-closed (`headless_capable == false`).
    let mut default_req = RegisterRequest::new("agent-default", proc_id);
    default_req.logical_id = Some("logical/default".to_owned());
    default_req.canonical_harness = Some("tools\\Codex.EXE".to_owned());
    let default_v = reg
        .register_host(default_req)
        .await
        .expect("default registration succeeds");
    assert_eq!(default_v.record.logical_id.as_deref(), Some("logical/default"));
    assert_eq!(default_v.record.canonical_harness.as_deref(), Some("codex"));
    assert!(!default_v.record.headless_capable);
    assert_eq!(
        default_v.record.headless_policy_version,
        membus_agent_registry::HEADLESS_POLICY_VERSION
    );

    // 2. Explicitly opting an eligible harness (codex) into headless execution succeeds.
    let mut codex_headless = RegisterRequest::new("agent-codex-headless", proc_id);
    codex_headless.canonical_harness = Some("codex".to_owned());
    codex_headless.headless_capable = true;
    let codex_v = reg
        .register_host(codex_headless)
        .await
        .expect("codex headless registration succeeds");
    assert!(codex_v.record.headless_capable);

    // 3. Prohibited harnesses (gemini / antigravity / agy) can register inbound-only
    //    with `headless_capable: false`, but MUST fail closed if `headless_capable: true`
    //    is requested via harness name, alias, wrapper path, codec_id, or tags.
    for prohibited in [
        "gemini",
        "Gemini-CLI",
        "/usr/local/bin/gemini.sh",
        "antigravity",
        "anti-gravity",
        "anti_gravity",
        "bin\\Antigravity.EXE",
        "/opt/geminicli/run.sh",
        "/opt/antigravitywrapper/start.sh",
        "agy.cmd",
        "google_gemini",
    ] {
        let mut inbound_only = RegisterRequest::new(format!("inbound-{prohibited}"), proc_id);
        inbound_only.canonical_harness = Some(prohibited.to_owned());
        let saved = reg
            .register_host(inbound_only)
            .await
            .expect("inbound-only registration permitted");
        assert!(!saved.record.headless_capable);

        let mut forbidden = RegisterRequest::new(format!("forbidden-{prohibited}"), proc_id);
        forbidden.canonical_harness = Some(prohibited.to_owned());
        forbidden.headless_capable = true;
        let err = reg
            .register_host(forbidden)
            .await
            .expect_err("prohibited harness must reject headless_capable=true");
        assert!(matches!(err, RegistryError::InvalidArgument(_)));
    }

    // Overwriting an active prohibited canonical_harness to elevate to headless must fail closed.
    let mut elevate_attempt = RegisterRequest::new("inbound-gemini", proc_id);
    elevate_attempt.canonical_harness = Some("custom".to_owned());
    elevate_attempt.headless_capable = true;
    assert!(matches!(
        reg.register_host(elevate_attempt).await,
        Err(RegistryError::InvalidArgument(_))
    ));

    // Multi-registration shadowing: launcher with prohibited codec/tag blocks host headless_capable=true.
    let mut prohibited_launcher = RegisterRequest::new("shadowed-agent", proc_id);
    prohibited_launcher.codec_id = Some("antigravity-acp/v1".to_owned());
    prohibited_launcher
        .tags
        .insert("Provider".to_owned(), serde_json::json!("gemini"));
    reg.register_launcher(prohibited_launcher)
        .await
        .expect("inbound launcher registers");
    let mut shadowing_host = RegisterRequest::new("shadowed-agent", proc_id);
    shadowing_host.canonical_harness = Some("custom".to_owned());
    shadowing_host.codec_id = Some("custom-acp/v1".to_owned());
    shadowing_host
        .tags
        .insert("Provider".to_owned(), serde_json::json!("custom"));
    shadowing_host.headless_capable = true;
    assert!(matches!(
        reg.register_host(shadowing_host).await,
        Err(RegistryError::InvalidArgument(_))
    ));

    // Smuggling prohibited harness through codec_id or case-varied / expanded tag keys fails closed.
    let mut smuggled_codec = RegisterRequest::new("smuggled-codec", proc_id);
    smuggled_codec.canonical_harness = Some("custom".to_owned());
    smuggled_codec.codec_id = Some("antigravity-acp/v1".to_owned());
    smuggled_codec.headless_capable = true;
    assert!(matches!(
        reg.register_host(smuggled_codec).await,
        Err(RegistryError::InvalidArgument(_))
    ));

    let mut smuggled_tag = RegisterRequest::new("smuggled-tag", proc_id);
    smuggled_tag.canonical_harness = Some("custom".to_owned());
    smuggled_tag
        .tags
        .insert("Provider".to_owned(), serde_json::json!("Google-Gemini"));
    smuggled_tag.headless_capable = true;
    assert!(matches!(
        reg.register_host(smuggled_tag).await,
        Err(RegistryError::InvalidArgument(_))
    ));

    // 4. Backward compatibility: legacy v2 JSON lacking the new fields deserializes
    //    cleanly with fail-closed `headless_capable == false`.
    let legacy_json = serde_json::json!({
        "protocol": membus_agent_registry::PROTOCOL_VERSION,
        "id": "legacy-agent",
        "generation": 1,
        "revision": 1,
        "state": "up",
        "process": { "pid": 123, "creation_filetime": 456 },
        "tags": {},
        "registrations": [{
            "registration_id": "caller",
            "kind": "host",
            "state": "up",
            "process": { "pid": 123, "creation_filetime": 456 },
            "tags": {}
        }],
        "last_event": "agent_up"
    });
    let mut decoded: membus_agent_registry::AgentRecord =
        serde_json::from_value(legacy_json).expect("legacy record deserializes");
    assert!(!decoded.headless_capable);
    assert_eq!(
        decoded.headless_policy_version,
        membus_agent_registry::HEADLESS_POLICY_VERSION
    );
    decoded.validate("legacy-agent").expect("valid legacy record");

    decoded.headless_capable = true;
    decoded.headless_policy_version = 0;
    assert!(matches!(
        decoded.validate("legacy-agent"),
        Err(RegistryError::Corrupt(_))
    ));
    decoded.headless_policy_version = membus_agent_registry::HEADLESS_POLICY_VERSION;

    // Tampered record with prohibited harness + headless_capable=true is rejected by validate().
    decoded.canonical_harness = Some("antigravity".to_owned());
    decoded.headless_capable = true;
    assert!(matches!(
        decoded.validate("legacy-agent"),
        Err(RegistryError::Corrupt(_))
    ));
}

#[test]
fn agent_keys_decode_only_their_canonical_spelling() {
    use membus_agent_registry::{agent_key, decode_agent_id};
    for id in ["J", "agent-1", "node/x", "λ✓"] {
        let key = agent_key(id).unwrap();
        assert_eq!(decode_agent_id(&key).unwrap(), id);
    }
    // `agent/4A` would alias the live key `agent/4a` for agent "J".
    for key in [
        b"agent/4A".as_slice(),
        b"agent/",
        b"agent/00",
        b"agent/4",
        b"agent/zz",
    ] {
        assert!(
            matches!(decode_agent_id(key), Err(RegistryError::Corrupt(_))),
            "{key:?} must not decode"
        );
    }
}

#[test]
fn stored_records_with_inconsistent_registrations_are_corrupt() {
    use membus_agent_registry::AgentRecord;
    let entry = |id: &str, state: &str| {
        serde_json::json!({
            "registration_id": id,
            "kind": "host",
            "state": state,
            "process": { "pid": 123, "creation_filetime": 456 },
            "tags": {}
        })
    };
    let record = |state: &str, registrations: Vec<serde_json::Value>| -> AgentRecord {
        serde_json::from_value(serde_json::json!({
            "protocol": membus_agent_registry::PROTOCOL_VERSION,
            "id": "agent-1",
            "generation": 1,
            "revision": 1,
            "state": state,
            "process": { "pid": 123, "creation_filetime": 456 },
            "tags": {},
            "registrations": registrations,
            "last_event": "agent_up"
        }))
        .unwrap()
    };
    let corrupt = |rec: AgentRecord| matches!(rec.validate("agent-1"), Err(RegistryError::Corrupt(_)));

    record("up", vec![entry("caller", "up")])
        .validate("agent-1")
        .expect("consistent record");
    record("down", vec![entry("caller", "down"), entry("second", "down")])
        .validate("agent-1")
        .expect("distinct registrations");
    // A duplicate ID hides the second contribution from unregister.
    assert!(corrupt(record("up", vec![entry("caller", "down"), entry("caller", "up")])));
    assert!(corrupt(record("up", vec![entry("", "up")])));
    // The aggregate state must match what the registrations imply.
    assert!(corrupt(record("up", vec![entry("caller", "down")])));
    assert!(corrupt(record("down", vec![entry("caller", "up")])));
    assert!(corrupt(record("pending", vec![entry("caller", "up")])));
}

#[tokio::test]
async fn node_eligibility_vectors_match_registry_registration() {
    use membus_agent_registry::{canonicalize_harness, evaluate_headless_policy};

    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/headless_eligibility_vectors_v1.json"
    ))
    .expect("valid Node conformance vectors");
    assert_eq!(fixture["edition"], 1);
    let rules: serde_json::Value =
        serde_json::from_str(include_str!("../src/types/headless_eligibility_v1.json"))
            .expect("valid Node definition");
    assert_eq!(fixture["edition"], rules["edition"]);
    assert_eq!(
        rules["policy_version"],
        membus_agent_registry::HEADLESS_POLICY_VERSION
    );

    let normalization = fixture["normalization"]
        .as_array()
        .expect("normalization vectors");
    for row in normalization {
        let raw = row[0].as_str().expect("normalization input");
        let expected = row[1].as_str().expect("normalization output");
        assert_eq!(canonicalize_harness(raw), expected, "{raw}");
    }

    let env = TestEnv::start().await;
    let process = current_process_identity().expect("current process");
    let mut represented = 0;
    let mut execution_only = Vec::new();
    for row in fixture["decisions"].as_array().expect("decision vectors") {
        let id = row["id"].as_str().expect("fixture id");
        let input = row["input"].as_object().expect("fixture input");
        if ["executable_path", "args", "working_dir"]
            .iter()
            .any(|key| input.contains_key(*key))
        {
            execution_only.push(id);
            continue;
        }
        assert!(
            input.keys().all(|key| matches!(
                key.as_str(),
                "canonical_harness" | "codec_id" | "tags" | "requested_headless"
            )),
            "{id}: unknown Node input"
        );
        let expected = row["capable"].as_bool().expect("expected capability");
        let mut request = RegisterRequest::new(format!("node-vector-{id}"), process);
        request.canonical_harness = row["input"]["canonical_harness"]
            .as_str()
            .map(str::to_owned);
        request.codec_id = row["input"]["codec_id"].as_str().map(str::to_owned);
        request.headless_capable = row["input"]["requested_headless"]
            .as_bool()
            .unwrap_or(false);
        if let Some(tags) = row["input"]["tags"].as_object() {
            request
                .tags
                .extend(tags.iter().map(|(key, value)| (key.clone(), value.clone())));
        }
        let result = evaluate_headless_policy(
            request.headless_capable,
            request.canonical_harness.as_deref(),
            request.codec_id.as_deref(),
            &request.tags,
        );
        assert_eq!(result.headless_capable, expected, "{id}");
        let is_denied = request.headless_capable && !expected;
        let agent_id = request.id.clone();
        let result = env.registry.register_host(request).await;
        if is_denied {
            assert!(
                matches!(result, Err(RegistryError::InvalidArgument(_))),
                "{id}: {result:?}"
            );
            assert!(env.registry.get(&agent_id).await.unwrap().is_none(), "{id}");
        } else {
            assert_eq!(result.unwrap().record.headless_capable, expected, "{id}");
        }
        represented += 1;
    }
    assert_eq!(normalization.len(), 7);
    assert_eq!(represented, 12);
    assert_eq!(
        execution_only,
        [
            "portable-executable",
            "portable-option-path",
            "portable-working-dir",
        ]
    );
}

#[tokio::test]
async fn active_registration_cannot_erase_headless_prohibition() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let process = current_process_identity().expect("current process");
    for (id, codec, tags) in [
        (
            "prohibited-codec",
            Some("portable/AGY/runner"),
            BTreeMap::new(),
        ),
        (
            "prohibited-nested-tag",
            None,
            BTreeMap::from([("custom".to_owned(), json!({"AgY": true}))]),
        ),
    ] {
        let mut inbound = RegisterRequest::new(id, process);
        inbound.codec_id = codec.map(str::to_owned);
        inbound.tags = tags;
        let baseline = reg
            .register_host(inbound)
            .await
            .expect("inbound registration");
        assert!(!baseline.record.headless_capable);

        let mut overwrite = RegisterRequest::new(id, process);
        overwrite.codec_id = Some("eligible-codec".to_owned());
        overwrite.expected_revision = Some(baseline.record.revision);
        overwrite.expected_kv_version = Some(baseline.kv_version);
        for opt_in in [true, false] {
            overwrite.headless_capable = opt_in;
            assert!(matches!(
                reg.register_host(overwrite.clone()).await,
                Err(RegistryError::InvalidArgument(_))
            ));
            assert_eq!(
                reg.get(id).await.unwrap().unwrap().kv_version,
                baseline.kv_version
            );
        }

        let down = reg
            .unregister(UnregisterRequest::new(id, process))
            .await
            .unwrap();
        overwrite.expected_revision = Some(down.record.revision);
        overwrite.expected_kv_version = Some(down.kv_version);
        overwrite.headless_capable = true;
        let reactivated = reg.register_host(overwrite).await.unwrap();
        assert!(reactivated.record.headless_capable);
    }
}

#[tokio::test]
async fn eligibility_update_preserves_exact_identity_and_host_cas() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let process = current_process_identity().expect("current process");
    let id = "host-eligibility-cas";
    let mut initial = RegisterRequest::new(id, process);
    initial.canonical_harness = Some("Codex".to_owned());
    let baseline = reg.register_host(initial).await.unwrap();

    let wrong = ProcessIdentity::new(process.pid, process.creation_filetime + 1);
    let mut replacement = RegisterRequest::new(id, wrong);
    replacement.headless_capable = true;
    assert!(matches!(
        reg.register_host(replacement).await,
        Err(RegistryError::Conflict(_))
    ));
    assert!(reg
        .publish_kernel_down(id, wrong, DownBasis::KernelWaitExactIdentity)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        reg.get(id).await.unwrap().unwrap().kv_version,
        baseline.kv_version
    );

    let mut left = RegisterRequest::new(id, process);
    left.expected_kv_version = Some(baseline.kv_version);
    left.expected_revision = Some(baseline.record.revision);
    left.headless_capable = true;
    left.canonical_harness = Some("Codex_CLI".to_owned());
    let mut right = left.clone();
    right.canonical_harness = Some("Claude_Code".to_owned());
    let (left, right) = tokio::join!(reg.register_host(left), reg.register_host(right));
    let winner = match (left, right) {
        (Ok(winner), Err(RegistryError::Conflict(_)))
        | (Err(RegistryError::Conflict(_)), Ok(winner)) => winner,
        other => panic!("expected one accepted update and one conflict: {other:?}"),
    };
    let saved = reg.get(id).await.unwrap().unwrap();
    assert_eq!(saved.kv_version, winner.kv_version);
    assert_eq!(saved.record.revision, baseline.record.revision + 1);
    assert_eq!(saved.record.generation, baseline.record.generation);
    assert_eq!(saved.record.process, process);
    assert_eq!(
        saved.record.canonical_harness,
        winner.record.canonical_harness
    );
    assert!(saved.record.headless_capable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_register_forwards_identity_and_enforces_headless_policy() {
    let env = TestEnv::start().await;
    let membus::Endpoint::Tcp(addr) = env._server_handle.endpoint() else {
        panic!("expected TCP fixture");
    };
    let endpoint = format!("tcp://{addr}");
    let namespace = env.registry.namespace().to_owned();

    let run_cli = |args: Vec<String>| {
        let endpoint = endpoint.clone();
        let namespace = namespace.clone();
        async move {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_membus-agent-registry"));
            #[cfg(windows)]
            std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
            cmd.args(["--endpoint", &endpoint, "--namespace", &namespace]);
            cmd.args(args);
            tokio::task::spawn_blocking(move || cmd.output())
                .await
                .expect("join cli")
                .expect("spawn cli")
        }
    };

    // 1. Allowed harness via `register-launcher` with bare `--headless-capable`.
    let out = run_cli(
        [
            "register-launcher",
            "cli-eligible",
            "4101",
            "--creation-filetime",
            "1001",
            "--logical-id",
            "worker-alpha",
            "--canonical-harness",
            r"tools\Codex.EXE",
            "--headless-capable",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let eligible: membus_agent_registry::VersionedAgent =
        serde_json::from_slice(&out.stdout).expect("decode eligible");
    assert_eq!(eligible.record.logical_id.as_deref(), Some("worker-alpha"));
    assert_eq!(eligible.record.canonical_harness.as_deref(), Some("codex"));
    assert!(eligible.record.headless_capable);

    // 2. Prohibited harness with `--headless-capable` fails closed and writes nothing.
    let denied = run_cli(
        [
            "register",
            "cli-prohibited-opt-in",
            "4102",
            "--creation-filetime",
            "1002",
            "--canonical-harness",
            "antigravity",
            "--headless-capable",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    )
    .await;
    assert!(!denied.status.success());
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("prohibited"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
    assert!(env
        .registry
        .get("cli-prohibited-opt-in")
        .await
        .expect("get")
        .is_none());

    // 3. Prohibited harness without `--headless-capable` persists canonical_harness and blocks elevation/overwrite.
    let inbound = run_cli(
        [
            "register",
            "cli-prohibited-inbound",
            "4103",
            "--creation-filetime",
            "1003",
            "--canonical-harness",
            "antigravity",
            "--headless-capable",
            "false",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    )
    .await;
    assert!(
        inbound.status.success(),
        "{}",
        String::from_utf8_lossy(&inbound.stderr)
    );
    let baseline: membus_agent_registry::VersionedAgent =
        serde_json::from_slice(&inbound.stdout).expect("decode inbound");
    assert_eq!(
        baseline.record.canonical_harness.as_deref(),
        Some("antigravity")
    );
    assert!(!baseline.record.headless_capable);

    let elevate = run_cli(
        [
            "register",
            "cli-prohibited-inbound",
            "4103",
            "--creation-filetime",
            "1003",
            "--canonical-harness",
            "codex",
            "--headless-capable=true",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    )
    .await;
    assert!(!elevate.status.success());
    let persisted = env
        .registry
        .get("cli-prohibited-inbound")
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(persisted.kv_version, baseline.kv_version);
    assert!(!persisted.record.headless_capable);
}

#[tokio::test]
async fn down_contribution_tags_never_override_live_contributions() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let id = "relaunch-tag-agent";
    let old_host = ProcessIdentity::new(5101, 2001);
    let launcher = ProcessIdentity::new(5102, 2002);
    let new_host = ProcessIdentity::new(5103, 2003);

    // 1. Host registers on m1 with host-only & prohibited tags, then dies via kernel-down.
    let mut h1 = RegisterRequest::new(id, old_host);
    h1.tags.insert("node_id".into(), json!("m1"));
    h1.tags.insert("host_only".into(), json!("stale"));
    h1.tags.insert("harness".into(), json!("antigravity"));
    reg.register_host(h1).await.expect("register old host");

    let downed = reg
        .publish_kernel_down(id, old_host, DownBasis::KernelWaitExactIdentity)
        .await
        .expect("kernel down")
        .expect("updated");
    assert_eq!(downed.record.state, AgentState::Down);
    assert_eq!(downed.record.tags.get("node_id"), Some(&json!("m1")));

    // 2. Launcher relaunches on m2 with eligible headless opt-in: Down host tags must not override or poison!
    let mut l2 = RegisterRequest::new(id, launcher);
    l2.tags.insert("node_id".into(), json!("m2"));
    l2.canonical_harness = Some("codex".into());
    l2.headless_capable = true;
    let relaunched = reg
        .register_launcher(l2)
        .await
        .expect("register launcher on m2");
    assert_eq!(relaunched.record.state, AgentState::Pending);
    assert!(relaunched.record.headless_capable);
    assert_eq!(relaunched.record.tags.get("node_id"), Some(&json!("m2")));
    assert!(!relaunched.record.tags.contains_key("host_only"));
    assert!(!relaunched.record.tags.contains_key("harness"));

    let on_m2 = reg
        .collect(&membus_agent_registry::AgentScope::node("m2").expect("node m2"))
        .await
        .expect("collect m2");
    assert_eq!(
        on_m2.items.iter().map(|v| v.record.id.as_str()).collect::<Vec<_>>(),
        vec![id]
    );
    let on_m1 = reg
        .collect(&membus_agent_registry::AgentScope::node("m1").expect("node m1"))
        .await
        .expect("collect m1");
    assert!(on_m1.items.is_empty());

    // 3. Live host on m3 overrides launcher m2 while Up; once host unregisters, launcher m2 tags return immediately.
    let mut h3 = RegisterRequest::new(id, new_host);
    h3.tags.insert("node_id".into(), json!("m3"));
    h3.tags.insert("host_live".into(), json!("yes"));
    h3.canonical_harness = Some("codex".into());
    h3.headless_capable = true;
    let live = reg.register_host(h3).await.expect("register host on m3");
    assert_eq!(live.record.tags.get("node_id"), Some(&json!("m3")));
    assert_eq!(live.record.tags.get("host_live"), Some(&json!("yes")));

    let after_unreg = reg
        .unregister(UnregisterRequest::new(id, new_host))
        .await
        .expect("unregister host on m3");
    assert_eq!(after_unreg.record.state, AgentState::Pending);
    assert_eq!(after_unreg.record.tags.get("node_id"), Some(&json!("m2")));
    assert!(!after_unreg.record.tags.contains_key("host_live"));

    let on_m3 = reg
        .collect(&membus_agent_registry::AgentScope::node("m3").expect("node m3"))
        .await
        .expect("collect m3");
    assert!(on_m3.items.is_empty());
    let on_m2_again = reg
        .collect(&membus_agent_registry::AgentScope::node("m2").expect("node m2"))
        .await
        .expect("collect m2 again");
    assert_eq!(
        on_m2_again
            .items
            .iter()
            .map(|v| v.record.id.as_str())
            .collect::<Vec<_>>(),
        vec![id]
    );

    // 4. Same check for `publish_kernel_down` while launcher remains Up.
    let k_host = ProcessIdentity::new(5104, 2004);
    let mut h4 = RegisterRequest::new(id, k_host);
    h4.tags.insert("node_id".into(), json!("m4"));
    h4.canonical_harness = Some("codex".into());
    h4.headless_capable = true;
    reg.register_host(h4).await.expect("register host on m4");
    let after_kdown = reg
        .publish_kernel_down(id, k_host, DownBasis::KernelWaitExactIdentity)
        .await
        .expect("kernel down m4")
        .expect("updated");
    assert_eq!(after_kdown.record.state, AgentState::Pending);
    assert_eq!(after_kdown.record.tags.get("node_id"), Some(&json!("m2")));
    let on_m4 = reg
        .collect(&membus_agent_registry::AgentScope::node("m4").expect("node m4"))
        .await
        .expect("collect m4");
    assert!(on_m4.items.is_empty());
}

#[tokio::test]
async fn oversized_tag_values_fail_closed_and_max_indexed_values_appear_in_by_tag() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let max_bytes = membus_agent_registry::types::MAX_TAG_VAL_BYTES;

    // 1. 513-byte string tag value fails closed with Capacity and does not persist.
    let mut too_long = RegisterRequest::new("tag-too-long", ProcessIdentity::new(6101, 3001));
    too_long
        .tags
        .insert("note".into(), json!("x".repeat(max_bytes + 1)));
    let err = reg
        .register_host(too_long)
        .await
        .expect_err("oversized string tag must fail closed");
    assert!(matches!(err, RegistryError::Capacity(_)));
    assert!(reg.get("tag-too-long").await.expect("get").is_none());

    // 2. Non-string JSON tag whose canonical serialization exceeds 512 bytes also fails closed.
    let mut too_long_obj =
        RegisterRequest::new("tag-too-long-obj", ProcessIdentity::new(6102, 3002));
    too_long_obj.tags.insert(
        "payload".into(),
        json!({ "blob": "y".repeat(max_bytes) }),
    );
    let obj_err = reg
        .register_host(too_long_obj)
        .await
        .expect_err("oversized object tag must fail closed");
    assert!(matches!(obj_err, RegistryError::Capacity(_)));

    // 3. Exact boundary (512-byte string) succeeds and is truthfully indexed in complete by_tag scan.
    let mut exact = RegisterRequest::new("tag-exact-512", ProcessIdentity::new(6103, 3003));
    let exact_val = "z".repeat(max_bytes);
    exact.tags.insert("note".into(), json!(exact_val));
    reg.register_host(exact)
        .await
        .expect("exact 512-byte tag value must succeed");

    let collected = reg
        .collect(&membus_agent_registry::AgentScope::Tag {
            key: "note".into(),
            value: None,
        })
        .await
        .expect("collect by_tag note");
    assert!(collected.is_complete());
    assert_eq!(
        collected
            .items
            .iter()
            .map(|v| v.record.id.as_str())
            .collect::<Vec<_>>(),
        vec!["tag-exact-512"]
    );
}

#[tokio::test]
async fn acquire_lease_refuses_and_releases_when_persisted_fence_exceeds_generation() {
    let env = TestEnv::start().await;
    let reg = &env.registry;
    let resource = "session/restored-fence";
    let fence_key = membus_agent_registry::lease_fence_key(resource).unwrap();

    // Seed CF_KV lease fence at generation 1000 (simulating delta-replayed KV ahead of CF_LEASE).
    reg.client()
        .put(
            reg.namespace(),
            &fence_key,
            &1000u64.to_be_bytes(),
            membus::Ack::Flush,
        )
        .await
        .unwrap();

    let err = reg
        .acquire_lease(resource, "holder-1", 30_000)
        .await
        .expect_err("acquire_lease must refuse when persisted fence > new generation");
    assert!(matches!(err, RegistryError::Conflict(_)));
    assert!(
        reg.inspect_lease(resource).await.unwrap().is_none(),
        "refused grant must be released immediately instead of blocking others until TTL"
    );

    // Equal persisted fence (idempotent re-advance for same generation) remains allowed.
    let res_eq = "session/equal-fence";
    let eq_key = membus_agent_registry::lease_fence_key(res_eq).unwrap();
    reg.client()
        .put(
            reg.namespace(),
            &eq_key,
            &1u64.to_be_bytes(),
            membus::Ack::Flush,
        )
        .await
        .unwrap();
    let grant = reg
        .acquire_lease(res_eq, "holder-eq", 30_000)
        .await
        .expect("persisted == generation must succeed idempotently");
    assert_eq!(grant.generation, 1);
    reg.register_host_fenced(
        RegisterRequest::new("agent-eq", ProcessIdentity::new(6201, 4001)),
        &grant,
    )
    .await
    .expect("grant at equal fence must be accepted by prepare_lease_fence");
    reg.release_lease(&grant).await.unwrap();
}

#[tokio::test]
async fn legacy_oversized_tag_rows_fail_closed_on_load_and_index_build() {
    let env = TestEnv::start().await;
    let reg = &env.registry;

    // Seed a valid record, then overwrite its raw KV value with a legacy pre-bound 600-byte tag.
    let req = RegisterRequest::new("legacy-tag-agent", ProcessIdentity::new(6301, 4101));
    let mut legacy = reg.register_host(req).await.unwrap().record;
    legacy.tags.insert(
        "oversized".to_owned(),
        json!("x".repeat(membus_agent_registry::types::MAX_TAG_VAL_BYTES + 88)),
    );

    // build_index_mutations must refuse rather than silently skipping the oversized tag.
    assert!(matches!(
        membus_agent_registry::build_index_mutations(&legacy),
        Err(RegistryError::Capacity(_))
    ));
    assert!(matches!(
        legacy.validate("legacy-tag-agent"),
        Err(RegistryError::Corrupt(_))
    ));

    // Overwrite storage directly (simulating a pre-migration writer): load fails closed as Corrupt.
    let key = membus_agent_registry::agent_key("legacy-tag-agent").unwrap();
    let bytes = serde_json::to_vec(&legacy).unwrap();
    reg.client()
        .put(reg.namespace(), &key, &bytes, membus::Ack::Flush)
        .await
        .unwrap();
    assert!(matches!(
        reg.get("legacy-tag-agent").await,
        Err(RegistryError::Corrupt(_))
    ));
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn watcher_dead_letters_permanent_errors_and_bounded_shutdown_returns_residue() {
    // 1. Under ProcessWatcher::spawn (no reconnect), a closed client dead-letters exits so
    //    shutdown returns promptly instead of hanging forever.
    {
        let env = TestEnv::start().await;
        let watcher = ProcessWatcher::spawn(env.registry.clone(), WatcherConfig::default()).unwrap();
        let id = "watcher-closed-spawn";
        let mut child = spawn_exit_test_child();
        let identity = inspect_live_pid(child.id()).unwrap();
        env.registry
            .register_host(RegisterRequest::new(id, identity))
            .await
            .unwrap();
        watcher.watch(id, identity).unwrap();

        let TestEnv {
            _dir,
            storage,
            _server_handle: server,
            registry,
        } = env;
        server.shutdown_with_timeout(Duration::from_secs(5)).await.unwrap();
        let _ = registry.client().ping().await;
        drop(registry);
        drop(storage);

        child.kill().unwrap();
        child.wait().unwrap();
        timeout(Duration::from_secs(3), async {
            while watcher.stats().dead_lettered_downs == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("closed non-reconnecting watcher must dead-letter permanent Closed error");
        assert!(watcher.stats().dead_lettered_downs >= 1);
        timeout(Duration::from_secs(3), watcher.shutdown())
            .await
            .expect("shutdown must return promptly after dead-lettering");
    }

    // 2. Corrupt stored record is dead-lettered even under spawn_with_reconnect.
    {
        let env = TestEnv::start().await;
        let endpoint = env._server_handle.endpoint().clone();
        let watcher = ProcessWatcher::spawn_with_reconnect(
            env.registry.clone(),
            WatcherConfig::default(),
            move || {
                let ep = endpoint.clone();
                async move { Client::connect(&ep).await }
            },
        )
        .unwrap();
        let id = "watcher-corrupt-record";
        let key = membus_agent_registry::agent_key(id).unwrap();
        env.registry
            .client()
            .put(
                env.registry.namespace(),
                &key,
                b"{not-valid-json",
                membus::Ack::Flush,
            )
            .await
            .unwrap();
        let me = current_process_identity().unwrap();
        let stale = ProcessIdentity::new(me.pid, me.creation_filetime.saturating_add(77));
        watcher.watch(id, stale).unwrap();

        timeout(Duration::from_secs(3), async {
            while watcher.stats().dead_lettered_downs == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("corrupt record must dead-letter permanently");
        assert_eq!(watcher.stats().dead_lettered_downs, 1);
        timeout(Duration::from_secs(3), watcher.shutdown())
            .await
            .expect("shutdown must not hang on Corrupt record");
    }

    // 3. shutdown_with_timeout returns undrained PendingExitNotice residue instead of silently
    //    dropping notices during an unresolved transient outage.
    {
        let env = TestEnv::start().await;
        let watcher = ProcessWatcher::spawn_with_reconnect(
            env.registry.clone(),
            WatcherConfig::default(),
            || async { Err(membus::MembusError::Closed) },
        )
        .unwrap();
        let id = "watcher-bounded-residue";
        let mut child = spawn_exit_test_child();
        let identity = inspect_live_pid(child.id()).unwrap();
        env.registry
            .register_host(RegisterRequest::new(id, identity))
            .await
            .unwrap();
        watcher.watch(id, identity).unwrap();

        let TestEnv {
            _dir,
            storage,
            _server_handle: server,
            registry,
        } = env;
        server.shutdown_with_timeout(Duration::from_secs(5)).await.unwrap();
        let _ = registry.client().ping().await;
        drop(registry);
        drop(storage);

        child.kill().unwrap();
        child.wait().unwrap();
        timeout(Duration::from_secs(3), async {
            while watcher.stats().wait_errors == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("watcher should observe exit during outage");

        let residue = timeout(
            Duration::from_secs(3),
            watcher.shutdown_with_timeout(Duration::from_millis(120)),
        )
        .await
        .expect("bounded shutdown must return promptly");
        assert_eq!(
            residue,
            vec![membus_agent_registry::PendingExitNotice {
                agent_id: id.to_owned(),
                identity,
                basis: DownBasis::KernelWaitExactIdentity,
            }]
        );
    }
}

#[tokio::test]
async fn cli_authenticates_via_env_var_and_refuses_argv_token() {
    let credential_source = TempDir::new().unwrap();
    let credential = credential_source
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let env = TestEnv::start_with_auth(Some(AuthConfig::enforced(vec![TokenBinding {
        token: credential.clone(),
        principal: Principal {
            id: "cli-reader".into(),
            grants: vec![AclGrant {
                namespace_pattern: "*".into(),
                key_prefix: Vec::new(),
                permissions: vec![Permission::Read],
            }],
        },
    }])))
    .await;
    let membus::Endpoint::Tcp(addr) = env._server_handle.endpoint() else {
        panic!("expected TCP endpoint");
    };
    let endpoint = format!("tcp://localhost:{}", addr.port());

    let run_cli = |args: Vec<String>, env_pair: Option<(String, String)>| async move {
        tokio::task::spawn_blocking(move || {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_membus-agent-registry"));
            cmd.args(&args).env_remove("MEMBUS_TOKEN");
            if let Some((k, v)) = env_pair {
                cmd.env(k, v);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            cmd.output().expect("run cli")
        })
        .await
        .expect("join cli")
    };

    // Unauthenticated call fails against auth-enforced server.
    let denied = run_cli(
        vec!["--endpoint".into(), endpoint.clone(), "counts".into()],
        None,
    )
    .await;
    assert!(!denied.status.success());

    // Passing --token on argv is refused at argument parsing (exit 2).
    let argv_tok = run_cli(
        vec![
            "--endpoint".into(),
            endpoint.clone(),
            "--token".into(),
            credential.clone(),
            "counts".into(),
        ],
        None,
    )
    .await;
    assert_eq!(argv_tok.status.code(), Some(2));

    // Default MEMBUS_TOKEN env var authenticates cleanly over localhost hostname.
    let ok_default = run_cli(
        vec!["--endpoint".into(), endpoint.clone(), "counts".into()],
        Some(("MEMBUS_TOKEN".into(), credential.clone())),
    )
    .await;
    assert!(
        ok_default.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_default.stderr)
    );
    let counts: serde_json::Value = serde_json::from_slice(&ok_default.stdout).unwrap();
    assert_eq!(counts["total"], 0);

    // Explicit --token-env authenticates cleanly too.
    let ok_custom = run_cli(
        vec![
            "--endpoint".into(),
            endpoint,
            "--token-env".into(),
            "CUSTOM_AREG_TEST_TOKEN".into(),
            "counts".into(),
        ],
        Some(("CUSTOM_AREG_TEST_TOKEN".into(), credential)),
    )
    .await;
    assert!(
        ok_custom.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_custom.stderr)
    );
}

#[cfg(windows)]
#[tokio::test]
async fn cli_connects_over_session_local_named_pipe() {
    use std::os::windows::process::CommandExt;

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
    let pipe_name = format!(r"\\.\pipe\LOCAL\membus-areg-cli-test-{}", std::process::id());
    let handle = server
        .bind_named_pipe(&pipe_name)
        .await
        .expect("bind session-local named pipe");

    let pipe_arg = pipe_name.clone();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_membus-agent-registry"))
            .args(["--pipe", &pipe_arg, "counts"])
            .env_remove("MEMBUS_TOKEN")
            .creation_flags(0x0800_0000)
            .output()
            .expect("run cli over session-local pipe")
    })
    .await
    .expect("join cli");
    assert!(
        out.status.success(),
        "cli failed over session-local pipe: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let counts: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(counts["total"], 0);

    handle
        .shutdown_with_timeout(Duration::from_secs(5))
        .await
        .unwrap();
}
