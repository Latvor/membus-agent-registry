//! Deterministic same-key contention against an isolated Membus resident.
use membus::protocol::{
    decode_request, encode_frame_into, read_frame, Request, DEFAULT_MAX_FRAME_BODY,
};
use membus::{
    Ack, Client, ExpectedVersion, IndexedMutation, MembusServer, MutationOp, RocksDbStorage,
    ServerConfig, SignalBroker, SignalConfig, SignalPublisher, SignalRing, StorageConfig,
    StorageEngine, WriteMutation,
};
use membus_agent_registry::{
    types::{agent_key, build_index_mutations},
    AgentRegistryV2, AgentState, DownBasis, ProcessIdentity, RegisterRequest, RegistryError,
    UnregisterRequest,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};

const NS: &str = "retry";
const ID: &str = "target";
#[derive(Clone, Copy)]
enum Race {
    Launcher,
    Caller,
    Exhaust,
}
#[tokio::test]
async fn intervening_launcher_survives_retry() {
    check(Race::Launcher).await
}
#[tokio::test]
async fn caller_report_survives_retry() {
    check(Race::Caller).await
}
#[tokio::test]
async fn repeated_conflict_exhausts_retry_budget() {
    check(Race::Exhaust).await
}

async fn check(race: Race) {
    timeout(Duration::from_secs(15), run(race))
        .await
        .expect("relay timed out");
}
async fn run(race: Race) {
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
    let direct = AgentRegistryV2::new(client.clone(), NS);
    let host = ProcessIdentity::new(41, 100);
    let launcher = ProcessIdentity::new(42, 101);
    let start = direct
        .register_host(RegisterRequest::new(ID, host))
        .await
        .unwrap();
    let initial = serde_json::to_vec(&start.record).unwrap();
    let membus::Endpoint::Tcp(addr) = server.endpoint() else {
        panic!("TCP fixture")
    };
    let mut upstream = TcpStream::connect(addr).await.unwrap();
    let (stream, mut relay) = tokio::io::duplex(16384);
    let subject = AgentRegistryV2::new(Client::from_stream(stream, DEFAULT_MAX_FRAME_BODY), NS);
    let writer = AgentRegistryV2::new(client.clone(), NS);
    let mut attempts = 0;
    let mut latest = start.kv_version;
    // Only the publisher goes through this relay. Interleave after its read, before its guarded write.
    let pump = async {
        let mut incoming = Default::default();
        let mut outgoing = Default::default();
        let mut replies = Default::default();
        let key = agent_key(ID).unwrap();
        while let Some(request) = read_frame(&mut relay, &mut incoming, DEFAULT_MAX_FRAME_BODY)
            .await
            .unwrap()
        {
            if let Request::CommitIndexedTx {
                guards,
                mutations,
                ack,
            } = decode_request(&request.payload).unwrap()
            {
                attempts += 1;
                assert_eq!(ack, Ack::Flush);
                assert_eq!(guards.len(), 1);
                assert_eq!(guards[0].namespace, NS);
                assert_eq!(guards[0].key, key);
                assert_eq!(guards[0].expected, ExpectedVersion::Version(latest));
                assert_eq!(mutations[0].mutation.key, key);
                match race {
                    Race::Launcher if attempts == 1 => {
                        latest = writer
                            .register_launcher(RegisterRequest::new(ID, launcher))
                            .await
                            .unwrap()
                            .kv_version
                    }
                    Race::Caller if attempts == 1 => {
                        writer
                            .unregister(UnregisterRequest::new(ID, host))
                            .await
                            .unwrap();
                        latest = writer.get(ID).await.unwrap().unwrap().kv_version;
                    }
                    Race::Exhaust => {
                        // Advance only the storage version, preserving the record and all index entries.
                        let mutation = IndexedMutation {
                            mutation: WriteMutation {
                                namespace: NS.into(),
                                key: key.clone(),
                                op: MutationOp::Put {
                                    value: initial.clone(),
                                },
                            },
                            indexes: Some(build_index_mutations(&start.record).unwrap()),
                            search_op: None,
                        };
                        latest = client
                            .commit_indexed_tx(guards, vec![mutation], Ack::Flush)
                            .await
                            .unwrap()
                            .versions[0];
                    }
                    _ => {}
                }
            }
            encode_frame_into(&request, &mut outgoing, DEFAULT_MAX_FRAME_BODY).unwrap();
            upstream.write_all(&outgoing).await.unwrap();
            outgoing.clear();
            let response = read_frame(&mut upstream, &mut replies, DEFAULT_MAX_FRAME_BODY)
                .await
                .unwrap()
                .unwrap();
            encode_frame_into(&response, &mut outgoing, DEFAULT_MAX_FRAME_BODY).unwrap();
            relay.write_all(&outgoing).await.unwrap();
            outgoing.clear();
        }
    };
    let basis = DownBasis::KernelWaitExactIdentity;
    let result = tokio::select! {r=subject.publish_kernel_down(ID,host,basis)=>r, _=pump=>panic!("relay ended early")};
    let saved = direct.get(ID).await.unwrap().unwrap();
    let record = &saved.record;
    let h = record
        .registrations
        .iter()
        .find(|e| e.process == host)
        .unwrap();
    match race {
        Race::Launcher => {
            assert_eq!(attempts, 2);
            let reply = result.unwrap().unwrap();
            assert_eq!(reply.kv_version, saved.kv_version);
            assert_eq!(
                serde_json::to_vec(&reply.record).unwrap(),
                serde_json::to_vec(record).unwrap()
            );
            assert_eq!(record.revision, start.record.revision + 2);
            assert_eq!(record.state, AgentState::Pending);
            assert_eq!((h.state, h.down_basis), (AgentState::Down, Some(basis)));
            assert_eq!(record.registrations.len(), 2);
            assert!(record
                .registrations
                .iter()
                .any(|e| e.process == launcher && e.state == AgentState::Up));
        }
        Race::Caller => {
            assert_eq!(attempts, 1);
            assert!(result.unwrap().is_none());
            assert_eq!(saved.kv_version, latest);
            assert_eq!(record.state, AgentState::Down);
            assert_eq!(record.down_basis, Some(DownBasis::CallerReported));
            assert_eq!(h.down_basis, Some(DownBasis::CallerReported));
        }
        Race::Exhaust => {
            assert_eq!(attempts, 8);
            assert!(
                matches!(result,Err(RegistryError::Conflict(s)) if s==format!("kernel-down CAS retries exhausted for '{ID}'"))
            );
            assert_eq!(saved.kv_version, latest);
            assert_eq!(serde_json::to_vec(record).unwrap(), initial);
        }
    }
}
