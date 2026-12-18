//! Burst qualification of roster registration, heartbeats, role claims, exits, health
//! projection and stale eviction at 50, 80 and 120 simultaneous agents against an ephemeral
//! in-process membus v2 server (RocksDB storage, no embedded SQL database).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use membus::{
    MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig,
    SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use membus_agent_registry::{
    lease_fence_key, lease_fence_resource, AgentRegistryV2, AgentState, Client, DownBasis,
    EventKind, LeaseGrant, ProcessIdentity, RegisterRequest, RegistryError, RosterHealth,
    RosterPolicy, UnregisterRequest,
};
use tempfile::TempDir;
use tokio::sync::Barrier;
use tokio::time::timeout;

/// TTL every agent passes on a normal heartbeat.
const SESSION_TTL_MS: u64 = 30_000;
/// Heartbeat lag above which a live session counts as idle.
const IDLE_AFTER_MS: u64 = 10_000;
/// TTL of a crashing agent's final heartbeat; the session lapses shortly after.
const CRASH_TTL_MS: u64 = 300;
/// TTL of a quiet agent's final heartbeat. The projection reads this as a heartbeat sent
/// `SESSION_TTL_MS - QUIET_TTL_MS` ago (20 s), above `IDLE_AFTER_MS`.
const QUIET_TTL_MS: u64 = 10_000;
const ROLE_TTL_MS: u64 = 30_000;
const HEARTBEATS: usize = 3;
const COORDINATOR_ROLE: &str = "role/coordinator";
const BURST_DEADLINE: Duration = Duration::from_secs(60);

struct Server {
    _dir: TempDir,
    _handle: ServerHandle,
    client: Client,
}

async fn start_server() -> Server {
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
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let handle = server.bind_tcp(addr).await.expect("bind tcp");
    let client = Client::connect(handle.endpoint()).await.expect("connect");
    Server {
        _dir: dir,
        _handle: handle,
        client,
    }
}

/// How an agent leaves the roster during the exit burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cohort {
    /// Unregisters and releases its session and roles.
    Clean,
    /// Sends one last short heartbeat and vanishes without releasing anything.
    Crash,
    /// Unregisters and releases roles but leaks its live session lease.
    Leaky,
    /// Stays up but its final heartbeat reads as 20 s old.
    Quiet,
    /// Launcher-only registration waiting for a host; keeps heartbeating.
    Launcher,
}

const COHORTS: [Cohort; 5] = [
    Cohort::Clean,
    Cohort::Crash,
    Cohort::Leaky,
    Cohort::Quiet,
    Cohort::Launcher,
];

fn cohort(index: usize) -> Cohort {
    COHORTS[index % COHORTS.len()]
}

fn agent_id(index: usize) -> String {
    format!("roster-agent-{index:03}")
}

fn process(index: usize) -> ProcessIdentity {
    ProcessIdentity::new(index as u32 + 1, 1_000 + index as u64)
}

fn ids_in(count: usize, wanted: Cohort) -> BTreeSet<String> {
    (0..count)
        .filter(|&i| cohort(i) == wanted)
        .map(agent_id)
        .collect()
}

/// Leases one simulated agent holds; tokens stay in the agent that acquired them.
struct AgentGrants {
    index: usize,
    session: LeaseGrant,
    worker_role: LeaseGrant,
    coordinator: Option<LeaseGrant>,
}

/// Counts every CAS or transaction conflict observed on disjoint keys (must stay zero).
#[derive(Default)]
struct Contention {
    conflicts: AtomicUsize,
    coordinator_refusals: AtomicUsize,
}

impl Contention {
    fn check<T>(&self, result: Result<T, RegistryError>, op: &str) -> T {
        match result {
            Ok(value) => value,
            Err(RegistryError::Conflict(msg)) => {
                self.conflicts.fetch_add(1, Ordering::SeqCst);
                panic!("{op}: unexpected conflict on a disjoint key: {msg}");
            }
            Err(err) => panic!("{op}: {err}"),
        }
    }
}

fn policy() -> RosterPolicy {
    let mut policy = RosterPolicy::new(SESSION_TTL_MS);
    policy.idle_after_ms = IDLE_AFTER_MS;
    policy
}

async fn health(registry: &AgentRegistryV2) -> (RosterHealth, Duration) {
    let started = Instant::now();
    let health = registry
        .roster_health(policy())
        .await
        .expect("roster health");
    (health, started.elapsed())
}

fn orphan_resources(health: &RosterHealth) -> BTreeSet<String> {
    health
        .orphan_sessions
        .iter()
        .map(|o| o.resource.clone())
        .collect()
}

/// Phase A: every agent opens a session, registers fenced, claims a disjoint worker role,
/// contends for the singleton coordinator role and heartbeats, all released by one barrier.
async fn join_burst(
    registry: &AgentRegistryV2,
    count: usize,
    contention: &Arc<Contention>,
) -> Vec<AgentGrants> {
    let barrier = Arc::new(Barrier::new(count));
    let mut workers = tokio::task::JoinSet::new();
    for index in 0..count {
        let registry = registry.clone();
        let barrier = Arc::clone(&barrier);
        let contention = Arc::clone(contention);
        workers.spawn(async move {
            let id = agent_id(index);
            barrier.wait().await;
            let session = contention.check(
                registry
                    .acquire_lease(&format!("session/{id}"), &id, SESSION_TTL_MS)
                    .await,
                "acquire session",
            );
            let request = RegisterRequest::new(&id, process(index));
            let registered = if cohort(index) == Cohort::Launcher {
                registry.register_launcher_fenced(request, &session).await
            } else {
                registry.register_host_fenced(request, &session).await
            };
            let registered = contention.check(registered, "register fenced");
            assert_eq!(registered.record.lease_generation, Some(session.generation));
            let worker_role = contention.check(
                registry
                    .acquire_lease(&format!("role/worker-{index:03}"), &id, ROLE_TTL_MS)
                    .await,
                "claim worker role",
            );
            let coordinator = match registry
                .acquire_lease(COORDINATOR_ROLE, &id, ROLE_TTL_MS)
                .await
            {
                Ok(grant) => Some(grant),
                Err(RegistryError::LeaseHeld { .. }) => {
                    contention
                        .coordinator_refusals
                        .fetch_add(1, Ordering::SeqCst);
                    None
                }
                other => Some(contention.check(other, "contend coordinator")),
            };
            let mut session = session;
            for _ in 0..HEARTBEATS {
                session = contention.check(
                    registry.renew_lease(&session, SESSION_TTL_MS).await,
                    "heartbeat",
                );
            }
            AgentGrants {
                index,
                session,
                worker_role,
                coordinator,
            }
        });
    }
    let mut agents = timeout(BURST_DEADLINE, async {
        let mut agents = Vec::with_capacity(count);
        while let Some(joined) = workers.join_next().await {
            agents.push(joined.expect("join burst worker"));
        }
        agents
    })
    .await
    .expect("join burst deadline");
    agents.sort_by_key(|a| a.index);
    agents
}

/// Phase B: every agent leaves (or stops heartbeating) according to its cohort at once.
/// Returns the grants that survive the exit, as an operator would still hold them.
async fn exit_burst(
    registry: &AgentRegistryV2,
    agents: Vec<AgentGrants>,
    contention: &Arc<Contention>,
) -> Vec<AgentGrants> {
    let barrier = Arc::new(Barrier::new(agents.len()));
    let mut workers = tokio::task::JoinSet::new();
    for mut agent in agents {
        let registry = registry.clone();
        let barrier = Arc::clone(&barrier);
        let contention = Arc::clone(contention);
        workers.spawn(async move {
            let id = agent_id(agent.index);
            barrier.wait().await;
            match cohort(agent.index) {
                Cohort::Clean | Cohort::Leaky => {
                    let request = UnregisterRequest::new(&id, process(agent.index));
                    let down = contention.check(registry.unregister(request).await, "unregister");
                    assert_eq!(down.record.state, AgentState::Down);
                    contention.check(
                        registry.release_lease(&agent.worker_role).await,
                        "release worker role",
                    );
                    if let Some(grant) = agent.coordinator.take() {
                        contention.check(registry.release_lease(&grant).await, "release role");
                    }
                    if cohort(agent.index) == Cohort::Clean {
                        contention.check(
                            registry.release_lease(&agent.session).await,
                            "release session",
                        );
                    }
                }
                Cohort::Crash => {
                    agent.session = contention.check(
                        registry.renew_lease(&agent.session, CRASH_TTL_MS).await,
                        "final crash heartbeat",
                    );
                }
                Cohort::Quiet => {
                    agent.session = contention.check(
                        registry.renew_lease(&agent.session, QUIET_TTL_MS).await,
                        "final quiet heartbeat",
                    );
                }
                Cohort::Launcher => {
                    agent.session = contention.check(
                        registry.renew_lease(&agent.session, SESSION_TTL_MS).await,
                        "launcher heartbeat",
                    );
                }
            }
            agent
        });
    }
    let mut survivors = timeout(BURST_DEADLINE, async {
        let mut survivors = Vec::new();
        while let Some(joined) = workers.join_next().await {
            survivors.push(joined.expect("join exit worker"));
        }
        survivors
    })
    .await
    .expect("exit burst deadline");
    survivors.sort_by_key(|a| a.index);
    survivors
}

async fn qualify_roster(server: &Server, count: usize) {
    assert_eq!(count % COHORTS.len(), 0, "cohorts must divide the roster");
    let fifth = count / COHORTS.len();
    let registry = AgentRegistryV2::new(server.client.clone(), format!("roster-{count}"));
    let contention = Arc::new(Contention::default());

    // Phase A: simultaneous join.
    let started = Instant::now();
    let agents = join_burst(&registry, count, &contention).await;
    let join_elapsed = started.elapsed();
    let coordinators: Vec<_> = agents
        .iter()
        .filter_map(|a| a.coordinator.as_ref().map(|_| a.index))
        .collect();
    assert_eq!(coordinators.len(), 1, "exactly one coordinator");
    let coordinator_index = coordinators[0];
    assert_eq!(
        contention.coordinator_refusals.load(Ordering::SeqCst),
        count - 1
    );

    let (joined, joined_latency) = health(&registry).await;
    assert_eq!(joined.total, count);
    assert_eq!(joined.active, count - fifth, "every host is active");
    assert_eq!(joined.idle, fifth, "pending launchers are idle");
    assert_eq!((joined.stale, joined.down), (0, 0));
    assert!(
        joined.orphan_sessions.is_empty(),
        "{:?}",
        joined.orphan_sessions
    );
    assert_eq!(joined.heartbeat_samples, count);
    let joined_p95 = joined.heartbeat_lag_p95_ms.expect("p95 lag");
    assert!(joined_p95 <= IDLE_AFTER_MS, "p95 lag {joined_p95} ms");

    // Phase B: simultaneous exit, then let the crashed sessions lapse.
    let survivors = exit_burst(&registry, agents, &contention).await;
    tokio::time::sleep(Duration::from_millis(CRASH_TTL_MS * 3)).await;

    let crash = ids_in(count, Cohort::Crash);
    let (exited, exited_latency) = health(&registry).await;
    assert_eq!(exited.total, count);
    assert_eq!(exited.active, 0);
    assert_eq!(exited.idle, 2 * fifth, "quiet hosts and launchers");
    assert_eq!(exited.stale, fifth);
    assert_eq!(exited.down, 2 * fifth);
    assert_eq!(
        exited.stale_agents.iter().cloned().collect::<BTreeSet<_>>(),
        crash
    );
    let leaky_sessions: BTreeSet<String> = ids_in(count, Cohort::Leaky)
        .into_iter()
        .map(|id| format!("session/{id}"))
        .collect();
    assert_eq!(orphan_resources(&exited), leaky_sessions);
    assert_eq!(exited.heartbeat_samples, 2 * fifth);
    let quiet_floor = SESSION_TTL_MS - QUIET_TTL_MS;
    let exited_p95 = exited.heartbeat_lag_p95_ms.expect("p95 lag");
    assert!(
        (quiet_floor..SESSION_TTL_MS).contains(&exited_p95),
        "p95 lag {exited_p95} ms must reflect the quiet cohort"
    );

    // Without a sweep, a lapsed session leaves its record up indefinitely.
    for id in &crash {
        let record = registry.get(id).await.unwrap().unwrap().record;
        assert_eq!(record.state, AgentState::Up, "{id} stays up until evicted");
    }

    // Phase C: evict exactly the crashed cohort; a second sweep finds nothing.
    let eviction = registry.evict_stale(policy()).await.expect("evict stale");
    assert_eq!(
        eviction.evicted.iter().cloned().collect::<BTreeSet<_>>(),
        crash
    );
    assert!(eviction.skipped_changed.is_empty());
    for id in &crash {
        let record = registry.get(id).await.unwrap().unwrap().record;
        assert_eq!(record.state, AgentState::Down);
        assert_eq!(record.down_basis, Some(DownBasis::LeaseLapsed));
        assert_eq!(record.last_event, EventKind::RegistrationDown);
        assert!(record
            .registrations
            .iter()
            .all(|r| r.down_basis == Some(DownBasis::LeaseLapsed)));
    }
    let repeat = registry.evict_stale(policy()).await.expect("repeat sweep");
    assert!(repeat.evicted.is_empty() && repeat.skipped_changed.is_empty());
    let evicted = repeat.health;
    assert_eq!((evicted.stale, evicted.down), (0, 3 * fifth));
    // Roles still held by evicted agents are now orphan sessions too.
    let mut expected_orphans = leaky_sessions.clone();
    for index in (0..count).filter(|&i| cohort(i) == Cohort::Crash) {
        expected_orphans.insert(format!("role/worker-{index:03}"));
        if index == coordinator_index {
            expected_orphans.insert(COORDINATOR_ROLE.to_owned());
        }
    }
    assert_eq!(orphan_resources(&evicted), expected_orphans);

    // Phase D: remaining agents exit; operators release what crashed or leaky agents left.
    for agent in survivors {
        let id = agent_id(agent.index);
        match cohort(agent.index) {
            Cohort::Quiet | Cohort::Launcher => {
                let mut request = UnregisterRequest::new(&id, process(agent.index));
                if cohort(agent.index) == Cohort::Launcher {
                    request.registration_id = Some("launcher".to_owned());
                }
                contention.check(registry.unregister(request).await, "final unregister");
                contention.check(registry.release_lease(&agent.session).await, "release");
                contention.check(registry.release_lease(&agent.worker_role).await, "release");
                if let Some(grant) = &agent.coordinator {
                    contention.check(registry.release_lease(grant).await, "release role");
                }
            }
            Cohort::Leaky => {
                contention.check(registry.release_lease(&agent.session).await, "release");
            }
            Cohort::Crash => {
                contention.check(registry.release_lease(&agent.worker_role).await, "release");
                if let Some(grant) = &agent.coordinator {
                    contention.check(registry.release_lease(grant).await, "release role");
                }
            }
            Cohort::Clean => {}
        }
    }
    let (drained, _) = health(&registry).await;
    assert_eq!((drained.total, drained.down), (count, count));
    assert_eq!((drained.active, drained.idle, drained.stale), (0, 0, 0));
    assert!(drained.orphan_sessions.is_empty());
    assert_eq!(drained.heartbeat_samples, 0);
    assert_eq!(registry.counts().await.unwrap().down, count);
    assert_eq!(contention.conflicts.load(Ordering::SeqCst), 0);

    eprintln!(
        "roster burst agents={count} join_ms={} health_ms={}/{} joined_p95_ms={joined_p95} \
         exited_p95_ms={exited_p95} evicted={} orphans_after_exit={} conflicts=0",
        join_elapsed.as_millis(),
        joined_latency.as_millis(),
        exited_latency.as_millis(),
        eviction.evicted.len(),
        exited.orphan_sessions.len(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roster_burst_qualifies_50_80_and_120_agents() {
    let server = start_server().await;
    for count in [50, 80, 120] {
        qualify_roster(&server, count).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_eviction_sweeps_down_each_stale_agent_once() {
    let server = start_server().await;
    let registry = AgentRegistryV2::new(server.client.clone(), "roster-sweeps");
    let count = 40;
    let mut expected = BTreeSet::new();
    for index in 0..count {
        let id = agent_id(index);
        let session = registry
            .acquire_lease(&format!("session/{id}"), &id, CRASH_TTL_MS)
            .await
            .unwrap();
        registry
            .register_host_fenced(RegisterRequest::new(&id, process(index)), &session)
            .await
            .unwrap();
        expected.insert(id);
    }
    tokio::time::sleep(Duration::from_millis(CRASH_TTL_MS * 3)).await;

    let sweeps: Vec<_> = (0..4)
        .map(|_| {
            let registry = registry.clone();
            tokio::spawn(async move { registry.evict_stale(policy()).await.unwrap() })
        })
        .collect();
    let mut evicted = BTreeSet::new();
    for sweep in sweeps {
        let outcome = sweep.await.unwrap();
        for id in outcome.evicted {
            assert!(evicted.insert(id), "an agent was evicted twice");
        }
        for id in outcome.skipped_changed {
            assert!(expected.contains(&id));
        }
    }
    assert_eq!(
        evicted, expected,
        "every stale agent is evicted exactly once"
    );
    let health = registry.roster_health(policy()).await.unwrap();
    assert_eq!((health.down, health.stale), (count, 0));
}

/// TTL of a heartbeating agent's lease; it is renewed well inside this window.
const HEARTBEAT_TTL_MS: u64 = 3_000;
const HEARTBEAT_EVERY: Duration = Duration::from_millis(100);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_roster_sweeps_evict_exactly_the_lapsed_set() {
    let server = start_server().await;
    let registry = AgentRegistryV2::new(server.client.clone(), "roster-mixed");
    let lapsed_count = 20;
    let heartbeating_count = 10;
    let quiet_count = 10;
    let mut lapsed = BTreeSet::new();
    let mut live = BTreeSet::new();
    let mut heartbeaters = Vec::new();
    let mut quiet_grants = Vec::new();
    for index in 0..lapsed_count + heartbeating_count + quiet_count {
        let id = agent_id(index);
        let ttl = if index < lapsed_count {
            CRASH_TTL_MS
        } else if index < lapsed_count + heartbeating_count {
            HEARTBEAT_TTL_MS
        } else {
            SESSION_TTL_MS
        };
        let session = registry
            .acquire_lease(&format!("session/{id}"), &id, ttl)
            .await
            .unwrap();
        registry
            .register_host_fenced(RegisterRequest::new(&id, process(index)), &session)
            .await
            .unwrap();
        if index < lapsed_count {
            lapsed.insert(id);
        } else {
            live.insert(id);
            if index < lapsed_count + heartbeating_count {
                heartbeaters.push(session);
            } else {
                quiet_grants.push(session);
            }
        }
    }

    // Live agents keep renewing while the lapsed ones expire and while the sweeps run.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let renewals: Vec<_> = heartbeaters
        .into_iter()
        .map(|mut grant| {
            let registry = registry.clone();
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                while !stop.load(Ordering::Acquire) {
                    grant = registry
                        .renew_lease(&grant, HEARTBEAT_TTL_MS)
                        .await
                        .expect("a live agent keeps renewing its session");
                    tokio::time::sleep(HEARTBEAT_EVERY).await;
                }
                grant
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(CRASH_TTL_MS * 3)).await;
    assert_eq!(
        registry.roster_health(policy()).await.unwrap().stale_agents,
        lapsed.iter().cloned().collect::<Vec<_>>(),
        "only the lapsed agents are stale before the sweeps"
    );

    let sweeps: Vec<_> = (0..6)
        .map(|_| {
            let registry = registry.clone();
            tokio::spawn(async move { registry.evict_stale(policy()).await.unwrap() })
        })
        .collect();
    let mut evicted = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    for sweep in sweeps {
        let outcome = sweep.await.unwrap();
        for id in outcome.evicted {
            assert!(evicted.insert(id.clone()), "{id} was evicted twice");
        }
        skipped.extend(outcome.skipped_changed);
    }
    stop.store(true, Ordering::Release);
    let mut final_grants = Vec::new();
    for renewal in renewals {
        final_grants.push(renewal.await.unwrap());
    }

    assert_eq!(evicted, lapsed, "exactly the lapsed set is evicted");
    assert!(
        skipped.is_disjoint(&live),
        "no live agent is even a skip candidate"
    );
    assert!(evicted.is_disjoint(&live), "no live agent is evicted");
    for id in &lapsed {
        let record = registry.get(id).await.unwrap().unwrap().record;
        assert_eq!(record.state, AgentState::Down, "{id}");
        assert_eq!(record.down_basis, Some(DownBasis::LeaseLapsed), "{id}");
    }
    for id in &live {
        let record = registry.get(id).await.unwrap().unwrap().record;
        assert_eq!(record.state, AgentState::Up, "{id}");
        assert_eq!(record.down_basis, None, "{id}");
    }
    let health = registry.roster_health(policy()).await.unwrap();
    assert_eq!(health.down, lapsed.len());
    assert_eq!(health.stale, 0);
    assert_eq!(health.active + health.idle, live.len());

    // A later sweep has nothing left to evict and still touches no live agent.
    let later = registry.evict_stale(policy()).await.unwrap();
    assert!(later.evicted.is_empty());
    for grant in final_grants.iter().chain(quiet_grants.iter()) {
        registry.release_lease(grant).await.unwrap();
    }
}

#[tokio::test]
async fn re_registered_agent_is_not_stale_and_skips_eviction() {
    let server = start_server().await;
    let registry = AgentRegistryV2::new(server.client.clone(), "roster-revive");
    let id = agent_id(0);
    let resource = format!("session/{id}");
    let first = registry
        .acquire_lease(&resource, &id, CRASH_TTL_MS)
        .await
        .unwrap();
    registry
        .register_host_fenced(RegisterRequest::new(&id, process(0)), &first)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(CRASH_TTL_MS * 3)).await;
    assert_eq!(
        registry.roster_health(policy()).await.unwrap().stale_agents,
        vec![id.clone()]
    );

    // The agent comes back with a newer session generation before any sweep runs.
    let second = registry
        .acquire_lease(&resource, &id, SESSION_TTL_MS)
        .await
        .unwrap();
    assert!(second.generation > first.generation);
    registry
        .register_host_fenced(RegisterRequest::new(&id, process(0)), &second)
        .await
        .unwrap();
    let eviction = registry.evict_stale(policy()).await.unwrap();
    assert!(eviction.evicted.is_empty());
    assert_eq!(eviction.health.active, 1);
    assert_eq!(
        registry.get(&id).await.unwrap().unwrap().record.state,
        AgentState::Up
    );
    registry.release_lease(&second).await.unwrap();
}

#[tokio::test]
async fn evict_stale_skips_same_holder_mid_reregistration_but_evicts_intruder_superseded() {
    let server = start_server().await;
    let registry = AgentRegistryV2::new(server.client.clone(), "roster-mid-rereg");

    // 1. Agent A lapses gen 1, acquires gen 2 as holder "a", and has NOT yet re-registered.
    let id_a = "agent-mid-rereg";
    let res_a = format!("session/{id_a}");
    let a_gen1 = registry
        .acquire_lease(&res_a, id_a, CRASH_TTL_MS)
        .await
        .unwrap();
    registry
        .register_host_fenced(RegisterRequest::new(id_a, process(1)), &a_gen1)
        .await
        .unwrap();

    // 2. Agent B lapses gen 1, and a DIFFERENT holder ("intruder") acquires gen 2 without registering.
    let id_b = "agent-superseded-by-intruder";
    let res_b = format!("session/{id_b}");
    let b_gen1 = registry
        .acquire_lease(&res_b, id_b, CRASH_TTL_MS)
        .await
        .unwrap();
    registry
        .register_host_fenced(RegisterRequest::new(id_b, process(2)), &b_gen1)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(CRASH_TTL_MS * 3)).await;

    let a_gen2 = registry
        .acquire_lease(&res_a, id_a, SESSION_TTL_MS)
        .await
        .unwrap();
    assert!(a_gen2.generation > a_gen1.generation);
    let b_intruder_gen2 = registry
        .acquire_lease(&res_b, "intruder", SESSION_TTL_MS)
        .await
        .unwrap();
    assert!(b_intruder_gen2.generation > b_gen1.generation);

    // Run evict_stale BEFORE Agent A calls register_host_fenced:
    // Agent A must be skipped (remains Up); Agent B (held by intruder) must be evicted (Down).
    let eviction = registry.evict_stale(policy()).await.unwrap();
    assert_eq!(eviction.evicted, vec![id_b.to_owned()]);
    assert_eq!(eviction.skipped_changed, vec![id_a.to_owned()]);

    let rec_a = registry.get(id_a).await.unwrap().unwrap().record;
    assert_eq!(rec_a.state, AgentState::Up);
    assert_eq!(rec_a.down_basis, None);

    let rec_b = registry.get(id_b).await.unwrap().unwrap().record;
    assert_eq!(rec_b.state, AgentState::Down);
    assert_eq!(rec_b.down_basis, Some(DownBasis::LeaseLapsed));

    // Once Agent A finishes re-registration, it stays healthy and active.
    registry
        .register_host_fenced(RegisterRequest::new(id_a, process(1)), &a_gen2)
        .await
        .unwrap();
    let after = registry.evict_stale(policy()).await.unwrap();
    assert!(after.evicted.is_empty());
    assert!(after.skipped_changed.is_empty());
    assert_eq!(after.health.active, 1);

    registry.release_lease(&a_gen2).await.unwrap();
    registry.release_lease(&b_intruder_gen2).await.unwrap();
}

#[test]
fn lease_fence_keys_round_trip_resources() {
    for resource in ["session/a", "role/coordinator", "node/host-1", "λ/✓"] {
        let key = lease_fence_key(resource).unwrap();
        assert_eq!(lease_fence_resource(&key).unwrap(), resource);
    }
    assert!(lease_fence_resource(b"agent/00").is_err());
    assert!(lease_fence_resource(b"lease_fence/0").is_err());
    assert!(lease_fence_resource(b"lease_fence/ff").is_err());
    // Only the canonical spelling written by `lease_fence_key` decodes.
    let canonical = lease_fence_key("node/host-1").unwrap();
    let upper = canonical.to_ascii_uppercase();
    assert_ne!(upper, canonical);
    assert!(lease_fence_resource(&[b"lease_fence/".as_slice(), &upper[12..]].concat()).is_err());
    assert!(lease_fence_resource(b"lease_fence/").is_err());
    assert!(lease_fence_resource(b"lease_fence/00").is_err());
}

#[test]
fn dependency_graph_has_no_embedded_sql() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in ["Cargo.toml", "Cargo.lock"] {
        let text = std::fs::read_to_string(root.join(file)).expect("read manifest");
        let lower = text.to_ascii_lowercase();
        for banned in [concat!("sq", "lite"), concat!("rusq", "lite"), "sqlx"] {
            assert!(
                !lower.contains(banned),
                "{file} references {banned}"
            );
        }
    }
}
