//! Real registry consumer encounter using the pinned public resident client.
//! Supply MEMBUS_TEST_RESIDENT and MEMBUS_CLIENT_TEST_ROOT from a source-bound build.
#![cfg(windows)]
#[path = "support/head_fault.rs"]
mod head_fault;
use membus::client::{Ack, Client, Deadline, MutationRequest, Options};
use membus_agent_registry::{
    json::{num, obj, st, J},
    native::Process,
    Registry,
};
use std::{
    fs,
    hash::{Hash, Hasher},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
        }
        self.0.wait().unwrap();
        println!("owned child {} directly stopped/waited/reaped", self.0.id());
    }
}
fn call(r: &Registry, op: u8, j: &J) -> (u16, J) {
    r.dispatch(op, j.encode().as_bytes())
}
fn d() -> Deadline {
    Deadline {
        unix_ms: membus::now_ms() + 2000,
        local: Instant::now() + Duration::from_secs(2),
    }
}
fn envelope_key(id: &str, record: &J) -> String {
    let bytes = record.encode();
    let mut digest = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut digest);
    format!(
        "revision/{}/{:020}/{:016x}",
        hex(id),
        record.get("revision").n().unwrap(),
        digest.finish()
    )
}
fn native_envelope_key(id: &str, bytes: &[u8], revision: u64) -> String {
    let mut digest = std::collections::hash_map::DefaultHasher::new();
    bytes.to_vec().hash(&mut digest);
    format!(
        "revision/{}/{revision:020}/{:016x}",
        hex(id),
        digest.finish()
    )
}
fn mutation_sizes(
    bus: &Client<membus::pipe_io::Pipe>,
    ns: &str,
    id: &str,
    bytes: &[u8],
    op: &str,
    envelope: &str,
    expected_head: u64,
) -> [usize; 2] {
    [
        (envelope.to_owned(), format!("{op}:envelope"), 0),
        (
            format!("head/{}", hex(id)),
            format!("{op}:head"),
            expected_head,
        ),
    ]
    .map(|(key, operation_id, expected)| {
        bus.validate_mutation(&MutationRequest {
            operation_id,
            namespace: ns.into(),
            key,
            value: bytes.to_vec(),
            ack: Ack::Os,
            expected: Some(expected),
        })
        .unwrap()
    })
}
fn hex(id: &str) -> String {
    id.bytes().map(|v| format!("{v:02x}")).collect()
}
fn fixture(label: &str) -> (PathBuf, String, Server) {
    let binary = std::env::var_os("MEMBUS_TEST_RESIDENT").expect("source-bound resident required");
    let base = std::env::var_os("MEMBUS_CLIENT_TEST_ROOT").expect("owned fixture root required");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = PathBuf::from(base).join(format!("{label}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let pipe = format!(r"\\.\pipe\registry-{label}-{}-{stamp}", std::process::id());
    let child = Command::new(binary)
        .arg(root.join("state"))
        .args([
            "pipe",
            &pipe,
            "--heartbeat-ms",
            "0",
            "--flush-ms",
            "0",
            "--idle-ms",
            "5000",
        ])
        .stdin(Stdio::null())
        .stdout(fs::File::create(root.join("resident.stdout")).unwrap())
        .stderr(fs::File::create(root.join("resident.stderr")).unwrap())
        .creation_flags(0x08000000)
        .spawn()
        .unwrap();
    (root, pipe, Server(child))
}
fn verifier(pipe: &str) -> Client<membus::pipe_io::Pipe> {
    Client::connect_pipe(
        std::path::Path::new(pipe),
        Options::new("registry-publication-verifier", 512 * 1024),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap()
}
fn registration(id: &str, process: &Process, contribution: &str, opid: &str, tags: &str) -> J {
    obj(vec![
        ("op", st("register")),
        ("id", st(id)),
        ("pid", num(process.pid)),
        ("creation_filetime", num(process.created)),
        ("registration_id", st(contribution)),
        ("op_id", st(opid)),
        ("deadline_ms", num(3000)),
        ("tags_bytes", st(tags)),
    ])
}

// This ignored entry is only the owned subprocess target of the native death test.
#[test]
#[ignore = "subprocess fixture, explicitly invoked by long_record_kernel_down"]
fn owned_kernel_wait_target() {
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn long_record_kernel_down_preserves_record_limit_and_fits_backend_frame() {
    let (root, pipe, server) = fixture("long-down");
    let target = Server(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "owned_kernel_wait_target",
                "--nocapture",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .unwrap(),
    );
    let process = Process::open(target.0.id(), None).unwrap();
    let id = "a".repeat(384);
    let namespace = "registry-long-down-boundary";
    let registry = Registry::new(pipe.clone(), namespace.into());
    let tags = |n| format!("{{\"payload\":\"{}\"}}", "x".repeat(n));
    let first_tags = tags(40000);
    let first = registration(&id, &process, "first", "boundary-op-0001", &first_tags);
    let (code, answer) = call(&registry, 2, &first);
    assert_eq!(code, 0, "{}", answer.encode());
    let second = registration(&id, &process, "second", "boundary-op-0002", &tags(50000));
    let (code, answer) = call(&registry, 2, &second);
    assert_eq!(code, 0, "{}", answer.encode());
    let mut bus = verifier(&pipe);
    let pre_adjust = bus
        .get(
            namespace,
            &format!("head/{}", hex(&id)),
            "before-adjust",
            d(),
        )
        .unwrap()
        .unwrap();
    let initial_bytes = answer.get("record").encode().len();
    let target_bytes = 257000;
    assert!(initial_bytes < target_bytes);
    // Current M3 retains raw tags, parsed tags and the latest request fingerprint.
    let fill = 50000 + (target_bytes - initial_bytes) / 3 - 100;
    let adjusted_tags = tags(fill);
    assert!(adjusted_tags.len() <= membus_agent_registry::MAX_TAGS);
    let mut adjusted = registration(&id, &process, "second", "boundary-op-0003", &adjusted_tags);
    adjusted.put("expected_revision", num(2));
    let (code, up) = call(&registry, 2, &adjusted);
    assert_eq!(code, 0, "{}", up.encode());
    let up_record = up.get("record");
    let up_bytes = up_record.encode().len();
    assert!((250000..=target_bytes).contains(&up_bytes));
    let up_sizes = mutation_sizes(
        &bus,
        namespace,
        &id,
        up_record.encode().as_bytes(),
        "boundary-op-0003",
        &envelope_key(&id, up_record),
        pre_adjust.version,
    );
    // A genuine record-capacity refusal must remain unchanged after the backend offer grows.
    let extra = registration(&id, &process, "third", "boundary-op-0004", &tags(64000));
    assert_eq!(call(&registry, 2, &extra).0, 7);
    let head_key = format!("head/{}", hex(&id));
    let before = bus
        .get(namespace, &head_key, "before-native-down", d())
        .unwrap()
        .unwrap();
    assert_eq!(before.bytes, up_record.encode().as_bytes());
    let up_envelope = bus
        .get(
            namespace,
            &envelope_key(&id, up_record),
            "before-native-envelope",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(up_envelope.bytes, before.bytes);
    assert_eq!(up_envelope.ack, Ack::Os);
    drop(target); // Only this owned target is killed; the live resident is never contacted.
    let until = Instant::now() + Duration::from_secs(5);
    let down = loop {
        let value = bus
            .get(namespace, &head_key, "observe-native-down", d())
            .unwrap()
            .unwrap();
        let record =
            membus_agent_registry::json::parse(std::str::from_utf8(&value.bytes).unwrap()).unwrap();
        if record.get("state").s() == "down" {
            break (value, record);
        }
        assert!(Instant::now() < until, "native down publication did not advance the committed head (up bytes={up_bytes}, complete up requests={up_sizes:?})");
        std::thread::sleep(Duration::from_millis(25));
    };
    let (value, record) = down;
    assert_eq!(value.ack, Ack::Os);
    assert_eq!(record.get("revision").n(), Some(4));
    assert!(record.get("last_op_id").s().starts_with("kernel-down:"));
    assert_eq!(record.get("registrations").a().len(), 2);
    for contribution in record.get("registrations").a() {
        assert_eq!(contribution.get("state").s(), "down");
        assert_eq!(
            contribution.get("down_basis").s(),
            "kernel_wait_exact_identity"
        );
    }
    assert_eq!(
        record.get("registrations").a()[1].get("tags_bytes").s(),
        adjusted_tags
    );
    assert_eq!(
        record.get("registrations").a()[0].get("tags_bytes").s(),
        first_tags
    );
    assert!(value.version > before.version);
    assert!(value.bytes.len() <= membus_agent_registry::MAX_FRAME - 2048);
    let native_key = native_envelope_key(&id, &value.bytes, 4);
    assert_ne!(
        native_key,
        envelope_key(&id, &record),
        "native bytes and caller String hashes are distinct for this actual record"
    );
    let down_sizes = mutation_sizes(
        &bus,
        namespace,
        &id,
        &value.bytes,
        record.get("last_op_id").s(),
        &native_key,
        before.version,
    );
    let envelope = bus
        .get(namespace, &native_key, "inspect-native-down-envelope", d())
        .unwrap()
        .unwrap();
    assert_eq!(envelope.bytes, value.bytes);
    assert_eq!(envelope.ack, Ack::Os);
    let old_overflow = up_sizes
        .into_iter()
        .chain(down_sizes)
        .any(|n| n > membus_agent_registry::MAX_FRAME);
    let measurement = format!("up_record={up_bytes}\nup_complete_requests={up_sizes:?}\ndown_record={}\ndown_complete_requests={down_sizes:?}\nold_offer={}\nactual_old_offer_overflow={old_overflow}\nrepresentation_widened_guard={}\n", value.bytes.len(), membus_agent_registry::MAX_FRAME, membus_agent_registry::MAX_FRAME - 2048);
    println!("{measurement}admitted multi-contribution history, refusal7, exact caller/native envelopes and OS committed heads observed; encoding measured by shared SDK, no necessity inferred from conservative allowance");
    fs::write(root.join("boundary.txt"), measurement).unwrap();
    drop(bus);
    drop(server);
}

fn poisoned_head_encounter(readback_available: bool) {
    let (root, pipe, server) = fixture(if readback_available {
        "head-recover"
    } else {
        "head-unavailable"
    });
    let proxy = format!("{pipe}-fault");
    let fault = head_fault::HeadFault::start(pipe.clone(), proxy.clone(), readback_available);
    let registry = Registry::new(proxy, "registry-head-fault".into());
    let process = Process::open(std::process::id(), None).unwrap();
    let tags = "{ \"opaque\": [1,2], \"fixture\": \"head-reply-association\" }";
    let request = registration(
        "head-fault",
        &process,
        "own-contribution",
        "fault-register",
        tags,
    );
    let (code, up) = call(&registry, 2, &request);
    assert_eq!(code, 0, "{}", up.encode());
    let unregister = obj(vec![
        ("op", st("unregister")),
        ("id", st("head-fault")),
        ("pid", num(process.pid)),
        ("creation_filetime", num(process.created)),
        ("registration_id", st("own-contribution")),
        ("op_id", st("fault-unregister")),
        ("expected_revision", num(1)),
        ("deadline_ms", num(3000)),
    ]);
    let (code, answer) = call(&registry, 3, &unregister);
    assert_eq!(
        code,
        if readback_available { 0 } else { 16 },
        "{}",
        answer.encode()
    );
    let seen = fault.finish();
    let mutations: Vec<_> = seen
        .iter()
        .filter(|s| s.opcode == membus::CONDITIONAL_PUT)
        .collect();
    assert_eq!(
        mutations
            .iter()
            .map(|s| s.operation_id.as_str())
            .collect::<Vec<_>>(),
        [
            "fault-register:envelope",
            "fault-register:head",
            "fault-unregister:envelope",
            "fault-unregister:head"
        ]
    );
    assert!(mutations[0].key.starts_with("revision/"));
    assert_eq!(mutations[1].key, format!("head/{}", hex("head-fault")));
    assert!(mutations[2].key.starts_with("revision/"));
    assert_eq!(mutations[3].key, mutations[1].key);
    let recovery: Vec<_> = seen
        .iter()
        .filter(|s| s.after_poison && s.opcode == membus::GET && s.key == mutations[3].key)
        .collect();
    assert!(
        !recovery.is_empty(),
        "actual post-poison head readback must occur"
    );
    for read in &recovery {
        assert_ne!(read.connection, mutations[3].connection);
        let fresh: Vec<_> = seen
            .iter()
            .filter(|s| s.connection == read.connection)
            .collect();
        assert_eq!(
            fresh.iter().map(|s| s.opcode).collect::<Vec<_>>(),
            [membus::HELLO, membus::GET]
        );
        assert_eq!(fresh[1].key, mutations[3].key);
    }
    let mut bus = verifier(&pipe);
    let value = bus
        .get(
            "registry-head-fault",
            &mutations[3].key,
            "independent-fault-head",
            d(),
        )
        .unwrap()
        .unwrap();
    let record =
        membus_agent_registry::json::parse(std::str::from_utf8(&value.bytes).unwrap()).unwrap();
    assert_eq!(record.get("revision").n(), Some(2));
    assert_eq!(record.get("state").s(), "down");
    assert_eq!(record.get("last_op_id").s(), "fault-unregister");
    assert_eq!(
        record.get("registrations").a()[0].get("tags_bytes").s(),
        tags
    );
    assert_eq!(
        record.get("registrations").a()[0].get("down_basis").s(),
        "caller_reported"
    );
    assert_eq!(value.ack, Ack::Os);
    if readback_available {
        assert_eq!(answer.get("achieved_ack").s(), "os");
        assert_eq!(value.bytes, answer.get("record").encode().as_bytes());
    }
    let envelope = bus
        .get(
            "registry-head-fault",
            &mutations[2].key,
            "independent-fault-envelope",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(envelope.bytes, value.bytes);
    let reload = Registry::new(pipe.clone(), "registry-head-fault".into());
    let get = obj(vec![
        ("op", st("get")),
        ("id", st("head-fault")),
        ("deadline_ms", num(3000)),
    ]);
    let (reload_code, reloaded) = call(&reload, 5, &get);
    assert_eq!(reload_code, 0);
    assert_eq!(reloaded.get("record"), &record);
    fs::write(
        root.join("head-exchange.txt"),
        format!("readback_available={readback_available}\nregistry_code={code}\n{seen:#?}\n"),
    )
    .unwrap();
    println!("head association corrupted AFTER resident committed reply; fresh connection HELLO/GET only; exact four backend mutation IDs; readback_available={readback_available}, registry_code={code}; independent down head/envelope/reload observed");
    drop(bus);
    drop(server);
}
#[test]
fn poisoned_head_recovers_exact_committed_bytes_on_fresh_get_only() {
    poisoned_head_encounter(true);
}
#[test]
fn poisoned_head_unavailable_readback_preserves_uncertainty_without_resend() {
    poisoned_head_encounter(false);
}
#[test]
fn registry_publication_reload_and_unregister_use_shared_os_cas() {
    let binary = std::env::var_os("MEMBUS_TEST_RESIDENT")
        .expect("explicit source-bound MEMBUS_TEST_RESIDENT fixture binary required");
    let base =
        std::env::var_os("MEMBUS_CLIENT_TEST_ROOT").expect("explicit owned fixture root required");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = PathBuf::from(base).join(format!("registry-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let pipe = format!(
        r"\\.\pipe\registry-shared-client-owned-{}-{stamp}",
        std::process::id()
    );
    let child = Command::new(binary)
        .arg(root.join("state"))
        .arg("pipe")
        .arg(&pipe)
        .args([
            "--heartbeat-ms",
            "0",
            "--flush-ms",
            "0",
            "--idle-ms",
            "5000",
        ])
        .stdin(Stdio::null())
        .stdout(fs::File::create(root.join("resident.stdout")).unwrap())
        .stderr(fs::File::create(root.join("resident.stderr")).unwrap())
        .creation_flags(0x08000000)
        .spawn()
        .unwrap();
    let server = Server(child);
    let mut bus = Client::connect_pipe(
        std::path::Path::new(&pipe),
        Options::new("registry-encounter-verifier", 256 * 1024),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(bus.negotiated().refusals.len(), 19);
    let namespace = "registry-shared-client-owned";
    // Direct Registry construction avoids the production daemon's global singleton.
    // Only this test process is registered/watched; the fixture process owns all threads.
    let registry = Registry::new(pipe.clone(), namespace.into());
    let process = Process::open(std::process::id(), None).unwrap();
    let tags = "{ \"purpose\" : \"owned shared client encounter\", \"opaque\": [1,2] }";
    let register = obj(vec![
        ("op", st("register")),
        ("id", st("owned-cutover")),
        ("pid", num(process.pid)),
        ("creation_filetime", num(process.created)),
        ("registration_id", st("owned-registration")),
        ("op_id", st("owned-register")),
        ("deadline_ms", num(2000)),
        ("tags_bytes", st(tags)),
        ("codec_id", st("owned-fixture/v1")),
    ]);
    let (code, answer) = call(&registry, 2, &register);
    assert_eq!(code, 0, "{}", answer.encode());
    assert_eq!(answer.get("achieved_ack").s(), "os");
    assert_eq!(answer.get("revision").n(), Some(1));
    let (code, duplicate) = call(&registry, 2, &register);
    assert_eq!(code, 0);
    assert_eq!(duplicate, answer);
    let mut wrong = register.clone();
    wrong.put("tags_bytes", st("{}"));
    assert_eq!(call(&registry, 2, &wrong).0, 14);
    let get = obj(vec![
        ("op", st("get")),
        ("id", st("owned-cutover")),
        ("deadline_ms", num(2000)),
    ]);
    let (code, current) = call(&registry, 5, &get);
    assert_eq!(code, 0);
    assert_eq!(
        current.get("record").get("registrations").a()[0]
            .get("tags_bytes")
            .s(),
        tags
    );
    let head_key = format!(
        "head/{}",
        b"owned-cutover"
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>()
    );
    let head = bus
        .get(namespace, &head_key, "inspect-publication", d())
        .unwrap()
        .unwrap();
    assert_eq!(head.ack, Ack::Os);
    let stored =
        membus_agent_registry::json::parse(std::str::from_utf8(&head.bytes).unwrap()).unwrap();
    assert_eq!(stored.get("last_op_id").s(), "owned-register");
    assert_eq!(stored.get("revision").n(), Some(1));
    let envelope = bus
        .get(
            namespace,
            &envelope_key("owned-cutover", &stored),
            "inspect-envelope",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(envelope.ack, Ack::Os);
    assert_eq!(envelope.bytes, head.bytes);
    // A new registry instance must actually point-read the persisted head via shared GET.
    let reload = Registry::new(pipe.clone(), namespace.into());
    let (code, loaded) = call(&reload, 5, &get);
    assert_eq!(code, 0);
    assert_eq!(
        loaded.get("record").get("registrations").a()[0]
            .get("tags_bytes")
            .s(),
        tags
    );
    let unregister = obj(vec![
        ("op", st("unregister")),
        ("id", st("owned-cutover")),
        ("pid", num(process.pid)),
        ("creation_filetime", num(process.created)),
        ("registration_id", st("owned-registration")),
        ("op_id", st("owned-unregister")),
        ("deadline_ms", num(2000)),
        ("expected_revision", num(1)),
    ]);
    let (code, ended) = call(&registry, 3, &unregister);
    assert_eq!(code, 0, "{}", ended.encode());
    assert_eq!(ended.get("revision").n(), Some(2));
    assert_eq!(ended.get("achieved_ack").s(), "os");
    assert_eq!(ended.get("record").get("state").s(), "down");
    assert!(!process.ended().unwrap());
    let persisted = bus
        .get(namespace, &head_key, "inspect-unregister", d())
        .unwrap()
        .unwrap();
    assert_eq!(persisted.ack, Ack::Os);
    assert_ne!(persisted.version, head.version);
    assert_eq!(persisted.bytes, ended.get("record").encode().as_bytes());
    let persisted_down =
        membus_agent_registry::json::parse(std::str::from_utf8(&persisted.bytes).unwrap()).unwrap();
    assert_eq!(persisted_down.get("revision").n(), Some(2));
    assert_eq!(persisted_down.get("state").s(), "down");
    assert_eq!(
        persisted_down.get("registrations").a()[0]
            .get("down_basis")
            .s(),
        "caller_reported"
    );
    assert_eq!(
        persisted_down.get("registrations").a()[0]
            .get("tags_bytes")
            .s(),
        tags
    );
    let down_envelope = bus
        .get(
            namespace,
            &envelope_key("owned-cutover", &persisted_down),
            "inspect-down-envelope",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(down_envelope.bytes, persisted.bytes);
    let down_reload = Registry::new(pipe.clone(), namespace.into());
    let (code, loaded_down) = call(&down_reload, 5, &get);
    assert_eq!(code, 0);
    assert_eq!(loaded_down.get("record"), &persisted_down);
    let mut stale = unregister.clone();
    stale.put("op_id", st("different-stale-operation"));
    assert_eq!(call(&registry, 3, &stale).0, 12);
    drop(bus);
    drop(server);
    fs::write(root.join("custody.txt"),"one NoWindow resident child directly stopped/waited/reaped; test process owns registry watcher threads under enclosing finite Job; no global registry singleton or live endpoint used\n").unwrap();
    println!("real Registry source consumer: public-client OS envelope/head CAS, stable ID, opaque tags, duplicate/mismatch, reload GET, unregister identity and stale revision passed");
}
