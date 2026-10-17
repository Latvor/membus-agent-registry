//! Real registry consumer encounter using the pinned public resident client.
//! Supply MEMBUS_TEST_RESIDENT and MEMBUS_CLIENT_TEST_ROOT from a source-bound build.
#![cfg(windows)]
use membus::client::{Ack, Client, Deadline, Options};
use membus_agent_registry::{
    json::{num, obj, st, J},
    native::Process,
    Registry,
};
use std::{
    fs,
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
        println!(
            "owned resident {} directly stopped/waited/reaped",
            self.0.id()
        );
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
    let mut stale = unregister.clone();
    stale.put("op_id", st("different-stale-operation"));
    assert_eq!(call(&registry, 3, &stale).0, 12);
    drop(bus);
    drop(server);
    fs::write(root.join("custody.txt"),"one NoWindow resident child directly stopped/waited/reaped; test process owns registry watcher threads under enclosing finite Job; no global registry singleton or live endpoint used\n").unwrap();
    println!("real Registry source consumer: public-client OS envelope/head CAS, stable ID, opaque tags, duplicate/mismatch, reload GET, unregister identity and stale revision passed");
}
