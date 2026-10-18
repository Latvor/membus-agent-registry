//! Owned physical M3 receiving. The resident path and private root are explicit.
#![cfg(windows)]
use membus::client::{Ack, Client, Deadline, MutationRequest, Options};
use membus_agent_registry::{
    json::{num, obj, st, J},
    native::Process,
    Registry,
};
use std::{
    fs,
    io::Read,
    os::windows::{io::FromRawHandle, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
        }
        self.0.wait().unwrap();
        println!("owned pid={} stopped/waited", self.0.id());
    }
}
fn d() -> Deadline {
    Deadline {
        unix_ms: membus::now_ms() + 5000,
        local: Instant::now() + Duration::from_secs(5),
    }
}
fn call(r: &Registry, op: u8, j: J) -> (u16, J) {
    r.dispatch(op, j.encode().as_bytes())
}
fn request(op: &str) -> J {
    obj(vec![("op", st(op)), ("deadline_ms", num(5000))])
}
fn okay(r: &Registry, op: u8, j: J) -> J {
    let (code, v) = call(r, op, j);
    assert_eq!(code, 0, "{}", v.encode());
    v
}
fn register(r: &Registry, id: &str, p: &Process) -> J {
    let mut q = request("register");
    for (k, v) in [
        ("id", st(id)),
        ("pid", num(p.pid)),
        ("creation_filetime", num(p.created)),
        ("registration_id", st("host")),
        ("op_id", st(format!("register-{id}"))),
        ("tags_bytes", st("{\"opaque\": [1, 2], \"number\":1.00e2}")),
    ] {
        q.put(k, v);
    }
    okay(r, 2, q)
}
fn put(c: &mut Client<membus::pipe_io::Pipe>, ns: &str, key: &str, bytes: Vec<u8>) {
    let mut a = c
        .prepare(MutationRequest {
            operation_id: format!("seed-{key}"),
            namespace: ns.into(),
            key: key.into(),
            value: bytes,
            ack: Ack::Os,
            expected: Some(0),
        })
        .unwrap();
    c.mutate(&mut a, d()).unwrap();
}
#[test]
#[ignore]
fn m3_native_child() {
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn actual_restart_shared_watchers_pinned_counts_and_incomplete_heads() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = PathBuf::from(
        std::env::var_os("MEMBUS_CLIENT_TEST_ROOT").expect("explicit owned fixture root"),
    )
    .join(format!("m3-{stamp}"));
    fs::create_dir_all(&root).unwrap();
    let pipe = format!(r"\\.\pipe\registry-m3-owned-{stamp}");
    let server = Owned(
        Command::new(
            std::env::var_os("MEMBUS_TEST_RESIDENT").expect("explicit source-bound resident"),
        )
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
        .unwrap(),
    );
    let mut bus = Client::connect_pipe(
        std::path::Path::new(&pipe),
        Options::new("m3-receiving", membus::MAX_FRAME),
        d().local,
    )
    .unwrap();
    let ns = "registry-m3-owned";
    let me = Process::open(std::process::id(), None).unwrap();
    let r = Registry::new(pipe.clone(), ns.into());
    register(&r, "A", &me);
    register(&r, "B", &me);
    let health = okay(&r, 6, request("health"));
    assert_eq!(health.get("watcher_handles").n(), Some(1));
    let child = Owned(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "m3_native_child"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .unwrap(),
    );
    let child_identity = Process::open(child.0.id(), None).unwrap();
    register(&r, "dead-after-restart", &child_identity);
    drop(r);
    drop(child_identity);
    drop(child);
    let r = Registry::new(pipe.clone(), ns.into());
    let mut q = request("by_process");
    q.put("pid", num(me.pid));
    q.put("creation_filetime", num(me.created));
    q.put("limit", num(1));
    let first = okay(&r, 7, q.clone());
    assert_eq!(first.get("registered").n(), Some(2));
    assert_eq!(first.get("records").a()[0].get("id").s(), "A");
    assert!(!first.get("cursor").is_null());
    assert_eq!(
        okay(&r, 6, request("health")).get("watcher_handles").n(),
        Some(1)
    );
    register(&r, "C", &me);
    q.put("cursor", first.get("cursor").clone());
    let second = okay(&r, 7, q);
    assert_eq!(second.get("snapshot"), first.get("snapshot"));
    assert_eq!(second.get("records").a()[0].get("id").s(), "B");
    assert_eq!(second.get("registered").n(), Some(2));
    let mut exact = request("counts");
    exact.put("tag_key", st("opaque"));
    exact.put("tag_value_bytes", st("[1, 2]"));
    assert_eq!(okay(&r, 9, exact.clone()).get("up").n(), Some(3));
    exact.put("tag_value_bytes", st("[1,2]"));
    assert_eq!(okay(&r, 9, exact).get("registered").n(), Some(0));
    let health = okay(&r, 6, request("health"));
    assert_eq!(health.get("watcher_handles").n(), Some(1));
    let mut get = request("get");
    get.put("id", st("dead-after-restart"));
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let answer = okay(&r, 5, get.clone());
        if answer.get("record").get("state").s() == "down" {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    // A complete lookup cannot silently omit a malformed committed head.
    put(&mut bus, ns, "head/626164", b"{}".to_vec());
    assert_eq!(call(&r, 8, request("list")).0, 1004);
    let health = okay(&r, 6, request("health"));
    assert_eq!(health.get("records").n(), Some(4));
    assert_eq!(health.get("restart_reconciliation").s(), "incomplete");
    // Failed reconstruction preserved the previous cache and exact watcher.
    let mut get = request("get");
    get.put("id", st("A"));
    assert_eq!(
        okay(&r, 5, get)
            .get("record")
            .get("process")
            .get("creation_filetime")
            .n(),
        Some(me.created)
    );
    assert_eq!(
        okay(&r, 6, request("health")).get("watcher_handles").n(),
        Some(1)
    );
    drop(r);
    drop(bus);
    drop(server);
}

#[test]
fn actual_committed_wake_and_subscribe_snapshot_order() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = PathBuf::from(std::env::var_os("MEMBUS_CLIENT_TEST_ROOT").unwrap())
        .join(format!("wake-{stamp}"));
    fs::create_dir_all(&root).unwrap();
    let pipe = format!(r"\\.\pipe\registry-m3-wake-owned-{stamp}");
    let server = Owned(
        Command::new(std::env::var_os("MEMBUS_TEST_RESIDENT").unwrap())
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
            .unwrap(),
    );
    // Wait through the public SDK's bounded connect before starting registry work.
    let _ = Client::connect_pipe(
        std::path::Path::new(&pipe),
        Options::new("wake-ready", 65536),
        d().local,
    )
    .unwrap();
    let endpoint = format!(r"\\.\pipe\registry-m3-wake-sink-{stamp}");
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            n: *const u16,
            a: u32,
            m: u32,
            i: u32,
            o: u32,
            b: u32,
            t: u32,
            s: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
    }
    let name: Vec<u16> = endpoint.encode_utf16().chain(Some(0)).collect();
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            1 | 0x40000000,
            0,
            1,
            65536,
            65536,
            1000,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(handle as isize, -1);
    let mut sink = membus::pipe_io::Pipe::new(unsafe { fs::File::from_raw_handle(handle) }, 2000);
    let r = Registry::new(pipe.clone(), "registry-m3-wake".into());
    let mut q = request("subscribe");
    q.put("endpoint", st(&endpoint));
    let subscribed = okay(&r, 10, q);
    assert!(subscribed.get("snapshot_required").b());
    assert_eq!(subscribed.get("snapshot").get("registered").n(), Some(0));
    let me = Process::open(std::process::id(), None).unwrap();
    register(&r, "wake", &me);
    sink.connect().unwrap();
    let mut size = [0; 4];
    sink.read_exact(&mut size).unwrap();
    let size = u32::from_le_bytes(size) as usize;
    assert!(size <= 256 * 1024);
    let mut body = vec![0; size];
    sink.read_exact(&mut body).unwrap();
    let hint = membus::client::Change::decode(&body).unwrap();
    assert_eq!(hint.key, "head/77616b65");
    assert_eq!(hint.namespace, "registry-m3-wake");
    assert_eq!(hint.ack, Ack::Os);
    assert!(hint.value.is_none());
    let mut q = request("get");
    q.put("id", st("wake"));
    let current = okay(&r, 5, q);
    assert_eq!(current.get("record").get("revision").n(), Some(1));
    let mut q = request("unsubscribe");
    q.put("subscription", subscribed.get("subscription").clone());
    okay(&r, 11, q);
    drop(sink);
    drop(r);
    drop(server);
}
