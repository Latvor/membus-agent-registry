//! Bounded owned release/caller encounter. See docs/OPERATING-RECEIVING.md.
#![cfg(windows)]
#[path = "../src/pipe_io.rs"]
mod pipe_io;
use membus::client::{Change, Client as StoreClient, Deadline, Options};
use membus_agent_registry::{
    client::Client,
    json::{num, obj, st, J},
    native::Process,
};
use std::{
    fs,
    io::Read,
    os::windows::{io::FromRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct Owned(Child, bool);
impl Owned {
    fn stop(&mut self) {
        if self.1 {
            return;
        }
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
        }
        let status = self.0.wait().unwrap();
        self.1 = true;
        println!("owned child {} directly waited: {status}", self.0.id());
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        self.stop();
    }
}
fn start(program: &Path, args: &[String], root: &Path, label: &str) -> Owned {
    Owned(
        Command::new(program)
            .args(args)
            .creation_flags(0x08000000)
            .stdin(Stdio::null())
            .stdout(fs::File::create(root.join(format!("{label}.stdout"))).unwrap())
            .stderr(fs::File::create(root.join(format!("{label}.stderr"))).unwrap())
            .spawn()
            .unwrap(),
        false,
    )
}
fn req(op: &str) -> J {
    obj(vec![("op", st(op))])
}
fn get(c: &mut Client, id: &str) -> J {
    let mut q = req("get");
    q.put("id", st(id));
    c.exchange(5, &q).unwrap()
}
fn register(c: &mut Client, id: &str, p: &Process, rev: Option<u64>, tags: &str) -> J {
    let mut q = obj(vec![
        ("op", st("register")),
        ("id", st(id)),
        ("pid", num(p.pid)),
        ("creation_filetime", num(p.created)),
        ("registration_id", st("owned-caller")),
        ("tags_bytes", st(tags)),
        ("op_id", st(format!("enroll-{id}-{}", rev.unwrap_or(0)))),
    ]);
    if let Some(rev) = rev {
        q.put("expected_revision", num(rev));
    }
    c.exchange(2, &q).unwrap()
}
fn listener(endpoint: &str) -> pipe_io::Pipe {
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
    let n: Vec<_> = endpoint.encode_utf16().chain(Some(0)).collect();
    let h = unsafe {
        CreateNamedPipeW(
            n.as_ptr(),
            1 | 0x40000000,
            0,
            1,
            65536,
            65536,
            1000,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(h as isize, -1);
    pipe_io::Pipe::new(unsafe { fs::File::from_raw_handle(h) }, 5000)
}
fn receive(sink: &mut pipe_io::Pipe) -> Change {
    let mut n = [0; 4];
    sink.read_exact(&mut n).unwrap();
    let n = u32::from_le_bytes(n) as usize;
    assert!(n <= 65536);
    let mut body = vec![0; n];
    sink.read_exact(&mut body).unwrap();
    Change::decode(&body).unwrap()
}
fn deadline() -> Deadline {
    Deadline {
        unix_ms: membus::now_ms() + 5000,
        local: Instant::now() + Duration::from_secs(5),
    }
}
fn store_client(pipe: &str) -> StoreClient<membus::pipe_io::Pipe> {
    let mut options = Options::new("registry-owned-release-caller", 512 * 1024);
    options.scans = true;
    options.subscriptions = true;
    let store = StoreClient::connect_pipe(Path::new(pipe), options, deadline().local).unwrap();
    assert!(store.negotiated().scans);
    assert!(store.negotiated().subscriptions);
    store
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|v| v == "--child") {
        // A real bounded workload starts without any enrollment dependency.
        fs::write(Path::new(&args[2]), b"work began before enrollment\n").unwrap();
        std::thread::sleep(Duration::from_secs(300));
        return;
    }
    assert!(
        (4..=5).contains(&args.len()),
        "RESIDENT_EXE REGISTRY_EXE NEW_OWNED_DIRECTORY [STATUS_DELAY_MS]"
    );
    let status_delay: u64 = args
        .get(4)
        .map(|v| v.to_str().unwrap().parse().unwrap())
        .unwrap_or(0);
    assert!(status_delay <= 30000);
    let resident = PathBuf::from(&args[1]);
    let registry = PathBuf::from(&args[2]);
    let root = PathBuf::from(&args[3]);
    fs::create_dir(&root).expect("owned directory must be fresh");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let store_pipe = format!(
        r"\\.\pipe\registry-release-store-{}-{stamp}",
        std::process::id()
    );
    let registry_pipe = format!(
        r"\\.\pipe\registry-release-caller-{}-{stamp}",
        std::process::id()
    );
    let ns = format!("registry-release-{stamp}");
    let _server = start(
        &resident,
        &[
            root.join("state").display().to_string(),
            "pipe".into(),
            store_pipe.clone(),
            "--heartbeat-ms".into(),
            "0".into(),
            "--flush-ms".into(),
            "0".into(),
            "--idle-ms".into(),
            "5000".into(),
        ],
        &root,
        "store",
    );
    let store = store_client(&store_pipe);
    println!(
        "SDK negotiated epoch={} frame={} scans={} subscriptions={}",
        store.negotiated().epoch,
        store.negotiated().max_frame,
        store.negotiated().scans,
        store.negotiated().subscriptions
    );
    drop(store);
    let service_args = vec![
        "serve".into(),
        "pipe".into(),
        registry_pipe.clone(),
        "--membus-pipe".into(),
        store_pipe.clone(),
        ns.clone(),
    ];
    let mut daemon = start(&registry, &service_args, &root, "registry1");
    let mut c = Client::connect(&registry_pipe, 5000).unwrap();
    let before = c.exchange(9, &req("counts")).unwrap();
    assert_eq!(before.get("registered").n(), Some(0));
    let marker = root.join("ungated-work.txt");
    let mut worker = start(
        &std::env::current_exe().unwrap(),
        &["--child".into(), marker.display().to_string()],
        &root,
        "worker",
    );
    let until = Instant::now() + Duration::from_secs(5);
    while !marker.exists() {
        assert!(Instant::now() < until, "work did not start independently");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        c.exchange(9, &req("counts")).unwrap().get("registered").n(),
        Some(0)
    );
    println!(
        "real owned workload active before enrollment, with diagnostic infrastructure available"
    );
    let identity = Process::open(worker.0.id(), None).unwrap();
    let first = register(&mut c, "caller-A", &identity, None, "{\"opaque\":[1, 2]}");
    assert_eq!(first.get("record").get("state").s(), "up");
    assert_eq!(
        first
            .get("record")
            .get("process")
            .get("creation_filetime")
            .n(),
        Some(identity.created)
    );
    register(&mut c, "caller-B", &identity, None, "{\"opaque\":[1, 2]}");
    assert_eq!(
        c.exchange(6, &req("health"))
            .unwrap()
            .get("watcher_handles")
            .n(),
        Some(1)
    );
    let mut q = req("by_process");
    q.put("pid", num(identity.pid));
    q.put("creation_filetime", num(identity.created));
    q.put("limit", num(1));
    let page1 = c.exchange(7, &q).unwrap();
    q.put("cursor", page1.get("cursor").clone());
    let page2 = c.exchange(7, &q).unwrap();
    assert_eq!(page1.get("snapshot"), page2.get("snapshot"));
    assert_eq!(page1.get("records").a()[0].get("id").s(), "caller-A");
    assert_eq!(page2.get("records").a()[0].get("id").s(), "caller-B");
    q = req("counts");
    q.put("tag_key", st("opaque"));
    q.put("tag_value_bytes", st("[1,2]"));
    assert_eq!(c.exchange(9, &q).unwrap().get("registered").n(), Some(0));
    q.put("tag_value_bytes", st("[1, 2]"));
    assert_eq!(c.exchange(9, &q).unwrap().get("up").n(), Some(2));
    let endpoint = format!(r"\\.\pipe\registry-release-wake-{stamp}");
    let mut sink = listener(&endpoint);
    let sub = c.subscribe(&endpoint).unwrap();
    assert_eq!(sub.get("snapshot").get("registered").n(), Some(2));
    register(&mut c, "caller-A", &identity, Some(1), "{\"opaque\":[2]}");
    sink.connect().unwrap();
    let old = receive(&mut sink);
    register(&mut c, "caller-A", &identity, Some(2), "{\"opaque\":[3]}");
    let new = receive(&mut sink);
    for hint in [&new, &old, &new] {
        let answer = c.reconcile_hint(&sub, hint).unwrap();
        assert_eq!(answer.get("record").get("revision").n(), Some(3));
        assert_eq!(
            answer.get("record").get("registrations").a()[0]
                .get("tags_bytes")
                .s(),
            "{\"opaque\":[3]}"
        );
    }
    let mut foreign = new.clone();
    foreign.subscription[0] ^= 1;
    assert!(
        c.reconcile_hint(&sub, &foreign).is_err(),
        "foreign hints cannot become facts"
    );
    println!("actual committed wakes reconciled; delayed/duplicated hints read current head; foreign binding refused");
    let epoch = get(&mut c, "caller-A").get("epoch").clone();
    drop(c);
    daemon.stop();
    daemon = start(&registry, &service_args, &root, "registry2");
    let mut c = Client::connect(&registry_pipe, 5000).unwrap();
    assert_eq!(
        c.exchange(9, &req("counts")).unwrap().get("registered").n(),
        Some(2)
    );
    assert_ne!(get(&mut c, "caller-A").get("epoch"), &epoch);
    assert!(
        c.reconcile_hint(&sub, &new).is_err(),
        "old daemon subscription must reconnect"
    );
    assert_eq!(
        c.exchange(6, &req("health"))
            .unwrap()
            .get("watcher_handles")
            .n(),
        Some(1)
    );
    worker.stop();
    let until = Instant::now() + Duration::from_secs(8);
    loop {
        let a = get(&mut c, "caller-A");
        let b = get(&mut c, "caller-B");
        if a.get("record").get("state").s() == "down" && b.get("record").get("state").s() == "down"
        {
            break;
        }
        assert!(
            Instant::now() < until,
            "owned native death was not reconstructed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let counts = c.exchange(9, &req("counts")).unwrap();
    println!("post-death counts: {}", counts.encode());
    assert_eq!(counts.get("registered").n(), Some(2));
    assert_eq!(counts.get("up").n(), Some(0));
    assert_eq!(counts.get("unknown").n(), Some(0));
    assert_eq!(
        c.exchange(6, &req("health"))
            .unwrap()
            .get("watcher_handles")
            .n(),
        Some(0)
    );
    let mut token = [0; 16];
    for (i, b) in token.iter_mut().enumerate() {
        *b = u8::from_str_radix(&sub.get("subscription").s()[i * 2..i * 2 + 2], 16).unwrap();
    }
    // A retained old daemon token is not assumed canceled merely by restart.
    std::thread::sleep(Duration::from_millis(status_delay));
    let mut store = store_client(&store_pipe);
    println!("fresh status connection opened after {status_delay}ms optional qualification delay");
    let status = store
        .subscription_status(&ns, &token, "retained-old-token", deadline())
        .unwrap();
    println!(
        "old daemon backend token active={} (not cleanup acceptance)",
        status.active
    );
    let mut cancel = req("unsubscribe");
    cancel.put("subscription", sub.get("subscription").clone());
    let result = c.exchange(11, &cancel);
    println!("new daemon cancellation of old token: {result:?}");
    daemon.stop();
    println!("PASS bounded release/caller encounter: 2 registered heads, 1 exact shared native watcher, A pre-death revision3 followed by native-death publication, pinned lookup, raw tags, committed wakes and actual daemon restart; no production namespace or default change");
}
