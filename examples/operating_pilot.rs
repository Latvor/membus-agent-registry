//! Explicit read-only Store receiving and bounded diagnostic process enrollment.
#![cfg(windows)]
#[path = "../src/pipe_io.rs"]
mod pipe_io;
use membus::client::{Change, Client as StoreClient, Deadline, Options};
use membus_agent_registry::{
    client::Client,
    json::{arr, num, obj, parse, st, J},
    native::Process,
};
use std::{
    fs,
    io::Read,
    os::windows::{io::FromRawHandle, process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct Owned(Child, bool);
impl Owned {
    fn start(program: &Path, args: &[String], root: &Path, name: &str) -> Self {
        Self(
            Command::new(program)
                .args(args)
                .creation_flags(0x08000000)
                .stdin(Stdio::null())
                .stdout(fs::File::create(root.join(format!("{name}.stdout"))).unwrap())
                .stderr(fs::File::create(root.join(format!("{name}.stderr"))).unwrap())
                .spawn()
                .unwrap(),
            false,
        )
    }
    fn stop(&mut self) {
        if self.1 {
            return;
        }
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
        }
        let status = self.0.wait().unwrap();
        self.1 = true;
        println!("owned service {} directly waited: {status}", self.0.id());
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        self.stop();
    }
}
fn deadline() -> Deadline {
    Deadline {
        unix_ms: membus::now_ms() + 5000,
        local: Instant::now() + Duration::from_secs(5),
    }
}
fn connect_store(pipe: &str) -> StoreClient<membus::pipe_io::Pipe> {
    assert!(
        pipe.starts_with(r"\\.\pipe\") && pipe.len() > r"\\.\pipe\".len(),
        "explicit Windows named-pipe endpoint required before SDK entry"
    );
    let mut options = Options::new("registry-diagnostic-receiver", 512 * 1024);
    options.scans = true;
    options.subscriptions = true;
    let client = StoreClient::connect_pipe(Path::new(pipe), options, deadline().local).unwrap();
    assert!(client.negotiated().scans);
    assert!(client.negotiated().subscriptions);
    client
}
fn negotiated(client: &StoreClient<membus::pipe_io::Pipe>) -> J {
    let n = client.negotiated();
    obj(vec![
        ("epoch", num(n.epoch)),
        ("max_frame", num(n.max_frame)),
        ("max_value", num(n.max_value)),
        ("max_batch", num(n.max_batch)),
        ("retry_window_ms", num(n.retry_window_ms)),
        ("scans", J::Bool(n.scans)),
        ("subscriptions", J::Bool(n.subscriptions)),
    ])
}
fn request(op: &str) -> J {
    obj(vec![("op", st(op))])
}
fn get(c: &mut Client, id: &str) -> J {
    let mut q = request("get");
    q.put("id", st(id));
    c.exchange(5, &q).unwrap()
}
fn write_json(root: &Path, name: &str, value: &J) {
    fs::write(root.join(name), value.encode()).unwrap();
}
fn stamp() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}
fn listen(endpoint: &str) -> pipe_io::Pipe {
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
    let name: Vec<_> = endpoint.encode_utf16().chain(Some(0)).collect();
    let h = unsafe {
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
    assert_ne!(h as isize, -1);
    pipe_io::Pipe::new(unsafe { fs::File::from_raw_handle(h) }, 5000)
}
fn receive(sink: &mut pipe_io::Pipe) -> Change {
    // Change::decode's public contract takes the body after this bounded length.
    let mut length = [0; 4];
    sink.read_exact(&mut length).unwrap();
    let length = u32::from_le_bytes(length) as usize;
    assert!(length <= 65536);
    let mut body = vec![0; length];
    sink.read_exact(&mut body).unwrap();
    Change::decode(&body).unwrap()
}
fn cancel(c: &mut Client, pipe: &str, ns: &str, subscription: &J) -> J {
    let text = subscription.get("subscription").s();
    let mut token = [0; 16];
    for (i, b) in token.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    let mut store = connect_store(pipe); // New read connection, not a mutation retry.
    let before = store
        .subscription_status(ns, &token, "before-retained-cancel", deadline())
        .unwrap();
    let mut q = request("unsubscribe");
    q.put("subscription", st(text));
    c.exchange(11, &q).unwrap();
    let after = store
        .subscription_status(ns, &token, "after-retained-cancel", deadline())
        .unwrap();
    assert!(
        !after.active,
        "retained known token still active after acknowledged cancellation"
    );
    obj(vec![
        ("before_active", J::Bool(before.active)),
        ("after_active", J::Bool(after.active)),
    ])
}
fn readonly(pipe: &str, root: &Path) {
    fs::create_dir(root).expect("fresh owned report directory required");
    let mut store = connect_store(pipe);
    // Fresh caller-owned name, never a production namespace or a write target.
    let ns = format!("registry-readonly-{}-{}", std::process::id(), stamp());
    let snapshot = store
        .snapshot_open(&ns, "readonly-capture", deadline())
        .unwrap();
    let page = store.scan_prefix(
        &ns,
        "head/",
        &snapshot,
        &[],
        1,
        4096,
        "readonly-page",
        deadline(),
    );
    // Release the exact snapshot even when paging returned a refusal.
    let release = store.snapshot_release(&ns, &snapshot, "readonly-release", deadline());
    let page = page.unwrap();
    release.unwrap();
    assert!(page.done);
    assert!(page.items.is_empty());
    let lookup = store
        .get(&ns, "head/not-enrolled", "readonly-point", deadline())
        .unwrap();
    assert!(lookup.is_none());
    let report = obj(vec![("endpoint", st(pipe)), ("namespace", st(ns)),
        ("negotiated", negotiated(&store)), ("snapshot_items", num(page.items.len())),
        ("snapshot_released", J::Bool(true)), ("lookup_absent", J::Bool(true)),
        ("mutations_sent", num(0)), ("subscriptions_created", num(0)),
        ("scope", st("actual existing endpoint; empty caller-owned namespace only; no production data or capacity conclusion"))]);
    write_json(root, "READONLY_RESULT.json", &report);
    println!("{}", report.encode());
}
fn pilot(resident: &Path, registry: &Path, identities: &Path, root: &Path, watch_seconds: u64) {
    assert!((1..=300).contains(&watch_seconds));
    let input = parse(&fs::read_to_string(identities).unwrap()).unwrap();
    assert!(
        !input.a().is_empty() && input.a().len() <= 5,
        "explicit bounded identity input, at most five"
    );
    fs::create_dir(root).expect("fresh owned pilot directory required");
    let nonce = stamp();
    let store_pipe = format!(r"\\.\pipe\registry-diagnostic-store-{nonce}");
    let endpoint = format!(r"\\.\pipe\registry-diagnostic-service-{nonce}");
    let ns = format!("registry-diagnostic-{nonce}");
    let mut server = Owned::start(
        resident,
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
            "--state-limit-bytes".into(),
            "134217728".into(),
            "--maintenance-reserve-bytes".into(),
            "16777216".into(),
        ],
        root,
        "store",
    );
    let store = connect_store(&store_pipe);
    let capabilities = negotiated(&store);
    drop(store);
    let service_args = vec![
        "serve".into(),
        "pipe".into(),
        endpoint.clone(),
        "--membus-pipe".into(),
        store_pipe.clone(),
        ns.clone(),
    ];
    let mut daemon = Owned::start(registry, &service_args, root, "registry1");
    let mut c = Client::connect(&endpoint, 5000).unwrap();
    let hint_pipe = format!(r"\\.\pipe\registry-diagnostic-hints-{nonce}");
    let mut sink = listen(&hint_pipe);
    let sub = c.subscribe(&hint_pipe).unwrap();
    assert_eq!(sub.get("snapshot").get("registered").n(), Some(0));
    let mut encounters = Vec::new();
    let mut admitted = Vec::new();
    for item in input.a() {
        let role = item.get("role").s();
        assert!(
            !role.is_empty()
                && role.len() <= 64
                && role.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
        let pid = u32::try_from(item.get("pid").n().unwrap()).unwrap();
        let created: u64 = item.get("creation_filetime").s().parse().unwrap();
        let id = format!("runtime-diagnostic/{role}/{created}");
        let mut encounter = obj(vec![
            ("role", st(role)),
            ("pid", num(pid)),
            ("creation_filetime", num(created)),
            ("id", st(&id)),
        ]);
        match Process::open(pid, Some(created)) {
            Ok(process) if matches!(process.ended(), Ok(false)) => {
                let tags = obj(vec![
                    ("caller", st("native-producer")),
                    ("role", st(role)),
                    ("scope", st("diagnostic")),
                ])
                .encode();
                let q = obj(vec![
                    ("op", st("register")),
                    ("id", st(&id)),
                    ("pid", num(pid)),
                    ("creation_filetime", num(created)),
                    ("registration_id", st("runtime-diagnostic")),
                    ("tags_bytes", st(&tags)),
                    ("op_id", st(format!("pilot-enroll-{role}"))),
                ]);
                match c.exchange(2, &q) {
                    Ok(answer) => {
                        assert_eq!(
                            answer
                                .get("record")
                                .get("process")
                                .get("creation_filetime")
                                .n(),
                            Some(created)
                        );
                        assert_eq!(
                            answer.get("record").get("registrations").a()[0]
                                .get("tags_bytes")
                                .s(),
                            tags
                        );
                        encounter.put("registration_id", st("runtime-diagnostic"));
                        encounter.put("tags_bytes", st(tags));
                        encounter.put("registration", answer);
                        admitted.push((id, process));
                    }
                    Err(error) => {
                        encounter.put("enrollment_refused_or_uncertain", st(error.to_string()))
                    }
                }
            }
            result => encounter.put(
                "not_enrolled",
                st(format!(
                    "exact generation absent, ended or unobservable: {result:?}"
                )),
            ),
        }
        encounters.push(encounter);
    }
    assert!(
        !admitted.is_empty(),
        "no actual current producer could be enrolled"
    );
    sink.connect().unwrap();
    let mut hints = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut wake_receiving = Vec::new();
    while seen.len() < admitted.len() {
        let hint = receive(&mut sink);
        let answer = c.reconcile_hint(&sub, &hint).unwrap();
        let id = answer.get("record").get("id").s().to_owned();
        assert!(admitted.iter().any(|(admitted_id, _)| *admitted_id == id));
        seen.insert(id);
        wake_receiving.push(obj(vec![
            ("key", st(&hint.key)),
            ("version", num(hint.version)),
            ("answer", answer.clone()),
        ]));
        hints.push((hint, answer));
    }
    let counts = c.exchange(9, &request("counts")).unwrap();
    assert_eq!(counts.get("registered").n(), Some(admitted.len() as u64));
    let (first_id, first_identity) = &admitted[0];
    let mut by_process = request("by_process");
    by_process.put("pid", num(first_identity.pid));
    by_process.put("creation_filetime", num(first_identity.created));
    let by_process = c.exchange(7, &by_process).unwrap();
    assert!(by_process
        .get("records")
        .a()
        .iter()
        .any(|v| v.get("id").s() == first_id));
    let mut ready = obj(vec![("endpoint", st(&endpoint)), ("store_pipe", st(&store_pipe)), ("namespace", st(&ns)),
        ("store_capabilities", capabilities), ("state_limit_bytes", num(134217728)),
        ("maintenance_reserve_bytes", num(16777216)), ("retention", st("default forever; no policy writes")),
        ("encounters", arr(encounters)), ("counts", counts), ("by_process", by_process),
        ("actual_enrollment_wakes_reconciled", num(hints.len())),
        ("distinct_enrolled_heads_reconciled", num(seen.len())),
        ("wake_receiving", arr(wake_receiving)), ("watch_seconds", num(watch_seconds)),
        ("scope", st("bounded actual current producer diagnostics; no native ownership, progress, launch gate, installed/default or ordinary-writer acceptance"))]);
    write_json(root, "PILOT_READY.json", &ready);
    let until = Instant::now() + Duration::from_secs(watch_seconds);
    let mut observations = Vec::new();
    while Instant::now() < until {
        for (id, _) in &admitted {
            observations.push(get(&mut c, id));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    // Stop only the Registry child this pilot created, never the enrolled producers.
    drop(c);
    daemon.stop();
    daemon = Owned::start(registry, &service_args, root, "registry2");
    let mut c = Client::connect(&endpoint, 5000).unwrap();
    let restored = c.exchange(9, &request("counts")).unwrap();
    assert_eq!(restored.get("registered").n(), Some(admitted.len() as u64));
    assert!(c.reconcile_hint(&sub, &hints[0].0).is_err());
    let second_hint_pipe = format!(r"\\.\pipe\registry-diagnostic-new-hints-{nonce}");
    let mut second_sink = listen(&second_hint_pipe);
    let second_sub = c.subscribe(&second_hint_pipe).unwrap();
    let mut post_restart_wake = st("no producer remained exactly observable for a metadata update");
    for (id, process) in &admitted {
        if !matches!(process.ended(), Ok(false)) {
            continue;
        }
        let current = get(&mut c, id);
        let tags = current.get("record").get("registrations").a()[0]
            .get("tags_bytes")
            .s();
        let mut tags = parse(tags).unwrap();
        tags.put("scope", st("diagnostic-receiving"));
        let q = obj(vec![
            ("op", st("register")),
            ("id", st(id)),
            ("pid", num(process.pid)),
            ("creation_filetime", num(process.created)),
            ("registration_id", st("runtime-diagnostic")),
            ("tags_bytes", st(tags.encode())),
            (
                "expected_revision",
                current.get("record").get("revision").clone(),
            ),
            ("op_id", st("pilot-receiving-update")),
        ]);
        match c.exchange(2, &q) {
            Ok(_) => {
                second_sink.connect().unwrap();
                let hint = receive(&mut second_sink);
                post_restart_wake = c.reconcile_hint(&second_sub, &hint).unwrap();
            }
            Err(error) => {
                post_restart_wake = st(format!("metadata update refused/uncertain: {error}"))
            }
        }
        break;
    }
    ready.put("reconstructed_counts", restored);
    ready.put("old_daemon_hint_refused", J::Bool(true));
    ready.put("fresh_subscription", second_sub.clone());
    ready.put("post_restart_wake", post_restart_wake);
    ready.put("observations", arr(observations));
    ready.put(
        "old_token_cancellation",
        cancel(&mut c, &store_pipe, &ns, &sub),
    );
    ready.put(
        "new_token_cancellation",
        cancel(&mut c, &store_pipe, &ns, &second_sub),
    );
    daemon.stop();
    server.stop();
    ready.put("owned_services_directly_stopped_waited", J::Bool(true));
    write_json(root, "PILOT_RESULT.json", &ready);
    println!("bounded actual producer pilot completed: {} current diagnostic heads; owned services stopped; outer Job receipt required", admitted.len());
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    match args.get(1).and_then(|s| s.to_str()) {
        Some("readonly") if args.len() == 4 => readonly(args[2].to_str().unwrap(), Path::new(&args[3])),
        Some("pilot") if args.len() == 7 => pilot(Path::new(&args[2]), Path::new(&args[3]), Path::new(&args[4]), Path::new(&args[5]), args[6].to_str().unwrap().parse().unwrap()),
        _ => panic!("readonly EXISTING_PIPE NEW_REPORT_DIR | pilot RESIDENT_EXE REGISTRY_EXE IDENTITY_JSON NEW_OWNED_DIR WATCH_SECONDS"),
    }
}
