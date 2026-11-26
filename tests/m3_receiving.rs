//! Finite owned native receiving; test-only barriers select explicit interleavings.
#![cfg(all(windows, feature = "m3-test-hooks"))]
use membus::{
    client::{Ack, Change, Client, Deadline, MutationRequest, Options},
    pipe_io::Pipe,
};
use membus_agent_registry::{
    json::{arr, num, obj, parse, st, J},
    native::Process,
    Registry,
};
use std::{
    fs,
    hash::{Hash, Hasher},
    io::Read,
    os::windows::{io::FromRawHandle, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[allow(dead_code)]
#[path = "../src/daemon/transport.rs"]
mod transport;
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
        }
        self.0.wait().unwrap();
        println!("owned pid={} stopped/waited/reaped", self.0.id());
    }
}
fn d() -> Deadline {
    Deadline {
        unix_ms: membus::now_ms() + 5000,
        local: Instant::now() + Duration::from_secs(5),
    }
}
fn req(op: &str) -> J {
    obj(vec![("op", st(op)), ("deadline_ms", num(5000))])
}
fn call(r: &Registry, op: u8, j: J) -> (u16, J) {
    r.dispatch(op, j.encode().as_bytes())
}
fn okay(r: &Registry, op: u8, j: J) -> J {
    let (c, v) = call(r, op, j);
    assert_eq!(c, 0, "{}", v.encode());
    v
}
fn health(r: &Registry) -> J {
    okay(r, 6, req("health"))
}
fn get(r: &Registry, id: &str) -> J {
    let mut q = req("get");
    q.put("id", st(id));
    okay(r, 5, q)
}
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn reg(
    r: &Registry,
    id: &str,
    p: &Process,
    registration: &str,
    tags: &str,
    revision: Option<u64>,
) -> J {
    let mut digest = std::collections::hash_map::DefaultHasher::new();
    tags.hash(&mut digest);
    let mut q = req("register");
    for (k, v) in [
        ("id", st(id)),
        ("pid", num(p.pid)),
        ("creation_filetime", num(p.created)),
        ("registration_id", st(registration)),
        ("tags_bytes", st(tags)),
        (
            "op_id",
            st(format!(
                "{id}-{registration}-{:016x}-{revision:?}",
                digest.finish()
            )),
        ),
    ] {
        q.put(k, v);
    }
    if let Some(v) = revision {
        q.put("expected_revision", num(v));
    }
    okay(r, 2, q)
}
struct Fixture {
    server: Option<Owned>,
    root: PathBuf,
    pipe: String,
    ns: String,
    generation: u8,
}
impl Fixture {
    fn new(label: &str, extra: &[&str]) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = PathBuf::from(std::env::var_os("MEMBUS_CLIENT_TEST_ROOT").unwrap())
            .join(format!("{label}-{stamp}"));
        fs::create_dir_all(&root).unwrap();
        let mut f = Self {
            server: None,
            root,
            pipe: format!(r"\\.\pipe\m3-receiving-{stamp}"),
            ns: format!("m3-{label}"),
            generation: 0,
        };
        f.start(extra);
        f
    }
    fn start(&mut self, extra: &[&str]) {
        self.generation += 1;
        self.server = Some(Owned(
            Command::new(std::env::var_os("MEMBUS_TEST_RESIDENT").unwrap())
                .arg(self.root.join("state"))
                .args([
                    "pipe",
                    &self.pipe,
                    "--heartbeat-ms",
                    "0",
                    "--flush-ms",
                    "0",
                    "--idle-ms",
                    "5000",
                ])
                .args(extra)
                .stdin(Stdio::null())
                .stdout(
                    fs::File::create(self.root.join(format!("server{}.stdout", self.generation)))
                        .unwrap(),
                )
                .stderr(
                    fs::File::create(self.root.join(format!("server{}.stderr", self.generation)))
                        .unwrap(),
                )
                .creation_flags(0x08000000)
                .spawn()
                .unwrap(),
        ));
        let _ = self.bus();
    }
    fn bus(&self) -> Client<Pipe> {
        let mut o = Options::new("m3-receiving", membus::MAX_FRAME);
        o.scans = true;
        o.subscriptions = true;
        Client::connect_pipe(std::path::Path::new(&self.pipe), o, d().local).unwrap()
    }
    fn registry(&self) -> Arc<Registry> {
        Registry::new(self.pipe.clone(), self.ns.clone())
    }
    fn seed(&self, id: &str, record: &J) {
        let mut c = self.bus();
        let mut a = c
            .prepare(MutationRequest {
                operation_id: format!("seed-{id}"),
                namespace: self.ns.clone(),
                key: format!("head/{}", hex(id)),
                value: record.encode().into_bytes(),
                ack: Ack::Os,
                expected: Some(0),
            })
            .unwrap();
        c.mutate(&mut a, d()).unwrap();
    }
}
fn replace(c: &mut Client<Pipe>, ns: &str, id: &str, value: Vec<u8>) {
    let key = format!("head/{}", hex(id));
    let old = c.get(ns, &key, "before-replace", d()).unwrap().unwrap();
    let mut a = c
        .prepare(MutationRequest {
            operation_id: format!("replace-{id}-{}", old.version),
            namespace: ns.into(),
            key,
            value,
            ack: Ack::Os,
            expected: Some(old.version),
        })
        .unwrap();
    c.mutate(&mut a, d()).unwrap();
}
fn revision_bytes(c: &mut Client<Pipe>, ns: &str, id: &str, revision: u64) -> Vec<u8> {
    let token = c.snapshot_open(ns, "fixture-envelope-open", d()).unwrap();
    let prefix = format!("revision/{}/{revision:020}/", hex(id));
    let page = c
        .scan_prefix(
            ns,
            &prefix,
            &token,
            &[],
            128,
            65536,
            "fixture-envelope-read",
            d(),
        )
        .unwrap();
    assert!(page.done);
    assert_eq!(page.items.len(), 1);
    let value = page.items[0].1.bytes.clone();
    c.snapshot_release(ns, &token, "fixture-envelope-release", d())
        .unwrap();
    value
}
fn sink(endpoint: &str) -> Pipe {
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
    Pipe::new(unsafe { fs::File::from_raw_handle(h) }, 5000)
}
fn receive(sink: &mut Pipe) -> Change {
    let mut n = [0; 4];
    sink.read_exact(&mut n).unwrap();
    let n = u32::from_le_bytes(n) as usize;
    assert!(n <= 65536);
    let mut b = vec![0; n];
    sink.read_exact(&mut b).unwrap();
    Change::decode(&b).unwrap()
}
fn token(s: &J) -> [u8; 16] {
    let text = s.get("subscription").s();
    let mut t = [0; 16];
    for (i, b) in t.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    t
}
fn ids(page: &J) -> Vec<String> {
    page.get("records")
        .a()
        .iter()
        .map(|r| r.get("id").s().to_owned())
        .collect()
}
fn assert_tags(record: &J, registration: &str, tags: &str, expected: &J) {
    let entry = record
        .get("registrations")
        .a()
        .iter()
        .find(|v| v.get("registration_id").s() == registration)
        .unwrap();
    assert_eq!(entry.get("tags_bytes").s(), tags);
    assert_eq!(entry.get("tags"), expected);
}
fn stop_registry(r: Arc<Registry>) {
    let weak = Arc::downgrade(&r);
    drop(r);
    let until = Instant::now() + Duration::from_secs(5);
    while weak.strong_count() != 0 {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
}
#[test]
#[ignore]
fn child() {
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn duplicate_death_and_partial_batch_discharge_once() {
    let f = Fixture::new("deaths", &[]);
    let r = f.registry();
    let child = Owned(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "child"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .unwrap(),
    );
    let p = Process::open(child.0.id(), None).unwrap();
    reg(&r, "A", &p, "one", "{}", None);
    reg(&r, "A", &p, "two", "{}", None);
    reg(&r, "B", &p, "one", "{}", None);
    stop_registry(r);
    drop(p);
    drop(child);
    let r = f.registry();
    let refuse = Arc::new(AtomicBool::new(true));
    let guard = refuse.clone();
    r.set_m3_test_hook(Arc::new(move |stage| {
        if stage == "before_down:B" && guard.load(Ordering::SeqCst) {
            Err(6)
        } else {
            Ok(())
        }
    }));
    okay(&r, 8, req("list"));
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(1));
    assert_eq!(get(&r, "A").get("record").get("revision").n(), Some(3));
    let charged = health(&r).get("logical_persisted_bytes").n();
    for _ in 0..4 {
        r.m3_test_tick();
    }
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charged);
    assert_eq!(get(&r, "A").get("record").get("revision").n(), Some(3));
    assert_eq!(get(&r, "B").get("record").get("state").s(), "up");
    refuse.store(false, Ordering::SeqCst);
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    assert_eq!(get(&r, "B").get("record").get("revision").n(), Some(2));
    let a = get(&r, "A");
    assert_eq!(a.get("record").get("registrations").a().len(), 2);
    assert!(a
        .get("record")
        .get("registrations")
        .a()
        .iter()
        .all(|v| v.get("state").s() == "down"));
    assert!(a.get("record").get("last_request_fingerprint").is_null());
    assert!(a
        .get("record")
        .get("last_op_id")
        .s()
        .starts_with("kernel-down:"));
    let charged = health(&r).get("logical_persisted_bytes").n();
    r.m3_test_tick();
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charged);
    println!("one adapter busy refusal is injected before B wire entry; A and later B publish through actual OS CAS, original operation IDs and final heads observed");
}

#[test]
fn multi_page_rebuild_live_contribution_counts_unknown_and_cache_retention() {
    let f = Fixture::new("pages", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let base = reg(&r, "base", &me, "host", "{\"cohort\":[1, 2]}", None)
        .get("record")
        .clone();
    for i in 0..129 {
        let id = format!("page-{i:03}");
        let mut v = base.clone();
        v.put("id", st(&id));
        f.seed(&id, &v);
    }
    drop(r);
    let r = f.registry();
    let all = okay(&r, 8, req("list"));
    assert_eq!(all.get("registered").n(), Some(130));
    assert!(all.get("more").b());
    assert_eq!(health(&r).get("watcher_handles").n(), Some(1));
    let mut q = req("list");
    q.put("cursor", all.get("cursor").clone());
    q.put("op_id", st("incidental-new-id"));
    let page = okay(&r, 8, q.clone());
    assert_eq!(page.get("records").a().len(), 2);
    let mut delivered = ids(&all);
    delivered.extend(ids(&page));
    let mut expected = vec!["base".to_owned()];
    expected.extend((0..129).map(|i| format!("page-{i:03}")));
    assert_eq!(delivered, expected);
    assert_eq!(
        delivered
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        130
    );
    q.put("state", st("down"));
    assert_eq!(call(&r, 8, q).0, 3);
    reg(&r, "base", &me, "sibling", "{\"cohort\":\"B\"}", None);
    let mut end = req("unregister");
    for (k, v) in [
        ("id", st("base")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("host")),
        ("op_id", st("end-A")),
    ] {
        end.put(k, v);
    }
    okay(&r, 3, end);
    let mut count = req("counts");
    count.put("tag_key", st("cohort"));
    count.put("tag_value_bytes", st("[1, 2]"));
    assert_eq!(okay(&r, 9, count.clone()).get("up").n(), Some(129));
    count.put("tag_value_bytes", st("[1,2]"));
    assert_eq!(okay(&r, 9, count.clone()).get("up").n(), Some(0));
    count.put("tag_value_bytes", st("\"B\""));
    assert_eq!(okay(&r, 9, count.clone()).get("up").n(), Some(1));
    assert_eq!(
        Process::open(4, None).unwrap_err().raw_os_error(),
        Some(5),
        "native unknown neighbor requires actual access denial"
    );
    let mut unknown = get(&r, "base").get("record").clone();
    unknown.put("id", st("unknown"));
    unknown.put("state", st("up"));
    let identity = obj(vec![("pid", num(4)), ("creation_filetime", num(1))]);
    unknown.put("process", identity.clone());
    let mut contribution = unknown.get("registrations").a()[1].clone();
    contribution.put("process", identity);
    contribution.put("state", st("up"));
    unknown.put("registrations", arr(vec![contribution]));
    f.seed("unknown", &unknown);
    let mut pending = req("register_launcher");
    for (k, v) in [
        ("id", st("pending")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("launcher")),
        ("tags_bytes", st("{\"cohort\":\"B\"}")),
        ("op_id", st("pending-launcher")),
    ] {
        pending.put(k, v);
    }
    okay(&r, 4, pending);
    let unknown_counts = okay(&r, 9, count);
    assert_eq!(unknown_counts.get("up").n(), Some(1));
    assert_eq!(unknown_counts.get("unknown").n(), Some(1));
    assert_eq!(get(&r, "unknown").get("record").get("state").s(), "up");
    r.set_m3_test_hook(Arc::new(|phase| {
        if phase == "before_down:stale" {
            Err(6)
        } else {
            Ok(())
        }
    }));
    let mut stale = base.clone();
    stale.put("id", st("stale"));
    let identity = obj(vec![
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created - 1)),
    ]);
    stale.put("process", identity.clone());
    let mut entry = stale.get("registrations").a()[0].clone();
    entry.put("process", identity);
    stale.put("registrations", arr(vec![entry]));
    f.seed("stale", &stale);
    okay(&r, 8, req("list"));
    reg(&r, "stale", &me, "host", "{}", Some(1));
    r.m3_test_tick();
    assert_eq!(
        get(&r, "stale").get("record").get("generation").n(),
        Some(2)
    );
    assert_eq!(get(&r, "stale").get("record").get("state").s(), "up");
    let before = health(&r).get("records").n();
    f.seed("bad", &obj(vec![]));
    assert_eq!(call(&r, 8, req("list")).0, 1004);
    assert_eq!(health(&r).get("records").n(), before);
    assert_eq!(health(&r).get("watcher_handles").n(), Some(1));
}

#[test]
fn subscription_window_epoch_transition_and_retained_cancellation() {
    let f = Arc::new(Mutex::new(Fixture::new("window", &[])));
    let r = f.lock().unwrap().registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let base = reg(&r, "base", &me, "host", "{}", None)
        .get("record")
        .clone();
    let endpoint = format!(r"\\.\pipe\m3-window-{}", std::process::id());
    let mut listener = sink(&endpoint);
    let data = f.clone();
    r.set_m3_test_hook(Arc::new(move |stage| {
        if stage == "after_subscribe" {
            let mut v = base.clone();
            v.put("id", st("between"));
            data.lock().unwrap().seed("between", &v);
        }
        Ok(())
    }));
    let mut q = req("subscribe");
    q.put("endpoint", st(&endpoint));
    let sub = okay(&r, 10, q.clone());
    assert!(sub
        .get("snapshot")
        .get("records")
        .a()
        .iter()
        .any(|r| r.get("id").s() == "between"));
    listener.connect().unwrap();
    assert_eq!(
        receive(&mut listener).key,
        format!("head/{}", hex("between"))
    );
    let mut cancel = req("unsubscribe");
    cancel.put("subscription", sub.get("subscription").clone());
    okay(&r, 11, cancel);
    let data = f.clone();
    r.set_m3_test_hook(Arc::new(move |stage| {
        if stage == "after_subscribe" {
            let mut f = data.lock().unwrap();
            f.server.take();
            f.start(&[]);
        }
        Ok(())
    }));
    assert_eq!(call(&r, 10, q.clone()).0, 1004);
    r.m3_test_tick();
    assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(0));
    let fail = Arc::new(AtomicBool::new(true));
    let flag = fail.clone();
    r.set_m3_test_hook(Arc::new(move |stage| {
        if flag.load(Ordering::SeqCst) {
            if stage == "after_subscribe" {
                return Err(1004);
            }
            if stage == "before_cancel" {
                return Err(1003);
            }
        }
        Ok(())
    }));
    q.put(
        "endpoint",
        st(format!(r"\\.\pipe\quiet-m3-{}", std::process::id())),
    );
    assert_eq!(call(&r, 10, q).0, 1004);
    assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(1));
    let t = r.m3_test_tokens()[0];
    let fguard = f.lock().unwrap();
    let mut c = fguard.bus();
    assert!(
        c.subscription_status(&fguard.ns, &t, "before-cancel", d())
            .unwrap()
            .active
    );
    r.m3_test_tick();
    assert!(
        c.subscription_status(&fguard.ns, &t, "still-active", d())
            .unwrap()
            .active
    );
    fail.store(false, Ordering::SeqCst);
    r.m3_test_tick();
    assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(0));
    assert!(
        !c.subscription_status(&fguard.ns, &t, "after-cancel", d())
            .unwrap()
            .active
    );
}

#[test]
fn actual_cli_and_hint_helper_use_committed_head_and_pinned_pages() {
    let mut f = Fixture::new("service", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let base = reg(&r, "A", &me, "host", "{}", None).get("record").clone();
    for i in 0..129 {
        let id = format!("cli-{i:03}");
        let mut v = base.clone();
        v.put("id", st(&id));
        f.seed(&id, &v);
    }
    let service = format!(r"\\.\pipe\registry-service-m3-{}", std::process::id());
    let address = service.clone();
    let held = r.clone();
    std::thread::spawn(move || {
        let _ = transport::pipes(&address, held, 5000);
    });
    let _ready = membus_agent_registry::client::Client::connect(&service, 5000).unwrap();
    drop(_ready);
    let cli = |args: Vec<String>| {
        let o = Command::new(env!("CARGO_BIN_EXE_membus-agent-registry"))
            .args(args)
            .args(["--endpoint", &service, "--deadline-ms", "5000"])
            .creation_flags(0x08000000)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        parse(std::str::from_utf8(&o.stdout).unwrap()).unwrap()
    };
    let one = cli(vec!["list".into(), "--limit".into(), "1".into()]);
    let two = cli(vec![
        "list".into(),
        "--limit".into(),
        "1".into(),
        "--cursor".into(),
        one.get("cursor").s().into(),
    ]);
    assert_eq!(one.get("snapshot"), two.get("snapshot"));
    let one = cli(vec![
        "by_process".into(),
        me.pid.to_string(),
        me.created.to_string(),
        "--limit".into(),
        "1".into(),
    ]);
    let two = cli(vec![
        "by_process".into(),
        me.pid.to_string(),
        me.created.to_string(),
        "--limit".into(),
        "1".into(),
        "--cursor".into(),
        one.get("cursor").s().into(),
    ]);
    assert_eq!(one.get("snapshot"), two.get("snapshot"));
    let mut client = membus_agent_registry::client::Client::connect(&service, 5000).unwrap();
    let endpoint = format!(r"\\.\pipe\m3-helper-{}", std::process::id());
    let mut listener = sink(&endpoint);
    let sub = client.subscribe(&endpoint).unwrap();
    assert!(sub.get("snapshot").get("more").b());
    let rest = cli(vec![
        "list".into(),
        "--cursor".into(),
        sub.get("snapshot").get("cursor").s().into(),
    ]);
    assert_eq!(rest.get("records").a().len(), 2);
    let mut delivered = ids(sub.get("snapshot"));
    delivered.extend(ids(&rest));
    let mut expected = vec!["A".to_owned()];
    expected.extend((0..129).map(|i| format!("cli-{i:03}")));
    assert_eq!(delivered, expected);
    assert_eq!(
        delivered
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        130
    );
    let other = f.registry();
    reg(&other, "A", &me, "host", "{\"new\":2}", Some(1));
    listener.connect().unwrap();
    let old = receive(&mut listener);
    let answer = client.reconcile_hint(&sub, &old).unwrap();
    assert_eq!(answer.get("record").get("revision").n(), Some(2));
    assert_tags(
        answer.get("record"),
        "host",
        "{\"new\":2}",
        &obj(vec![("new", num(2))]),
    );
    assert_eq!(answer.get("kv_version").n(), Some(old.version));
    reg(&other, "A", &me, "host", "{\"new\":3}", Some(2));
    let new = receive(&mut listener);
    for hint in [&new, &old] {
        let answer = client.reconcile_hint(&sub, hint).unwrap();
        assert_eq!(answer.get("record").get("revision").n(), Some(3));
        assert_tags(
            answer.get("record"),
            "host",
            "{\"new\":3}",
            &obj(vec![("new", num(3))]),
        );
        assert_eq!(answer.get("kv_version").n(), Some(new.version));
    }
    for kind in 0..4 {
        let mut hint = new.clone();
        let mut binding = sub.clone();
        match kind {
            0 => hint.subscription[0] ^= 1,
            1 => hint.namespace = "wrong".into(),
            2 => hint.cursor[0] ^= 1,
            _ => binding.put("epoch", num(0)),
        };
        assert!(client.reconcile_hint(&binding, &hint).is_err());
    }
    let mut bus = f.bus();
    let good = bus
        .get(&f.ns, &new.key, "good-head", d())
        .unwrap()
        .unwrap()
        .bytes;
    replace(&mut bus, &f.ns, "A", b"{}".to_vec());
    assert!(client.reconcile_hint(&sub, &new).is_err());
    replace(&mut bus, &f.ns, "A", good);
    let mut cancel = req("unsubscribe");
    cancel.put("subscription", sub.get("subscription").clone());
    okay(&r, 11, cancel);
    let mut quiet = req("subscribe");
    quiet.put(
        "endpoint",
        st(format!(r"\\.\pipe\quiet-service-{}", std::process::id())),
    );
    let quiet = okay(&r, 10, quiet);
    let t = token(&quiet);
    assert!(
        bus.subscription_status(&f.ns, &t, "active", d())
            .unwrap()
            .active
    );
    let mut cancel = req("unsubscribe");
    cancel.put("subscription", quiet.get("subscription").clone());
    okay(&r, 11, cancel);
    assert!(
        !bus.subscription_status(&f.ns, &t, "inactive", d())
            .unwrap()
            .active
    );
    f.server.take();
    assert!(client.reconcile_hint(&sub, &new).is_err());
    f.start(&[]);
    assert!(client.reconcile_hint(&sub, &new).is_err());
    println!("registry pipe service thread and watcher threads are confined to this finite test process; owned resident children directly stopped/waited");
}

#[test]
fn retained_history_can_refuse_capture_with_one_current_head() {
    let f = Fixture::new("history-cap", &["--snapshot-bytes", "8192"]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    reg(&r, "one", &me, "host", "{}", None);
    assert_eq!(okay(&r, 9, req("counts")).get("registered").n(), Some(1));
    let mut c = f.bus();
    for i in 0..8 {
        let mut a = c
            .prepare(MutationRequest {
                operation_id: format!("history-{i}"),
                namespace: f.ns.clone(),
                key: format!("revision/retained-{i}"),
                value: vec![42; 2048],
                ack: Ack::Os,
                expected: Some(0),
            })
            .unwrap();
        c.mutate(&mut a, d()).unwrap();
    }
    assert_eq!(call(&r, 8, req("list")).0, 22);
    assert_eq!(health(&r).get("records").n(), Some(1));
    assert_eq!(health(&r).get("watcher_handles").n(), Some(1));
    println!("whole-namespace snapshot refusal observed with one current head; retained history unchanged");
}

fn owned_child() -> Owned {
    Owned(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "child"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .unwrap(),
    )
}

#[test]
fn interrupted_envelope_keeps_exact_attempt_until_validated_sibling_head() {
    let f = Fixture::new("partial-envelope", &[]);
    let r = f.registry();
    let h = owned_child();
    let l = owned_child();
    let hp = Process::open(h.0.id(), None).unwrap();
    let lp = Process::open(l.0.id(), None).unwrap();
    let mut launcher = req("register_launcher");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(hp.pid)),
        ("creation_filetime", num(hp.created)),
        ("registration_id", st("H")),
        ("tags_bytes", st("{}")),
        ("op_id", st("launcher-H")),
    ] {
        launcher.put(k, v);
    }
    okay(&r, 4, launcher);
    reg(&r, "A", &lp, "L", "{}", None);
    stop_registry(r);
    drop(h);
    drop(l);
    let r = f.registry();
    let hold_h = Arc::new(AtomicBool::new(true));
    let hold_l = Arc::new(AtomicBool::new(true));
    let hh = hold_h.clone();
    let hl = hold_l.clone();
    let hpid = hp.pid;
    let lpid = lp.pid;
    r.set_m3_test_hook(Arc::new(move |phase| {
        if (phase == format!("after_envelope:A:{hpid}") || phase == format!("before_head:A:{hpid}"))
            && hh.load(Ordering::SeqCst)
        {
            return Err(6);
        }
        if phase == format!("before_down:A:{lpid}") && hl.load(Ordering::SeqCst) {
            return Err(6);
        }
        Ok(())
    }));
    okay(&r, 8, req("list"));
    r.m3_test_tick();
    let original = r.m3_test_attempts();
    assert_eq!(original.len(), 1);
    let original = original[0].clone();
    assert!(original.get("envelope_done").b());
    assert!(!original.get("envelope_unknown").b());
    assert!(!original.get("head_unknown").b());
    assert_eq!(original.get("blocked").n(), Some(0));
    let charged = health(&r).get("logical_persisted_bytes").n();
    for _ in 0..3 {
        r.m3_test_tick();
        assert_eq!(r.m3_test_attempts()[0], original);
        assert_eq!(health(&r).get("logical_persisted_bytes").n(), charged);
    }
    let mut bus = f.bus();
    let envelope = bus
        .get(
            &f.ns,
            original.get("envelope_key").s(),
            "inspect-orphan",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        envelope.bytes.len() as u64,
        original.get("value_bytes").n().unwrap()
    );
    let orphan =
        membus_agent_registry::json::parse_record(std::str::from_utf8(&envelope.bytes).unwrap())
            .unwrap();
    assert_eq!(orphan.get("revision").n(), Some(3));
    assert_eq!(orphan.get("registrations").a()[0].get("state").s(), "down");
    assert_eq!(orphan.get("registrations").a()[1].get("state").s(), "up");
    hold_l.store(false, Ordering::SeqCst);
    r.m3_test_tick();
    let latest = get(&r, "A");
    assert_eq!(latest.get("record").get("revision").n(), Some(3));
    assert_eq!(
        latest.get("record").get("registrations").a()[0]
            .get("state")
            .s(),
        "up"
    );
    assert_eq!(
        latest.get("record").get("registrations").a()[1]
            .get("state")
            .s(),
        "down"
    );
    hold_h.store(false, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(5);
    while health(&r).get("pending_down_records").n() != Some(0) {
        assert!(Instant::now() < until);
        r.m3_test_tick();
    }
    let final_head = get(&r, "A");
    let final_record = final_head.get("record");
    assert_eq!(final_record.get("revision").n(), Some(4));
    assert!(final_record
        .get("registrations")
        .a()
        .iter()
        .all(|v| v.get("state").s() == "down"));
    assert_ne!(
        format!("{}:head", final_record.get("last_op_id").s()),
        original.get("head_id").s()
    );
    assert!(final_record.get("last_request_fingerprint").is_null());
    assert!(!matches!(
        health(&r).get("last_down_error").n(),
        Some(13 | 14)
    ));
    let charged = health(&r).get("logical_persisted_bytes").n();
    r.m3_test_tick();
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charged);
    println!("actual OS envelope accepted, head interrupted by explicit barrier; exact IDs/base/bytes/epoch/charge retained on retries; sibling committed a validated newer base before distinct conditional rebase; both contributions down, no refusal13/14 or uncertain replay");
}

#[test]
fn absent_cache_and_unavailable_store_retain_down_without_full_rebuild() {
    let mut f = Fixture::new("missing-cache", &[]);
    let r = f.registry();
    let child = owned_child();
    let p = Process::open(child.0.id(), None).unwrap();
    let tags = format!("{{\"padding\":\"{}\"}}", "x".repeat(6000));
    reg(&r, "A", &p, "H", &tags, None);
    stop_registry(r);
    drop(child);
    let r = f.registry();
    let hold = Arc::new(AtomicBool::new(true));
    let flag = hold.clone();
    r.set_m3_test_hook(Arc::new(move |phase| {
        if phase == "before_down:A" && flag.load(Ordering::SeqCst) {
            Err(6)
        } else {
            Ok(())
        }
    }));
    okay(&r, 8, req("list"));
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(1));
    r.m3_test_evict("A");
    f.server.take();
    r.m3_test_tick();
    assert_eq!(health(&r).get("records").n(), Some(0));
    assert_eq!(health(&r).get("pending_down_records").n(), Some(1));
    assert_ne!(health(&r).get("last_down_error").n(), Some(0));
    f.start(&["--snapshot-bytes", "8192"]);
    assert_eq!(call(&r, 8, req("list")).0, 22);
    hold.store(false, Ordering::SeqCst);
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    let record = get(&r, "A");
    assert_eq!(record.get("record").get("state").s(), "down");
    assert_eq!(
        record.get("record").get("down_basis").s(),
        "kernel_wait_exact_identity"
    );
    assert_eq!(call(&r, 8, req("list")).0, 22);
    println!("test-only cache eviction represents a cache gap; physical store stop made point read unavailable; responsibility survived. Restarted owned store refuses full snapshot22 from retained history while point GET and down publication settle queued identity");
}

#[test]
fn accepted_depth_and_representation_cross_real_reply_wrappers() {
    let f = Fixture::new("representation", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let address = format!(r"\\.\pipe\m3-depth-service-{}", std::process::id());
    let service = address.clone();
    let held = r.clone();
    std::thread::spawn(move || {
        let _ = transport::pipes(&service, held, 5000);
    });
    let mut client = membus_agent_registry::client::Client::connect(&address, 5000).unwrap();
    let tags = format!("{{\"n\":{}0{}}}", "[".repeat(63), "]".repeat(63));
    let mut value = num(0);
    for _ in 0..63 {
        value = arr(vec![value]);
    }
    let expected = obj(vec![("n", value)]);
    assert!(parse(&tags).is_ok());
    let mut q = req("register");
    for (k, v) in [
        ("id", st("deep")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("host")),
        ("tags_bytes", st(&tags)),
        ("op_id", st("deep-64")),
    ] {
        q.put(k, v);
    }
    let registered = client.exchange(2, &q).unwrap();
    assert_eq!(registered.get("revision").n(), Some(1));
    assert_tags(registered.get("record"), "host", &tags, &expected);
    let mut q = req("get");
    q.put("id", st("deep"));
    let answer = client.exchange(5, &q).unwrap();
    assert_eq!(answer.get("record").get("revision").n(), Some(1));
    assert_tags(answer.get("record"), "host", &tags, &expected);
    let answer = client.exchange(8, &req("list")).unwrap();
    assert_eq!(answer.get("registered").n(), Some(1));
    assert_tags(&answer.get("records").a()[0], "host", &tags, &expected);
    let endpoint = format!(r"\\.\pipe\m3-depth-sink-{}", std::process::id());
    let _sink = sink(&endpoint);
    let sub = client.subscribe(&endpoint).unwrap();
    assert_tags(
        &sub.get("snapshot").get("records").a()[0],
        "host",
        &tags,
        &expected,
    );
    assert_eq!(
        sub.get("snapshot").get("records").a()[0].get("id").s(),
        "deep"
    );
    let mut cancel = req("unsubscribe");
    cancel.put("subscription", sub.get("subscription").clone());
    client.exchange(11, &cancel).unwrap();
    let bad = format!("{{\"n\":{}0{}}}", "[".repeat(64), "]".repeat(64));
    assert!(parse(&bad).is_err());
    let mut q = req("register");
    for (k, v) in [
        ("id", st("too-deep")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("host")),
        ("tags_bytes", st(bad)),
        ("op_id", st("deep-65")),
    ] {
        q.put(k, v);
    }
    assert_eq!(call(&r, 2, q).0, 3);
    assert!(f
        .bus()
        .get(&f.ns, &format!("head/{}", hex("too-deep")), "no-head", d())
        .unwrap()
        .is_none());
    let big = format!("{{\"blob\":\"{}\"}}", "x".repeat(60000));
    reg(&r, "near", &me, "one", &big, None);
    let before = get(&r, "near");
    let mut q = req("register");
    for (k, v) in [
        ("id", st("near")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("two")),
        ("tags_bytes", st(&big)),
        ("op_id", st("oversize-second")),
    ] {
        q.put(k, v);
    }
    let charged = health(&r).get("logical_persisted_bytes").n();
    assert_eq!(call(&r, 2, q).0, 7);
    assert_eq!(get(&r, "near").get("kv_version"), before.get("kv_version"));
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charged);
    let mut incompatible = before.get("record").clone();
    incompatible.put("id", st("old-oversized"));
    incompatible.put("extra", st("x".repeat(120000)));
    f.seed("old-oversized", &incompatible);
    assert_eq!(call(&r, 8, req("list")).0, 1004);
    println!("depth64 tag survives real register/get/list/subscribe response decoding;65 refused before head; second large contribution refused before value writes, original head retained; externally written incompatible head explicitly incomplete");
}

#[test]
fn failed_transport_reply_retains_token_and_ordinary_timer_cancels() {
    let f = Fixture::new("reply-guard", &[]);
    let r = f.registry();
    let address = format!(r"\\.\pipe\m3-reply-service-{}", std::process::id());
    let service = address.clone();
    let held = r.clone();
    std::thread::spawn(move || {
        let _ = transport::pipes(&service, held, 5000);
    });
    let block = Arc::new(AtomicBool::new(true));
    let attempted = Arc::new(AtomicBool::new(false));
    let flag = block.clone();
    let seen = attempted.clone();
    let weak = Arc::downgrade(&r);
    r.set_m3_test_hook(Arc::new(move |phase| {
        if phase == "before_subscription_reply" && flag.load(Ordering::SeqCst) {
            let r = weak.upgrade().unwrap();
            assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(0));
            return Err(16);
        }
        if phase == "before_cancel" && flag.load(Ordering::SeqCst) {
            seen.store(true, Ordering::SeqCst);
            return Err(1003);
        }
        Ok(())
    }));
    let endpoint = format!(r"\\.\pipe\m3-reply-sink-{}", std::process::id());
    let _sink = sink(&endpoint);
    let mut client = membus_agent_registry::client::Client::connect(&address, 5000).unwrap();
    assert!(client.subscribe(&endpoint).is_err());
    let token = r.m3_test_tokens()[0];
    let mut bus = f.bus();
    assert!(
        bus.subscription_status(&f.ns, &token, "known-active", d())
            .unwrap()
            .active
    );
    assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(1));
    let until = Instant::now() + Duration::from_secs(7);
    while !attempted.load(Ordering::SeqCst) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        bus.subscription_status(&f.ns, &token, "refused-active", d())
            .unwrap()
            .active
    );
    block.store(false, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(8);
    while health(&r).get("subscription_cleanup_owed").n() != Some(0) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut bus = f.bus(); // Prior idle connection can expire during the ordinary timer wait.
    assert!(
        !bus.subscription_status(&f.ns, &token, "ordinary-inactive", d())
            .unwrap()
            .active
    );
    let mut client = membus_agent_registry::client::Client::connect(&address, 5000).unwrap();
    let sub = client.subscribe(&endpoint).unwrap();
    assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(0));
    assert!(
        bus.subscription_status(&f.ns, &self::token(&sub), "handed-off-active", d())
            .unwrap()
            .active
    );
    let mut q = req("unsubscribe");
    q.put("subscription", sub.get("subscription").clone());
    client.exchange(11, &q).unwrap();
    println!("production serve reply interrupted after known token, in-flight ownership protected during write; guard schedules cleanup, first cancellation refused, ordinary five-second worker retry cancels while daemon lives. Successful write neighbor remains handed off; receipt remains unproved");
}

#[test]
fn native_proofs_keep_distinct_basis_and_internal_fingerprint_unpaired() {
    let f = Fixture::new("native-basis", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let base = reg(&r, "base", &me, "host", "{}", None)
        .get("record")
        .clone();
    assert_eq!(
        Process::open(u32::MAX, None).unwrap_err().raw_os_error(),
        Some(87)
    );
    for (id, pid, created) in [
        ("mismatch", me.pid, me.created - 1),
        ("absent", u32::MAX, 1),
    ] {
        let mut record = base.clone();
        record.put("id", st(id));
        let identity = obj(vec![("pid", num(pid)), ("creation_filetime", num(created))]);
        record.put("process", identity.clone());
        let mut entry = record.get("registrations").a()[0].clone();
        entry.put("process", identity);
        record.put("registrations", arr(vec![entry]));
        f.seed(id, &record);
    }
    okay(&r, 8, req("list"));
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        r.m3_test_tick();
        if health(&r).get("pending_down_records").n() == Some(0) {
            break;
        }
        assert!(Instant::now() < until);
    }
    for (id, basis) in [
        ("mismatch", "kernel_creation_time_mismatch"),
        ("absent", "kernel_process_absent"),
    ] {
        let record = get(&r, id).get("record").clone();
        assert_eq!(record.get("down_basis").s(), basis);
        assert_eq!(
            record.get("registrations").a()[0].get("down_basis").s(),
            basis
        );
        assert!(record.get("last_request_fingerprint").is_null());
        let mut replay = parse(base.get("last_request_fingerprint").s()).unwrap();
        replay.put("id", st(id));
        replay.put("op_id", record.get("last_op_id").clone());
        replay.put("deadline_ms", num(5000));
        assert_eq!(call(&r, 2, replay).0, 1004);
    }
    println!("actual current-PID creation mismatch and actual OS87 absence have distinct committed native bases; exact wait basis covered by owned ended-handle controls; unrelated caller fingerprint removed and internal ID cannot repeat caller success");
}

#[test]
fn imported_heads_validate_before_all_mutation_success_paths() {
    let mut f = Fixture::new("import-validation", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let valid = reg(&r, "A", &me, "host", "{\"cohort\":\"A\"}", None)
        .get("record")
        .clone();
    let mut original = parse(valid.get("last_request_fingerprint").s()).unwrap();
    original.put("op_id", valid.get("last_op_id").clone());
    original.put("deadline_ms", num(5000));
    stop_registry(r);
    let mut bus = f.bus();
    for variant in 0..7 {
        let mut invalid = valid.clone();
        match variant {
            0 => invalid.put("id", st("wrong")),
            1 => invalid.put("state", st("invalid")),
            2 => {
                let mut entries = invalid.get("registrations").a().to_vec();
                entries[0].put("kind", st("invalid"));
                invalid.put("registrations", arr(entries));
            }
            3 => invalid.put(
                "extra",
                st("x".repeat(membus_agent_registry::MAX_FRAME - 2048)),
            ),
            _ => {
                let mut entries = invalid.get("registrations").a().to_vec();
                match variant {
                    4 => entries[0].put("tags", obj(vec![("cohort", st("B"))])),
                    5 => {
                        if let J::Obj(ref mut fields) = entries[0] {
                            fields.remove("tags");
                        }
                    }
                    _ => entries[0].put("tags", st("wrong-type")),
                };
                invalid.put("registrations", arr(entries));
            }
        };
        replace(&mut bus, &f.ns, "A", invalid.encode().into_bytes());
        let before = bus
            .get(&f.ns, &format!("head/{}", hex("A")), "before-invalid", d())
            .unwrap()
            .unwrap();
        let r = f.registry();
        assert_eq!(
            call(&r, 2, original.clone()).0,
            1004,
            "persisted retry variant {variant}"
        );
        let mut getq = req("get");
        getq.put("id", st("A"));
        assert_eq!(call(&r, 5, getq).0, 1004);
        assert_eq!(call(&r, 8, req("list")).0, 1004);
        let mut noop = original.clone();
        noop.put("op_id", st(format!("noop-{variant}")));
        assert_eq!(call(&r, 2, noop).0, 1004, "unchanged variant {variant}");
        let mut end = req("unregister");
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(me.pid)),
            ("creation_filetime", num(me.created)),
            ("registration_id", st("host")),
            ("op_id", st(format!("end-{variant}"))),
        ] {
            end.put(k, v);
        }
        assert_eq!(call(&r, 3, end).0, 1004);
        assert_eq!(health(&r).get("logical_persisted_bytes").n(), Some(0));
        assert_eq!(health(&r).get("records").n(), Some(0));
        let after = bus
            .get(&f.ns, &format!("head/{}", hex("A")), "after-invalid", d())
            .unwrap()
            .unwrap();
        assert_eq!(after.version, before.version);
        assert_eq!(after.bytes, before.bytes);
        stop_registry(r);
    }
    let mut invalid = valid.clone();
    invalid.put("id", st("wrong-down"));
    invalid.put("state", st("down"));
    let mut entries = invalid.get("registrations").a().to_vec();
    entries[0].put("state", st("down"));
    invalid.put("registrations", arr(entries));
    replace(&mut bus, &f.ns, "A", invalid.encode().into_bytes());
    let r = f.registry();
    let mut end = req("unregister");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("host")),
        ("op_id", st("already-down-invalid")),
    ] {
        end.put(k, v);
    }
    assert_eq!(call(&r, 3, end).0, 1004);
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), Some(0));
    stop_registry(r);
    replace(&mut bus, &f.ns, "A", valid.encode().into_bytes());
    let r = f.registry();
    assert_eq!(okay(&r, 2, original.clone()).get("revision").n(), Some(1));
    let mut noop = original.clone();
    noop.put("op_id", st("valid-noop"));
    assert_eq!(okay(&r, 2, noop).get("revision").n(), Some(1));
    let mut mismatch = original.clone();
    mismatch.put("tags_bytes", st("{\"changed\":true}"));
    assert_eq!(call(&r, 2, mismatch).0, 14);
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), Some(0));
    let mut end = req("unregister");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("host")),
        ("op_id", st("valid-end")),
    ] {
        end.put(k, v);
    }
    assert_eq!(okay(&r, 3, end.clone()).get("revision").n(), Some(2));
    stop_registry(r);
    let r = f.registry();
    end.put("op_id", st("valid-down-noop"));
    assert_eq!(okay(&r, 3, end.clone()).get("revision").n(), Some(2));
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), Some(0));
    end.put("id", st("missing"));
    end.put("op_id", st("missing-neighbor"));
    assert_eq!(call(&r, 3, end).0, 1001);
    stop_registry(r);
    replace(&mut bus, &f.ns, "A", b"{".to_vec());
    let r = f.registry();
    assert_eq!(call(&r, 2, original.clone()).0, 1004);
    stop_registry(r);
    f.server.take();
    let r = f.registry();
    original.put("deadline_ms", num(50));
    let unavailable = call(&r, 2, original).0;
    assert!(
        matches!(unavailable, 5 | 17 | 1003),
        "stopped store category {unavailable}"
    );
    assert!(!matches!(unavailable, 1001 | 1004 | 14));
    println!("stopped owned store, cold50ms request: actual unavailable/timeout category {unavailable}, distinct from absent1001/incomplete1004/opID14");
    println!("cold imported wrong-ID/state/contribution/unrepresentable heads refuse1004 before retry/no-op/already-down success; heads unchanged and zero logical writes; valid retry/no-op/down, absent, malformed, unavailable and fingerprint-mismatch neighbors remain distinct");
}

#[test]
fn same_id_kind_changes_publish_instead_of_false_noop() {
    let f = Fixture::new("kind-switch", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let make = |op: &str, opid: &str, revision: Option<u64>| {
        let mut q = req(op);
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(me.pid)),
            ("creation_filetime", num(me.created)),
            ("registration_id", st("R")),
            ("tags_bytes", st("{}")),
            ("op_id", st(opid)),
        ] {
            q.put(k, v);
        }
        if let Some(v) = revision {
            q.put("expected_revision", num(v));
        }
        q
    };
    assert_eq!(
        okay(&r, 4, make("register_launcher", "launcher", None))
            .get("revision")
            .n(),
        Some(1)
    );
    assert_eq!(call(&r, 2, make("register", "missing-rev", None)).0, 12);
    assert_eq!(call(&r, 2, make("register", "stale-rev", Some(0))).0, 12);
    for (op, code, revision, kind, state, up) in [
        ("register", 2, 2, "host", "up", 1),
        ("register_launcher", 4, 3, "launcher", "pending", 0),
    ] {
        let answer = okay(
            &r,
            code,
            make(op, &format!("switch-{revision}"), Some(revision - 1)),
        );
        assert_eq!(answer.get("revision").n(), Some(revision));
        assert_eq!(
            answer.get("record").get("registrations").a()[0]
                .get("kind")
                .s(),
            kind
        );
        assert_eq!(answer.get("record").get("state").s(), state);
        let fresh = get(&r, "A");
        assert_eq!(fresh.get("record"), answer.get("record"));
        assert_eq!(okay(&r, 9, req("counts")).get("up").n(), Some(up));
        assert_eq!(
            okay(
                &r,
                code,
                make(op, &format!("noop-{revision}"), Some(revision))
            )
            .get("revision")
            .n(),
            Some(revision)
        );
    }
    reg(&r, "A", &me, "distinct-host", "{}", None);
    let record = get(&r, "A");
    assert_eq!(record.get("record").get("revision").n(), Some(4));
    assert_eq!(record.get("record").get("registrations").a().len(), 2);
    assert_eq!(okay(&r, 9, req("counts")).get("up").n(), Some(1));
    println!("same contribution launcher→host→launcher changes commit revisions/kinds/state and M3 up membership; same-kind no-op and stale/missing revision/distinct-ID join preserved");
}

#[test]
fn cold_refused_capture_is_not_restored_monitoring_until_capacity_returns() {
    let mut f = Fixture::new("cold-capacity", &[]);
    let r = f.registry();
    let child = owned_child();
    let p = Process::open(child.0.id(), None).unwrap();
    let tags = format!("{{\"padding\":\"{}\"}}", "x".repeat(6000));
    reg(&r, "A", &p, "host", &tags, None);
    stop_registry(r);
    f.server.take();
    f.start(&["--snapshot-bytes", "8192"]);
    let r = f.registry();
    assert_eq!(call(&r, 8, req("list")).0, 22);
    let h = health(&r);
    assert_eq!(h.get("watcher_handles").n(), Some(0));
    assert_eq!(h.get("pending_down_records").n(), Some(0));
    assert_eq!(get(&r, "A").get("record").get("state").s(), "up");
    assert_eq!(health(&r).get("watcher_handles").n(), Some(0));
    drop(child);
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    assert_eq!(get(&r, "A").get("record").get("state").s(), "up");
    assert_eq!(get(&r, "A").get("record").get("process_state").s(), "down");
    stop_registry(r);
    f.server.take();
    f.start(&[]);
    let r = f.registry();
    okay(&r, 8, req("list"));
    r.m3_test_tick();
    assert_eq!(get(&r, "A").get("record").get("state").s(), "down");
    let live = owned_child();
    let lp = Process::open(live.0.id(), None).unwrap();
    reg(&r, "B", &lp, "host", "{}", None);
    stop_registry(r);
    let r = f.registry();
    okay(&r, 8, req("list"));
    assert_eq!(health(&r).get("watcher_handles").n(), Some(1));
    drop(live);
    r.m3_test_tick();
    assert_eq!(get(&r, "B").get("record").get("state").s(), "down");
    assert_eq!(
        get(&r, "B").get("record").get("down_basis").s(),
        "kernel_wait_exact_identity"
    );
    println!("cold capture refusal22 leaves zero restored watchers/pending even after point GET; death remains committed-up/observed-down. Restored capacity admits reconstruction, reconciles existing death and reattaches live B before subsequent committed native down");
}

#[test]
fn late_handoff_preserves_failed_cancel_and_never_resurrects_removed_token() {
    let f = Fixture::new("late-handoff", &[]);
    let r = f.registry();
    let address = format!(r"\\.\pipe\m3-late-handoff-{}", std::process::id());
    let service = address.clone();
    let held = r.clone();
    std::thread::spawn(move || {
        let _ = transport::pipes(&service, held, 5000);
    });
    let mut bus = f.bus();
    for refused in [true, false] {
        let pause = Arc::new(AtomicBool::new(true));
        let finalized = Arc::new(AtomicBool::new(false));
        let cancel_refused = Arc::new(AtomicBool::new(refused));
        let hold = pause.clone();
        let done = finalized.clone();
        let flag = cancel_refused.clone();
        r.set_m3_test_hook(Arc::new(move |phase| {
            if phase == "after_subscription_reply_write" {
                while hold.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            if phase == "after_subscription_handoff" {
                done.store(true, Ordering::SeqCst);
            }
            if phase == "before_cancel" && flag.load(Ordering::SeqCst) {
                return Err(1003);
            }
            Ok(())
        }));
        let endpoint = format!(r"\\.\pipe\m3-late-sink-{}-{refused}", std::process::id());
        let _sink = sink(&endpoint);
        let mut first = membus_agent_registry::client::Client::connect(&address, 5000).unwrap();
        let sub = first.subscribe(&endpoint).unwrap();
        let token = token(&sub);
        let mut other = membus_agent_registry::client::Client::connect(&address, 5000).unwrap();
        let mut q = req("unsubscribe");
        q.put("subscription", sub.get("subscription").clone());
        let cancellation = other.exchange(11, &q);
        assert_eq!(cancellation.is_err(), refused);
        if refused {
            assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(1));
        } else {
            assert!(r.m3_test_tokens().is_empty());
        }
        pause.store(false, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(5);
        while !finalized.load(Ordering::SeqCst) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        if refused {
            assert_eq!(health(&r).get("subscription_cleanup_owed").n(), Some(1));
            assert!(
                bus.subscription_status(&f.ns, &token, "cancel-still-active", d())
                    .unwrap()
                    .active
            );
            cancel_refused.store(false, Ordering::SeqCst);
            r.m3_test_tick();
        }
        assert!(r.m3_test_tokens().is_empty());
        assert!(
            !bus.subscription_status(&f.ns, &token, "cancel-final-inactive", d())
                .unwrap()
                .active
        );
    }
    println!("explicit pause AFTER reply write BEFORE finalization lets other connection cancel; refused cancellation retains Cleanup after late sent(), succeeds later; successful cancellation stays removed and is not resurrected. Prior ordinary-timer and successful handoff controls retained");
}

#[test]
fn contradictory_tags_refuse_capture_preserve_prior_state_and_accept_equivalent_objects() {
    let f = Fixture::new("tag-coherence", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let raw = "{ \"n\":1e0, \"cohort\":\"A\", \"a\":[1, 2]}";
    let expected = obj(vec![
        ("a", arr(vec![num(1), num(2)])),
        ("cohort", st("A")),
        ("n", J::Num("1e0".into())),
    ]);
    let valid = reg(&r, "A", &me, "host", raw, None).get("record").clone();
    let version = get(&r, "A").get("kv_version").n().unwrap();
    assert_tags(&valid, "host", raw, &expected);
    okay(&r, 8, req("list"));
    let before = health(&r);
    let mut invalid = valid.clone();
    let mut entries = invalid.get("registrations").a().to_vec();
    entries[0].put("tags", obj(vec![("cohort", st("B"))]));
    invalid.put("registrations", arr(entries));
    let mut bus = f.bus();
    replace(&mut bus, &f.ns, "A", invalid.encode().into_bytes());
    let stored = bus
        .get(
            &f.ns,
            &format!("head/{}", hex("A")),
            "inconsistent-before",
            d(),
        )
        .unwrap()
        .unwrap();
    let mut q = req("get");
    q.put("id", st("A"));
    assert_eq!(call(&r, 5, q.clone()).0, 1004);
    assert_eq!(call(&r, 8, req("list")).0, 1004);
    let h = health(&r);
    assert_eq!(h.get("records"), before.get("records"));
    assert_eq!(h.get("watcher_handles"), before.get("watcher_handles"));
    assert_eq!(
        h.get("logical_persisted_bytes"),
        before.get("logical_persisted_bytes")
    );
    let after = bus
        .get(
            &f.ns,
            &format!("head/{}", hex("A")),
            "inconsistent-after",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(after.version, stored.version);
    assert_eq!(after.bytes, stored.bytes);
    assert!(
        r.m3_test_cached_matches("A", version, &valid),
        "complete cache/version must survive before any repairing read"
    );
    replace(&mut bus, &f.ns, "A", valid.encode().into_bytes());
    let fresh = okay(&r, 5, q);
    assert_tags(fresh.get("record"), "host", raw, &expected);
    let page = okay(&r, 8, req("list"));
    assert_tags(&page.get("records").a()[0], "host", raw, &expected);
    let mut filter = req("list");
    filter.put("tag_key", st("a"));
    filter.put("tag_value_bytes", st("[1, 2]"));
    assert_eq!(okay(&r, 8, filter.clone()).get("registered").n(), Some(1));
    filter.put("tag_value_bytes", st("[1,2]"));
    assert_eq!(okay(&r, 8, filter).get("registered").n(), Some(0));
    println!("contradictory imported tags refuse freshGET/capture1004 without rewriting head or dropping prior valid cache/watchers; restored equivalent objects preserve raw member order/whitespace and numeric1e0 spelling; exact value-byte cohorts remain distinct");
}

#[test]
fn actual_competing_head_readback_distinguishes_invalid_valid_and_exact_publication() {
    for mode in 0..3 {
        let f = Fixture::new(&format!("readback-{mode}"), &[]);
        let r = f.registry();
        let me = Process::open(std::process::id(), None).unwrap();
        let mut competing = reg(&r, "A", &me, "host", "{\"cohort\":\"A\"}", None)
            .get("record")
            .clone();
        competing.put("revision", num(41));
        let mut event = competing.get("event").clone();
        event.put("revision", num(41));
        competing.put("event", event);
        competing.put("last_op_id", st("external-fixture"));
        if let J::Obj(ref mut fields) = competing {
            fields.remove("last_request_fingerprint");
        }
        if mode == 0 {
            let mut entries = competing.get("registrations").a().to_vec();
            entries[0].put("tags", obj(vec![("cohort", st("B"))]));
            competing.put("registrations", arr(entries));
        }
        let expected_competing = competing.clone();
        let pipe = f.pipe.clone();
        let ns = f.ns.clone();
        let fired = Arc::new(AtomicBool::new(false));
        let seen = fired.clone();
        r.set_m3_test_hook(Arc::new(move |phase| {
            if phase == "before_caller_head" && !seen.swap(true, Ordering::SeqCst) {
                let mut options = Options::new("competing-head-fixture", membus::MAX_FRAME);
                options.scans = true;
                let mut bus =
                    Client::connect_pipe(std::path::Path::new(&pipe), options, d().local).unwrap();
                let bytes = if mode == 2 {
                    revision_bytes(&mut bus, &ns, "A", 2)
                } else {
                    competing.encode().into_bytes()
                };
                replace(&mut bus, &ns, "A", bytes);
            }
            Ok(())
        }));
        let mut q = req("register");
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(me.pid)),
            ("creation_filetime", num(me.created)),
            ("registration_id", st("host")),
            ("tags_bytes", st("{\"cohort\":\"C\"}")),
            ("expected_revision", num(1)),
            ("op_id", st("caller-update")),
        ] {
            q.put(k, v);
        }
        let prior_charge = health(&r).get("logical_persisted_bytes").n().unwrap();
        let (code, answer) = call(&r, 2, q);
        assert!(fired.load(Ordering::SeqCst));
        let mut observed = f.bus();
        let prepared = revision_bytes(&mut observed, &f.ns, "A", 2);
        let delta = health(&r).get("logical_persisted_bytes").n().unwrap() - prior_charge;
        assert_eq!(
            delta,
            2 * prepared.len() as u64,
            "both this envelope and head attempt must be charged"
        );
        match mode {
            0 => {
                assert_eq!(code, 1004);
                assert_eq!(r.m3_test_cached_revision("A"), None);
            }
            1 => {
                assert_eq!(code, 12);
                assert_eq!(r.m3_test_cached_revision("A"), Some(41));
                let current = observed
                    .get(
                        &f.ns,
                        &format!("head/{}", hex("A")),
                        "fixture-cache-oracle",
                        d(),
                    )
                    .unwrap()
                    .unwrap();
                assert!(
                    r.m3_test_cached_matches("A", current.version, &expected_competing),
                    "full competing payload/version before fresh registry GET"
                );
                assert_tags(
                    get(&r, "A").get("record"),
                    "host",
                    "{\"cohort\":\"A\"}",
                    &obj(vec![("cohort", st("A"))]),
                );
            }
            _ => {
                assert_eq!(code, 0);
                assert_eq!(r.m3_test_cached_revision("A"), Some(2));
                assert_eq!(answer.get("revision").n(), Some(2));
                assert_tags(
                    answer.get("record"),
                    "host",
                    "{\"cohort\":\"C\"}",
                    &obj(vec![("cohort", st("C"))]),
                );
                assert_eq!(get(&r, "A").get("record"), answer.get("record"));
            }
        }
    }
    println!("explicit before-head barrier publishes competing value through actual shared SDK OS CAS: inconsistent tags→1004/cache removal, valid differing head→12/imported revision41, exact locally prepared envelope bytes published by fixture→readback success revision2. Original caller CAS conflicts; all cases already charged attempted publication, no lost-reply claim");
}

#[test]
fn warm_new_operations_validate_current_head_but_replays_keep_history() {
    let mut f = Fixture::new("warm-admission", &[]);
    let r = f.registry();
    let me = Process::open(std::process::id(), None).unwrap();
    let a = reg(&r, "A", &me, "host", "{\"cohort\":\"A\"}", None)
        .get("record")
        .clone();
    reg(&r, "B", &me, "host", "{}", None);
    let mut end = req("unregister");
    for (k, v) in [
        ("id", st("B")),
        ("pid", num(me.pid)),
        ("creation_filetime", num(me.created)),
        ("registration_id", st("host")),
        ("expected_revision", num(1)),
        ("op_id", st("end-B")),
    ] {
        end.put(k, v);
    }
    let b = okay(&r, 3, end.clone()).get("record").clone();
    let mut original = parse(a.get("last_request_fingerprint").s()).unwrap();
    original.put("op_id", a.get("last_op_id").clone());
    original.put("deadline_ms", num(5000));
    let mut bus = f.bus();
    for (id, valid) in [("A", &a), ("B", &b)] {
        let mut bad = valid.clone();
        let mut entries = bad.get("registrations").a().to_vec();
        entries[0].put("tags", obj(vec![("wrong", num(1))]));
        bad.put("registrations", arr(entries));
        replace(&mut bus, &f.ns, id, bad.encode().into_bytes());
    }
    let before_a = bus
        .get(&f.ns, &format!("head/{}", hex("A")), "warm-before-A", d())
        .unwrap()
        .unwrap();
    let before_b = bus
        .get(&f.ns, &format!("head/{}", hex("B")), "warm-before-B", d())
        .unwrap()
        .unwrap();
    let mut q = req("get");
    q.put("id", st("A"));
    assert_eq!(call(&r, 5, q).0, 1004);
    assert_eq!(call(&r, 8, req("list")).0, 1004);
    let charge = health(&r).get("logical_persisted_bytes").n();
    assert_eq!(okay(&r, 2, original.clone()).get("revision").n(), Some(1));
    let mut fresh = original.clone();
    fresh.put("op_id", st("new-warm-noop"));
    fresh.put("expected_revision", num(1));
    assert_eq!(
        call(&r, 2, fresh.clone()).0,
        1004,
        "new warm operation cannot return cached OS success"
    );
    let mut fresh_end = end.clone();
    fresh_end.put("op_id", st("new-warm-down"));
    fresh_end.put("expected_revision", num(2));
    assert_eq!(call(&r, 3, fresh_end.clone()).0, 1004);
    assert_eq!(
        call(&r, 2, fresh.clone()).0,
        1004,
        "refused new ID must not acquire cached success while head remains invalid"
    );
    assert_eq!(
        call(&r, 3, fresh_end.clone()).0,
        1004,
        "refused down ID must still refuse before repair"
    );
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charge);
    for (id, old) in [("A", before_a), ("B", before_b)] {
        let now = bus
            .get(&f.ns, &format!("head/{}", hex(id)), "warm-unchanged", d())
            .unwrap()
            .unwrap();
        assert_eq!(now.version, old.version);
        assert_eq!(now.bytes, old.bytes);
    }
    replace(&mut bus, &f.ns, "A", a.encode().into_bytes());
    replace(&mut bus, &f.ns, "B", b.encode().into_bytes());
    assert_eq!(okay(&r, 2, fresh.clone()).get("revision").n(), Some(1));
    assert_eq!(okay(&r, 3, fresh_end).get("revision").n(), Some(2));
    let mut newer = a.clone();
    newer.put("revision", num(3));
    newer.put("last_op_id", st("external-newer"));
    let mut event = newer.get("event").clone();
    event.put("revision", num(3));
    newer.put("event", event);
    if let J::Obj(ref mut fields) = newer {
        fields.remove("last_request_fingerprint");
    }
    let mut entries = newer.get("registrations").a().to_vec();
    entries[0].put("tags_bytes", st("{\"cohort\":\"C\"}"));
    entries[0].put("tags", obj(vec![("cohort", st("C"))]));
    newer.put("registrations", arr(entries));
    replace(&mut bus, &f.ns, "A", newer.encode().into_bytes());
    fresh.put("op_id", st("new-stale-revision"));
    assert_eq!(call(&r, 2, fresh.clone()).0, 12);
    fresh.put("op_id", st("new-current-noop"));
    fresh.put("expected_revision", num(3));
    fresh.put("tags_bytes", st("{\"cohort\":\"C\"}"));
    assert_eq!(okay(&r, 2, fresh.clone()).get("revision").n(), Some(3));
    assert_eq!(okay(&r, 2, original.clone()).get("revision").n(), Some(1));
    assert_eq!(get(&r, "A").get("record").get("revision").n(), Some(3));
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charge);
    f.server.take();
    fresh.put("op_id", st("new-unavailable-noop"));
    fresh.put("deadline_ms", num(50));
    let code = call(&r, 2, fresh.clone()).0;
    assert!(matches!(code, 5 | 17 | 1003));
    assert!(
        matches!(call(&r, 2, fresh).0, 5 | 17 | 1003),
        "same refused ID still unavailable, no saved success"
    );
    assert_eq!(okay(&r, 2, original).get("revision").n(), Some(1));
    assert_eq!(health(&r).get("logical_persisted_bytes").n(), charge);
    println!("new warm registration/already-down no-ops refuse inconsistent committed heads with zero new registry charge and unchanged heads; current valid/no-op/stale-revision/unavailable neighbors distinguished; matching recognized historical replay remains revision1 even when current head is3 or unavailable");
}

#[test]
fn warm_eviction_retains_shared_membership_until_native_observation_or_valid_retirement() {
    let mut f = Fixture::new("warm-watch", &[]);
    let r = f.registry();
    let child = owned_child();
    let p = Process::open(child.0.id(), None).unwrap();
    let a = reg(&r, "A", &p, "host", "{}", None).get("record").clone();
    reg(&r, "B", &p, "host", "{}", None);
    let mut invalid = a.clone();
    let mut entries = invalid.get("registrations").a().to_vec();
    entries[0].put("tags", obj(vec![("wrong", num(1))]));
    invalid.put("registrations", arr(entries));
    let pipe = f.pipe.clone();
    let ns = f.ns.clone();
    let fired = Arc::new(AtomicBool::new(false));
    let flag = fired.clone();
    r.set_m3_test_hook(Arc::new(move |phase| {
        if phase == "before_caller_head" && !flag.swap(true, Ordering::SeqCst) {
            let mut bus = Client::connect_pipe(
                std::path::Path::new(&pipe),
                Options::new("watch-conflict", membus::MAX_FRAME),
                d().local,
            )
            .unwrap();
            replace(&mut bus, &ns, "A", invalid.encode().into_bytes());
        }
        Ok(())
    }));
    let mut q = req("register");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(p.pid)),
        ("creation_filetime", num(p.created)),
        ("registration_id", st("host")),
        ("tags_bytes", st("{\"new\":1}")),
        ("expected_revision", num(1)),
        ("op_id", st("warm-watch-conflict")),
    ] {
        q.put(k, v);
    }
    assert_eq!(call(&r, 2, q).0, 1004);
    assert_eq!(r.m3_test_cached_revision("A"), None);
    let mut absent = req("get");
    absent.put("id", st("unrelated-absent"));
    assert_eq!(call(&r, 5, absent).0, 1001);
    assert!(r.m3_test_observes("A", p.pid, p.created));
    assert!(r.m3_test_observes("B", p.pid, p.created));
    assert_eq!(health(&r).get("watcher_handles").n(), Some(1));
    assert_eq!(health(&r).get("observation_memberships").n(), Some(2));
    let mut bus = f.bus();
    let stored = bus
        .get(
            &f.ns,
            &format!("head/{}", hex("A")),
            "before-native-end",
            d(),
        )
        .unwrap()
        .unwrap();
    drop(child);
    r.m3_test_tick();
    assert_eq!(get(&r, "B").get("record").get("state").s(), "down");
    assert_eq!(
        health(&r).get("pending_down_records").n(),
        Some(1),
        "A must remain pending after the shared watcher closes while B settles"
    );
    assert_eq!(health(&r).get("observation_memberships").n(), Some(1));
    assert_eq!(call(&r, 8, req("list")).0, 1004);
    let after = bus
        .get(
            &f.ns,
            &format!("head/{}", hex("A")),
            "unrepaired-native-end",
            d(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(after.version, stored.version);
    assert_eq!(after.bytes, stored.bytes);
    replace(&mut bus, &f.ns, "A", a.encode().into_bytes());
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    assert_eq!(
        get(&r, "A").get("record").get("down_basis").s(),
        "kernel_wait_exact_identity"
    );
    assert_eq!(get(&r, "B").get("record").get("revision").n(), Some(2));
    let next = owned_child();
    let np = Process::open(next.0.id(), None).unwrap();
    reg(&r, "A", &np, "host", "{}", Some(2));
    let mut ended = get(&r, "A").get("record").clone();
    assert_eq!(ended.get("generation").n(), Some(2));
    ended.put("revision", num(4));
    ended.put("state", st("down"));
    ended.put("down_basis", st("caller_reported"));
    ended.put("last_op_id", st("external-end"));
    let mut event = ended.get("event").clone();
    event.put("revision", num(4));
    ended.put("event", event);
    if let J::Obj(ref mut fields) = ended {
        fields.remove("last_request_fingerprint");
    }
    let mut entries = ended.get("registrations").a().to_vec();
    for entry in &mut entries {
        entry.put("state", st("down"));
        entry.put("down_basis", st("caller_reported"));
    }
    ended.put("registrations", arr(entries));
    replace(&mut bus, &f.ns, "A", ended.encode().into_bytes());
    assert_eq!(get(&r, "A").get("record").get("revision").n(), Some(4));
    assert!(!r.m3_test_observes("A", np.pid, np.created));
    drop(next);
    r.m3_test_tick();
    assert_eq!(get(&r, "A").get("record").get("revision").n(), Some(4));
    assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    let live = owned_child();
    let lp = Process::open(live.0.id(), None).unwrap();
    reg(&r, "C", &lp, "host", "{}", None);
    reg(&r, "D", &lp, "host", "{}", None);
    r.m3_test_evict("absent-timer-only");
    f.server.take();
    f.root = f.root.join("fresh-store-absence");
    fs::create_dir_all(&f.root).unwrap();
    f.start(&[]);
    for id in ["C", "D"] {
        let mut missing = req("get");
        missing.put("id", st(id));
        assert_eq!(call(&r, 5, missing).0, 1001);
        assert!(!r.m3_test_observes(id, lp.pid, lp.created));
        if id == "C" {
            assert!(r.m3_test_observes("D", lp.pid, lp.created));
        }
    }
    assert_eq!(health(&r).get("watcher_handles").n(), Some(0));
    println!("actual invalid competing readback evicts cache, unrelated point read preserves exact A/B membership on shared live identity; native end creates A pending before repair while B settles; valid head restoration settles A. New generation and validated registration end retire ownership without stale down. Fresh owned-store epoch confirms C/D absence individually; existing test timer helper defers full reconstruction for that point-read neighbor, old state files retained");
}

#[test]
fn native_retirement_folds_aggregate_without_forging_primary_lifetime() {
    for mode in 0..3 {
        let f = Fixture::new(&format!("aggregate-{mode}"), &[]);
        let r = f.registry();
        let mut host = Some(owned_child());
        let mut launcher = Some(owned_child());
        let hp = Process::open(host.as_ref().unwrap().0.id(), None).unwrap();
        let lp = Process::open(launcher.as_ref().unwrap().0.id(), None).unwrap();
        reg(&r, "A", &hp, "host", "{\"role\":\"host\"}", None);
        let mut q = req("register_launcher");
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(lp.pid)),
            ("creation_filetime", num(lp.created)),
            ("registration_id", st("launcher")),
            ("tags_bytes", st("{\"role\":\"launcher\"}")),
            ("op_id", st("aggregate-launcher")),
        ] {
            q.put(k, v);
        }
        assert_eq!(okay(&r, 4, q).get("revision").n(), Some(2));
        let mut bus = f.bus();
        let old = bus
            .get(
                &f.ns,
                &format!("head/{}", hex("A")),
                "aggregate-before",
                d(),
            )
            .unwrap()
            .unwrap();
        if mode == 0 {
            let mut end = req("unregister");
            for (k, v) in [
                ("id", st("A")),
                ("pid", num(hp.pid)),
                ("creation_filetime", num(hp.created)),
                ("registration_id", st("host")),
                ("expected_revision", num(2)),
                ("op_id", st("withdraw-host")),
            ] {
                end.put(k, v);
            }
            let answer = okay(&r, 3, end);
            assert_eq!(answer.get("record").get("state").s(), "pending");
            assert!(matches!(hp.ended(), Ok(false)));
            drop(launcher.take());
            r.m3_test_tick();
        } else if mode == 1 {
            drop(host.take());
            r.m3_test_tick();
            let committed = bus
                .get(
                    &f.ns,
                    &format!("head/{}", hex("A")),
                    "primary-proof-before",
                    d(),
                )
                .unwrap()
                .unwrap();
            let proved = membus_agent_registry::json::parse_record(
                std::str::from_utf8(&committed.bytes).unwrap(),
            )
            .unwrap();
            assert_eq!(proved.get("down_basis").s(), "kernel_wait_exact_identity");
            assert_eq!(proved.get("process_state").s(), "down");
            assert_eq!(
                proved.get("process").get("creation_filetime").n(),
                Some(hp.created)
            );
            let answer = get(&r, "A");
            assert_eq!(
                answer.get("record").get("state").s(),
                "pending",
                "another live launcher retains pending membership after primary native end"
            );
            assert_eq!(answer.get("record").get("process_state").s(), "down");
            assert!(matches!(lp.ended(), Ok(false)));
            drop(launcher.take());
            r.m3_test_tick();
        } else {
            drop(launcher.take());
            r.m3_test_tick();
            let answer = get(&r, "A");
            assert_eq!(answer.get("record").get("state").s(), "up");
            assert_eq!(answer.get("record").get("process_state").s(), "up");
            assert!(matches!(hp.ended(), Ok(false)));
            drop(host.take());
            r.m3_test_tick();
        }
        let stored = bus
            .get(
                &f.ns,
                &format!("head/{}", hex("A")),
                "aggregate-committed",
                d(),
            )
            .unwrap()
            .unwrap();
        assert!(stored.version > old.version);
        let record =
            membus_agent_registry::json::parse_record(std::str::from_utf8(&stored.bytes).unwrap())
                .unwrap();
        assert_eq!(
            record.get("state").s(),
            "down",
            "all ended contributions must yield committed aggregate down"
        );
        assert_eq!(record.get("revision").n(), Some(4));
        assert!(record
            .get("registrations")
            .a()
            .iter()
            .all(|v| v.get("state").s() == "down"));
        let h = record
            .get("registrations")
            .a()
            .iter()
            .find(|v| v.get("registration_id").s() == "host")
            .unwrap();
        let l = record
            .get("registrations")
            .a()
            .iter()
            .find(|v| v.get("registration_id").s() == "launcher")
            .unwrap();
        assert_eq!(l.get("down_basis").s(), "kernel_wait_exact_identity");
        assert_eq!(record.get("process").get("pid").n(), Some(hp.pid as u64));
        assert_eq!(
            record.get("process").get("creation_filetime").n(),
            Some(hp.created)
        );
        let fresh = get(&r, "A");
        assert_eq!(fresh.get("kv_version").n(), Some(stored.version));
        if mode == 0 {
            assert!(matches!(hp.ended(), Ok(false)));
            assert_eq!(h.get("down_basis").s(), "caller_reported");
            assert_eq!(record.get("process_state").s(), "up");
            assert!(record.get("down_basis").is_null());
            assert_eq!(fresh.get("record").get("process_state").s(), "up");
            assert_eq!(record.get("event").get("kind").s(), "registration-down");
        } else {
            assert_eq!(h.get("down_basis").s(), "kernel_wait_exact_identity");
            assert_eq!(record.get("down_basis").s(), "kernel_wait_exact_identity");
            assert_eq!(record.get("process_state").s(), "down");
            assert_eq!(fresh.get("record").get("process_state").s(), "down");
        }
        assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
        let mut down = req("list");
        down.put("state", st("down"));
        assert_eq!(okay(&r, 8, down).get("records").a()[0].get("id").s(), "A");
        let mut pending = req("list");
        pending.put("state", st("pending"));
        assert_eq!(okay(&r, 8, pending).get("registered").n(), Some(0));
    }
    println!("actual H withdrawal then distinct L native end commits aggregate down while H stays alive; primary native end with live launcher stays pending until launcher ends; launcher-end/live-host stays up. Actual OS head/version, per-contribution bases, primary metadata, freshGET/down-vs-pending queries and settled responsibility checked; no historical head rewrite or stricter import rule");
}

#[test]
fn replacement_during_launcher_pending_advances_host_generation() {
    let replacement_tags = "{ \"replacement\" : true, \"opaque\" : [1e0, \"kept\"] }";
    let expected_replacement_tags = obj(vec![
        ("replacement", J::Bool(true)),
        ("opaque", arr(vec![J::Num("1e0".into()), st("kept")])),
    ]);
    for mode in 0..3 {
        let f = Fixture::new(&format!("replacement-{mode}"), &[]);
        let r = f.registry();
        let host = owned_child();
        let launcher = owned_child();
        let next = owned_child();
        let hp = Process::open(host.0.id(), None).unwrap();
        let lp = Process::open(launcher.0.id(), None).unwrap();
        let np = Process::open(next.0.id(), None).unwrap();
        reg(&r, "A", &hp, "host", "{}", None);
        let mut l = req("register_launcher");
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(lp.pid)),
            ("creation_filetime", num(lp.created)),
            ("registration_id", st("launcher")),
            ("tags_bytes", st("{\"launcher\":true}")),
            ("op_id", st("replacement-launcher")),
        ] {
            l.put(k, v);
        }
        okay(&r, 4, l);
        // A physically live former host remains protected even with a current revision.
        let mut replace = req("register");
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(np.pid)),
            ("creation_filetime", num(np.created)),
            ("registration_id", st("host")),
            ("tags_bytes", st("{\"replacement\":true}")),
            ("expected_revision", num(2)),
            ("op_id", st("live-host-conflict")),
        ] {
            replace.put(k, v);
        }
        assert_eq!(call(&r, 2, replace).0, 12);
        drop(host);
        r.m3_test_tick();
        let mut bus = f.bus();
        let before = bus
            .get(
                &f.ns,
                &format!("head/{}", hex("A")),
                "replacement-before",
                d(),
            )
            .unwrap()
            .unwrap();
        let old =
            membus_agent_registry::json::parse_record(std::str::from_utf8(&before.bytes).unwrap())
                .unwrap();
        assert_eq!(old.get("state").s(), "pending");
        assert_eq!(old.get("revision").n(), Some(3));
        assert_eq!(old.get("generation").n(), Some(1));
        assert!(matches!(lp.ended(), Ok(false)));
        let mut stale = req("register");
        for (k, v) in [
            ("id", st("A")),
            ("pid", num(np.pid)),
            ("creation_filetime", num(np.created)),
            ("registration_id", st("host")),
            ("expected_revision", num(2)),
            ("op_id", st("stale-replacement")),
        ] {
            stale.put(k, v);
        }
        assert_eq!(call(&r, 2, stale).0, 12);
        let name = if mode == 2 { "new-host" } else { "host" };
        let answer = reg(
            &r,
            "A",
            &np,
            name,
            replacement_tags,
            if mode == 0 { Some(3) } else { None },
        );
        let committed = bus
            .get(
                &f.ns,
                &format!("head/{}", hex("A")),
                "replacement-committed",
                d(),
            )
            .unwrap()
            .unwrap();
        assert!(committed.version > before.version);
        let current = membus_agent_registry::json::parse_record(
            std::str::from_utf8(&committed.bytes).unwrap(),
        )
        .unwrap();
        assert_eq!(current.get("generation").n(),Some(2),"replacement must supersede the ended host even when a launcher keeps aggregate pending");
        assert_eq!(current.get("revision").n(), Some(4));
        assert!(
            current.get("down_basis").is_null(),
            "replacement must retire the old primary proof in committed bytes"
        );
        assert_eq!(current.get("process").get("pid").n(), Some(np.pid as u64));
        assert_eq!(
            current.get("process").get("creation_filetime").n(),
            Some(np.created)
        );
        let contributions = current.get("registrations").a();
        assert_eq!(contributions.len(), 2);
        let replaced_host = contributions
            .iter()
            .find(|v| v.get("kind").s() == "host")
            .unwrap();
        assert_eq!(replaced_host.get("registration_id").s(), name);
        assert_eq!(
            replaced_host.get("process").get("pid").n(),
            Some(np.pid as u64)
        );
        assert_eq!(
            replaced_host.get("process").get("creation_filetime").n(),
            Some(np.created)
        );
        assert_eq!(
            replaced_host.get("tags_bytes").s(),
            replacement_tags,
            "committed replacement must preserve exact opaque caller bytes"
        );
        assert_eq!(
            replaced_host.get("tags"),
            &expected_replacement_tags,
            "committed replacement parsed tags must match the independent request object"
        );
        let retained = contributions
            .iter()
            .find(|v| v.get("kind").s() == "launcher")
            .unwrap();
        assert_eq!(
            retained.get("process").get("creation_filetime").n(),
            Some(lp.created)
        );
        assert_eq!(retained.get("tags_bytes").s(), "{\"launcher\":true}");
        assert_eq!(retained.get("registration_id").s(), "launcher");
        assert_eq!(
            contributions
                .iter()
                .filter(|v| v.get("kind").s() == "host")
                .count(),
            1
        );
        assert_eq!(answer.get("record"), &current);
        assert_eq!(get(&r, "A").get("record"), &current);
        drop(launcher);
        r.m3_test_tick();
        assert_eq!(get(&r, "A").get("record").get("state").s(), "up");
        assert_eq!(
            get(&r, "A")
                .get("record")
                .get("process")
                .get("creation_filetime")
                .n(),
            Some(np.created)
        );
        drop(next);
        r.m3_test_tick();
        let final_head = bus
            .get(
                &f.ns,
                &format!("head/{}", hex("A")),
                "replacement-final",
                d(),
            )
            .unwrap()
            .unwrap();
        let ended = membus_agent_registry::json::parse_record(
            std::str::from_utf8(&final_head.bytes).unwrap(),
        )
        .unwrap();
        assert_eq!(ended.get("generation").n(), Some(2));
        assert_eq!(ended.get("state").s(), "down");
        assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    }
    // A genuine first host join supersedes no host generation, even on another identity.
    let f = Fixture::new("initial-launcher-join", &[]);
    let r = f.registry();
    let launcher = owned_child();
    let host = owned_child();
    let lp = Process::open(launcher.0.id(), None).unwrap();
    let hp = Process::open(host.0.id(), None).unwrap();
    let mut q = req("register_launcher");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(lp.pid)),
        ("creation_filetime", num(lp.created)),
        ("registration_id", st("launcher")),
        ("op_id", st("initial-launcher")),
    ] {
        q.put(k, v);
    }
    okay(&r, 4, q);
    assert_eq!(
        reg(&r, "A", &hp, "host", "{}", None)
            .get("record")
            .get("generation")
            .n(),
        Some(1)
    );
    drop(launcher);
    drop(host);
    r.m3_test_tick();
    assert_eq!(health(&r).get("pending_down_records").n(), Some(0));
    println!("actual native host death with live launcher: current-revision, no-revision same-ID and new-ID replacements commit generation2/exact H2/retained L; L death does not down H2, H2 death settles. Live/stale conflicts and true initial launcher-only generation1 join checked through shared SDK committed heads");
}

#[test]
fn noop_launcher_reply_preserves_committed_primary_proof_without_publication() {
    let f = Fixture::new("noop-proof", &[]);
    let r = f.registry();
    let host = owned_child();
    let launcher = owned_child();
    let hp = Process::open(host.0.id(), None).unwrap();
    let lp = Process::open(launcher.0.id(), None).unwrap();
    reg(&r, "A", &hp, "host", "{}", None);
    let mut q = req("register_launcher");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(lp.pid)),
        ("creation_filetime", num(lp.created)),
        ("registration_id", st("launcher")),
        ("tags_bytes", st("{ \"opaque\": [1, 2] }")),
        ("op_id", st("noop-launcher-initial")),
    ] {
        q.put(k, v);
    }
    okay(&r, 4, q.clone());
    drop(host);
    r.m3_test_tick();
    let mut bus = f.bus();
    let key = format!("head/{}", hex("A"));
    let before = bus.get(&f.ns, &key, "noop-before", d()).unwrap().unwrap();
    let committed = json_record(&before.bytes);
    assert_eq!(committed.get("revision").n(), Some(3));
    assert_eq!(committed.get("state").s(), "pending");
    assert_eq!(
        committed.get("down_basis").s(),
        "kernel_wait_exact_identity"
    );
    assert_eq!(committed.get("process_state").s(), "down");
    let inventory = |bus: &mut Client<Pipe>| {
        let token = bus
            .snapshot_open(&f.ns, "noop-inventory-open", d())
            .unwrap();
        let page = bus
            .scan_prefix(&f.ns, "", &token, &[], 128, 65536, "noop-inventory", d())
            .unwrap();
        assert!(page.done);
        bus.snapshot_release(&f.ns, &token, "noop-inventory-release", d())
            .unwrap();
        page.items
            .into_iter()
            .map(|(key, v)| (key, v.version, v.bytes))
            .collect::<Vec<_>>()
    };
    let initial_inventory = inventory(&mut bus);
    q.put("op_id", st("noop-launcher-new-operation"));
    let response = okay(&r, 4, q.clone());
    assert_eq!(
        response.get("record"),
        &committed,
        "no-op reply must retain the committed primary proof"
    );
    assert_eq!(response.get("revision").n(), Some(3));
    assert_eq!(response.get("achieved_ack").s(), "os");
    let replay = okay(&r, 4, q);
    assert_eq!(replay, response);
    assert_eq!(get(&r, "A").get("record"), &committed);
    let after = bus.get(&f.ns, &key, "noop-after", d()).unwrap().unwrap();
    assert_eq!(after.version, before.version);
    assert_eq!(after.bytes, before.bytes);
    assert_eq!(
        inventory(&mut bus),
        initial_inventory,
        "no new head or envelope publication"
    );
    println!("new-op no-op, replay and fresh GET equal raw committed revision3 with primary death proof; exact backing version/bytes and whole namespace inventory unchanged");
    drop(launcher);
}

#[test]
fn unregister_clears_down_basis_on_up_and_preserves_kernel_proof_on_down() {
    // Part 1: unregistering launcher while host remains "up" must NOT attach down_basis to the live record
    let f = Fixture::new("unreg-basis", &[]);
    let r = f.registry();
    let host = owned_child();
    let launcher = owned_child();
    let hp = Process::open(host.0.id(), None).unwrap();
    let lp = Process::open(launcher.0.id(), None).unwrap();
    reg(&r, "A", &hp, "host", "{}", None);
    let mut ql = req("register_launcher");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(lp.pid)),
        ("creation_filetime", num(lp.created)),
        ("registration_id", st("launcher")),
        ("op_id", st("unreg-basis-launcher")),
    ] {
        ql.put(k, v);
    }
    okay(&r, 4, ql);
    let mut ul = req("unregister");
    for (k, v) in [
        ("id", st("A")),
        ("pid", num(lp.pid)),
        ("creation_filetime", num(lp.created)),
        ("registration_id", st("launcher")),
        ("op_id", st("unreg-launcher-while-host-up")),
    ] {
        ul.put(k, v);
    }
    let after_ul = okay(&r, 3, ul);
    assert_eq!(after_ul.get("record").get("state").s(), "up");
    assert!(
        after_ul.get("record").get("down_basis").is_null(),
        "live 'up' record must not carry down_basis after unregistering sibling contribution"
    );

    // Part 2: host kernel-dies -> record has kernel_wait_exact_identity;
    // unregistering remaining launcher must preserve authoritative kernel_* proof!
    let host2 = owned_child();
    let launcher2 = owned_child();
    let hp2 = Process::open(host2.0.id(), None).unwrap();
    let lp2 = Process::open(launcher2.0.id(), None).unwrap();
    reg(&r, "B", &hp2, "host", "{}", None);
    let mut ql2 = req("register_launcher");
    for (k, v) in [
        ("id", st("B")),
        ("pid", num(lp2.pid)),
        ("creation_filetime", num(lp2.created)),
        ("registration_id", st("launcher")),
        ("op_id", st("unreg-basis-launcher2")),
    ] {
        ql2.put(k, v);
    }
    okay(&r, 4, ql2);
    drop(host2);
    r.m3_test_tick();
    let mid = get(&r, "B");
    assert_eq!(mid.get("record").get("state").s(), "pending");
    assert_eq!(
        mid.get("record").get("down_basis").s(),
        "kernel_wait_exact_identity"
    );
    let mut ul2 = req("unregister");
    for (k, v) in [
        ("id", st("B")),
        ("pid", num(lp2.pid)),
        ("creation_filetime", num(lp2.created)),
        ("registration_id", st("launcher")),
        ("op_id", st("unreg-launcher2-after-kernel-down")),
    ] {
        ul2.put(k, v);
    }
    let after_ul2 = okay(&r, 3, ul2);
    assert_eq!(after_ul2.get("record").get("state").s(), "down");
    assert_eq!(
        after_ul2.get("record").get("down_basis").s(),
        "kernel_wait_exact_identity",
        "unregister must preserve authoritative kernel_* down_basis proof"
    );
    drop(host);
    drop(launcher);
    drop(launcher2);
}

fn json_record(bytes: &[u8]) -> J {
    membus_agent_registry::json::parse_record(std::str::from_utf8(bytes).unwrap()).unwrap()
}
