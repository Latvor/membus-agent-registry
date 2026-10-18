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
#[path = "../src/pipe_io.rs"]
mod pipe_io;
#[path = "../src/transport.rs"]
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
    let mut q = req("register");
    for (k, v) in [
        ("id", st(id)),
        ("pid", num(p.pid)),
        ("creation_filetime", num(p.created)),
        ("registration_id", st(registration)),
        ("tags_bytes", st(tags)),
        (
            "op_id",
            st(format!("{id}-{registration}-{tags}-{revision:?}")),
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
    let mut client = membus_agent_registry::client::Client::connect(&service, 5000).unwrap();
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
    let other = f.registry();
    reg(&other, "A", &me, "host", "{\"new\":2}", Some(1));
    listener.connect().unwrap();
    let old = receive(&mut listener);
    assert_eq!(
        client
            .reconcile_hint(&sub, &old)
            .unwrap()
            .get("record")
            .get("revision")
            .n(),
        Some(2)
    );
    reg(&other, "A", &me, "host", "{\"new\":3}", Some(2));
    let new = receive(&mut listener);
    assert_eq!(
        client
            .reconcile_hint(&sub, &new)
            .unwrap()
            .get("record")
            .get("revision")
            .n(),
        Some(3)
    );
    assert_eq!(
        client
            .reconcile_hint(&sub, &old)
            .unwrap()
            .get("record")
            .get("revision")
            .n(),
        Some(3)
    );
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
