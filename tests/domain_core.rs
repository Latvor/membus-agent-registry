//! Offline core registry domain, error-mapping, and background polling tests.
use membus::client::{Error, Refusal};
use membus_agent_registry::{
    json::{arr, num, obj, st},
    testing::{
        default_registration_id, kv_code, pending_down_len, poll_once, retry_after_is_future,
        seed_cached_record, seed_pending_down,
    },
    Registry,
};
use std::time::{Duration, Instant};

#[test]
fn shared_backend_errors_keep_committed_pending_and_unknown_distinct() {
    for code in [12, 19, 16, 17] {
        let r = Refusal {
            code,
            name: "fixture".into(),
            transient: code != 12,
        };
        assert_eq!(kv_code(Error::Refused(r)), code);
    }
    let uncertain = |cause| Error::Uncertain {
        epoch: 7,
        operation_id: "original-caller-id".into(),
        cause: Box::new(cause),
    };
    assert_eq!(
        kv_code(uncertain(Error::Protocol("wrong achieved ack"))),
        16
    );
    assert_eq!(
        kv_code(uncertain(Error::Transport(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "owned timeout"
        )))),
        17
    );
    assert_eq!(
        kv_code(uncertain(Error::Refused(Refusal {
            code: 17,
            name: "pending_timeout_uncertain".into(),
            transient: true
        }))),
        17
    );
    assert_eq!(kv_code(Error::Protocol("read association")), 1003);
}

#[test]
fn omitted_registration_id_defaults_match_cli_for_launcher_and_host() {
    assert_eq!(default_registration_id("register_launcher", ""), "launcher");
    assert_eq!(default_registration_id("register", ""), "caller");
    assert_eq!(default_registration_id("unregister", ""), "caller");
    assert_eq!(
        default_registration_id("register_launcher", "custom"),
        "custom"
    );
}

#[test]
fn pid_above_u32_max_rejected_before_process_open() {
    let r = Registry::new(
        r"\\.\pipe\membus-agent-registry-nonexistent-pid-test".into(),
        "test".into(),
    );
    let overflow_pid = (1u64 << 32) + std::process::id() as u64;
    // Seed cache so load() hits cache without backend I/O and reaches PID validation directly.
    let mut rec = obj(vec![
        ("id", st("agent-a")),
        ("generation", num(1)),
        ("revision", num(1)),
        ("state", st("down")),
        ("process_state", st("down")),
        (
            "process",
            obj(vec![("pid", num(1)), ("creation_filetime", num(1))]),
        ),
        ("registrations", arr(vec![])),
    ]);
    rec.put("epoch", num(r.epoch));
    rec.put(
        "event",
        obj(vec![
            ("kind", st("agent-down")),
            (
                "delivery",
                st("committed_head_hint; socket_delivery_not_receipt"),
            ),
            ("revision", num(1)),
        ]),
    );
    rec.put("last_op_id", st("seed"));
    seed_cached_record(&r, "agent-a", 1, rec);

    let req = obj(vec![
        ("op", st("register")),
        ("id", st("agent-a")),
        ("pid", num(overflow_pid)),
        ("op_id", st("op-overflow")),
        ("deadline_ms", num(250)),
    ]);
    let (code, body) = r.dispatch(2, req.encode().as_bytes());
    assert_eq!(code, 1002);
    assert_eq!(body.get("error").s(), "process_unknown");
}

#[test]
fn poll_breaks_on_first_discharge_failure_and_preserves_remaining() {
    let r = Registry::new(
        r"\\.\pipe\membus-agent-registry-nonexistent-poll-test".into(),
        "test".into(),
    );
    let ids: Vec<String> = (0..5u32).map(|i| format!("agent-{i}")).collect();
    let entries: Vec<((u32, u64), &str, &'static str)> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| ((1000 + i as u32, 9999u64), id.as_str(), "kernel_wait_exact_identity"))
        .collect();
    seed_pending_down(&r, &entries);

    let started = Instant::now();
    poll_once(&r);
    let elapsed = started.elapsed();

    assert_eq!(
        pending_down_len(&r),
        5,
        "all 5 pending records must remain queued after breaking on first failure"
    );
    assert!(
        retry_after_is_future(&r),
        "retry_after must be set after backend failure"
    );
    assert!(
        elapsed < Duration::from_millis(1200),
        "poll() should break on first failure instead of spinning N*500ms (elapsed={elapsed:?})"
    );
}

#[cfg(windows)]
#[test]
fn poll_blocking_on_slow_backend_does_not_starve_foreground_health() {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            n: *const u16,
            mode: u32,
            flags: u32,
            instances: u32,
            out: u32,
            input: u32,
            timeout: u32,
            security: *mut c_void,
        ) -> Handle;
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pipe_name = format!(
        r"\\.\pipe\membus-agent-registry-poll-nonstarve-{}-{nonce}",
        std::process::id()
    );
    let wide: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            3 | 0x80000 | 0x40000000,
            8,
            1,
            65536,
            65536,
            1000,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(raw as isize, -1, "CreateNamedPipeW failed");
    let mut server =
        membus_agent_registry::pipe_io::Pipe::new(unsafe { File::from_raw_handle(raw) }, 5000);
    let connected = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let c_flag = connected.clone();
    let r_flag = release.clone();
    let server_thread = std::thread::spawn(move || {
        if server.connect().is_ok() {
            c_flag.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !r_flag.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        drop(server);
    });
    let r = Registry::new(pipe_name, "test".into());
    let poller_reg = r.clone();
    let poller = std::thread::spawn(move || {
        poll_once(&poller_reg);
    });
    let wait_until = Instant::now() + Duration::from_secs(2);
    while !connected.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < wait_until,
            "poll() did not connect to stalled backend pipe"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // poll() is now blocked waiting for HELLO reply (up to 2s).
    // Foreground health with a short 100ms budget must still succeed immediately.
    let req = obj(vec![("op", st("health")), ("deadline_ms", num(100))]);
    let started = Instant::now();
    let (code, body) = r.dispatch(6, req.encode().as_bytes());
    let elapsed = started.elapsed();
    release.store(true, Ordering::SeqCst);
    let _ = server_thread.join();
    let _ = poller.join();
    assert_eq!(code, 0, "health failed while poll() blocked: {body:?}");
    assert!(
        elapsed < Duration::from_millis(100),
        "foreground health starved while poll() blocked in IPC (elapsed={elapsed:?})"
    );
}
