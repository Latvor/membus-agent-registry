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
    fn try_stop(&mut self) -> std::io::Result<()> {
        if self.1 {
            return Ok(());
        }
        if self.0.try_wait()?.is_none() {
            self.0.kill()?;
        }
        let status = self.0.wait()?;
        self.1 = true;
        println!("owned service {} directly waited: {status}", self.0.id());
        Ok(())
    }
    fn stop(&mut self) {
        self.try_stop().unwrap();
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        if let Err(error) = self.try_stop() {
            eprintln!(
                "owned service {} stop/wait unresolved: {error}",
                self.0.id()
            );
        }
    }
}
fn deadline() -> Deadline {
    Deadline {
        unix_ms: membus::now_ms() + 5000,
        local: Instant::now() + Duration::from_secs(5),
    }
}
fn try_connect_store(pipe: &str) -> Result<StoreClient<membus::pipe_io::Pipe>, String> {
    if !pipe.starts_with(r"\\.\pipe\") || pipe.len() <= r"\\.\pipe\".len() {
        return Err("explicit Windows named-pipe endpoint required before SDK entry".into());
    }
    let mut options = Options::new("registry-diagnostic-receiver", 512 * 1024);
    options.scans = true;
    options.subscriptions = true;
    let client = StoreClient::connect_pipe(Path::new(pipe), options, deadline().local)
        .map_err(|error| error.to_string())?;
    if !client.negotiated().scans || !client.negotiated().subscriptions {
        return Err("required scan/subscription capabilities unavailable".into());
    }
    Ok(client)
}
fn connect_store(pipe: &str) -> StoreClient<membus::pipe_io::Pipe> {
    try_connect_store(pipe).unwrap()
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
fn get_result(c: &mut Client, id: &str) -> std::io::Result<J> {
    let mut q = request("get");
    q.put("id", st(id));
    c.exchange(5, &q)
}
fn get(c: &mut Client, id: &str) -> J {
    get_result(c, id).unwrap()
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
fn try_cancel(c: &mut Client, pipe: &str, ns: &str, subscription: &J) -> Result<J, String> {
    let text = subscription.get("subscription").s();
    let mut token = [0; 16];
    for (i, b) in token.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    let mut store = try_connect_store(pipe)?; // New read connection, not a mutation retry.
    let before = store
        .subscription_status(ns, &token, "before-retained-cancel", deadline())
        .map_err(|error| error.to_string())?;
    let mut q = request("unsubscribe");
    q.put("subscription", st(text));
    c.exchange(11, &q).map_err(|error| error.to_string())?;
    let after = store
        .subscription_status(ns, &token, "after-retained-cancel", deadline())
        .map_err(|error| error.to_string())?;
    if after.active {
        return Err("retained known token still active after acknowledged cancellation".into());
    }
    Ok(obj(vec![
        ("before_active", J::Bool(before.active)),
        ("after_active", J::Bool(after.active)),
    ]))
}
fn cancel(c: &mut Client, pipe: &str, ns: &str, subscription: &J) -> J {
    try_cancel(c, pipe, ns, subscription).unwrap()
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
        ("exact_snapshot_release_acknowledged", J::Bool(true)), ("lookup_absent", J::Bool(true)),
        ("mutations_sent", num(0)), ("subscriptions_created", num(0)),
        ("scope", st("actual existing endpoint; empty caller-owned namespace only; no production data or capacity conclusion"))]);
    write_json(root, "READONLY_RESULT.json", &report);
    println!("{}", report.encode());
}
struct Identity {
    role: String,
    pid: u32,
    created: u64,
    id: String,
    first_input: usize,
}
fn eligible(pid: u32, created: u64) -> Result<Process, String> {
    let process = Process::open(pid, Some(created))
        .map_err(|e| format!("exact generation unavailable: {e}"))?;
    match process.ended() {
        Ok(false) => Ok(process),
        Ok(true) => Err("exact generation ended".into()),
        Err(e) => Err(format!("exact generation observation unavailable: {e}")),
    }
}
fn input_rows(input: &J) -> (Vec<Identity>, Vec<J>, Vec<usize>, bool) {
    let mut unique: Vec<Identity> = Vec::new();
    let mut rows = Vec::new();
    let mut associations = Vec::new();
    let mut conflict = false;
    for (index, item) in input.a().iter().enumerate() {
        let role = item.get("role").s();
        assert!(
            !role.is_empty()
                && role.len() <= 64
                && role.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
        let pid = u32::try_from(item.get("pid").n().unwrap()).unwrap();
        let created: u64 = item.get("creation_filetime").s().parse().unwrap();
        let id = format!("runtime-diagnostic/{role}/{created}");
        let mut row = obj(vec![
            ("input_index", num(index)),
            ("role", st(role)),
            ("pid", num(pid)),
            ("creation_filetime", num(created)),
            ("id", st(&id)),
        ]);
        if let Some(found) = unique.iter().position(|v| v.id == id) {
            let earlier = &unique[found];
            if earlier.pid == pid && earlier.created == created && earlier.role == role {
                row.put("duplicate_of_input_index", num(earlier.first_input));
            } else {
                row.put("conflicts_with_input_index", num(earlier.first_input));
                conflict = true;
            }
            associations.push(found);
        } else {
            associations.push(unique.len());
            unique.push(Identity {
                role: role.into(),
                pid,
                created,
                id,
                first_input: index,
            });
        }
        rows.push(row);
    }
    (unique, rows, associations, conflict)
}
fn contribution(record: &J) -> Option<&J> {
    let mut matching = record
        .get("registrations")
        .a()
        .iter()
        .filter(|v| v.get("registration_id").s() == "runtime-diagnostic");
    let first = matching.next()?;
    if matching.next().is_some() {
        None
    } else {
        Some(first)
    }
}
struct UpdateBinding {
    id: String,
    head_key: String,
    pid: u32,
    created: u64,
    generation: u64,
    revision: u64,
    kv_version: u64,
    daemon_epoch: u64,
    store_epoch: u64,
    tags: String,
}
fn update_record(binding: &UpdateBinding, record: &J) -> Result<(), &'static str> {
    if record.get("id").s() != binding.id {
        return Err("other_head");
    }
    if record
        .get("revision")
        .n()
        .is_some_and(|v| v > binding.revision)
    {
        return Err("later_target_transition");
    }
    if record.get("revision").n() != Some(binding.revision) {
        return Err("update_revision");
    }
    if record.get("generation").n() != Some(binding.generation) {
        return Err("generation");
    }
    if record.get("process").get("pid").n() != Some(u64::from(binding.pid))
        || record.get("process").get("creation_filetime").n() != Some(binding.created)
    {
        return Err("exact_process_identity");
    }
    if record.get("last_op_id").s() != "pilot-receiving-update" {
        return Err("operation_identity");
    }
    let c = contribution(record).ok_or("contribution_identity")?;
    if c.get("process").get("pid").n() != Some(u64::from(binding.pid))
        || c.get("process").get("creation_filetime").n() != Some(binding.created)
    {
        return Err("contribution_process_identity");
    }
    if c.get("tags_bytes").s() != binding.tags {
        return Err("requested_tags_not_observed");
    }
    Ok(())
}
fn bind_update(
    target: (&str, &Process),
    prior: &J,
    head_key: &str,
    tags: &str,
    subscription: &J,
    ack: &J,
    committed: &J,
) -> Result<UpdateBinding, &'static str> {
    let (id, process) = target;
    let revision = prior
        .get("revision")
        .n()
        .and_then(|v| v.checked_add(1))
        .ok_or("revision_limit")?;
    let binding = UpdateBinding {
        id: id.into(),
        head_key: head_key.into(),
        pid: process.pid,
        created: process.created,
        generation: prior.get("generation").n().ok_or("generation")?,
        revision,
        kv_version: committed
            .get("kv_version")
            .n()
            .filter(|v| *v > 0)
            .ok_or("binding_version_unavailable")?,
        daemon_epoch: subscription.get("epoch").n().ok_or("daemon_epoch")?,
        store_epoch: subscription.get("store_epoch").n().ok_or("store_epoch")?,
        tags: tags.into(),
    };
    if ack.get("achieved_ack").s() != "os" || ack.get("revision").n() != Some(revision) {
        return Err("update_acknowledgment");
    }
    update_record(&binding, ack.get("record"))?;
    if committed.get("epoch").n() != Some(binding.daemon_epoch)
        || committed.get("store_epoch").n() != Some(binding.store_epoch)
    {
        return Err("binding_epoch_changed");
    }
    update_record(&binding, committed.get("record"))?;
    Ok(binding)
}
fn check_update(binding: &UpdateBinding, hint: &Change, current: &J) -> Result<(), &'static str> {
    if hint.key != binding.head_key || current.get("record").get("id").s() != binding.id {
        return Err("other_head");
    }
    if hint.version < binding.kv_version {
        return Err("older_same_head_hint");
    }
    if hint.version > binding.kv_version {
        return Err("later_target_transition");
    }
    if current.get("epoch").n() != Some(binding.daemon_epoch)
        || current.get("store_epoch").n() != Some(binding.store_epoch)
    {
        return Err("binding_epoch_changed");
    }
    match current.get("kv_version").n() {
        Some(v) if v == binding.kv_version => (),
        Some(v) if v > binding.kv_version => return Err("later_target_transition"),
        Some(_) => return Err("committed_version_before_update"),
        None => return Err("binding_version_unavailable"),
    }
    update_record(binding, current.get("record"))
}
fn read_until(sink: &mut pipe_io::Pipe, bytes: &mut [u8], until: Instant) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "update receive budget",
            ));
        }
        sink.timeout(left.as_millis().max(1).min(u128::from(u32::MAX)) as u32);
        let n = sink.read(&mut bytes[offset..])?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        offset += n;
    }
    Ok(())
}
fn receive_until(sink: &mut pipe_io::Pipe, until: Instant) -> std::io::Result<Change> {
    let mut length = [0; 4];
    read_until(sink, &mut length, until)?;
    let n = u32::from_le_bytes(length) as usize;
    if n > 65536 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; n];
    read_until(sink, &mut body, until)?;
    Change::decode(&body).map_err(|e| std::io::Error::other(e.to_string()))
}
fn update_controls(
    binding: &UpdateBinding,
    hint: &Change,
    current: &J,
    old_tags: &str,
    old_hint: &Change,
    other: Option<(&str, &J)>,
) -> J {
    assert_eq!(check_update(binding, hint, current), Ok(()));
    let mut controls = vec![obj(vec![
        ("case", st("actual_matching_update")),
        ("accepted", J::Bool(true)),
    ])];
    if let Some((other_key, other_answer)) = other {
        let mut wrong_hint = hint.clone();
        wrong_hint.key = other_key.into();
        wrong_hint.version = other_answer.get("kv_version").n().unwrap();
        assert_eq!(
            check_update(binding, &wrong_hint, other_answer),
            Err("other_head")
        );
        controls.push(obj(vec![
            ("case", st("other_actual_head_neighbor")),
            ("rejection", st("other_head")),
        ]));
    } else {
        controls.push(obj(vec![
            ("case", st("other_actual_head_neighbor")),
            ("not_exercised", st("requires a distinct admitted head")),
        ]));
    }
    let mut stale = current.clone();
    let mut record = stale.get("record").clone();
    let mut registrations = record.get("registrations").a().to_vec();
    for c in &mut registrations {
        if c.get("registration_id").s() == "runtime-diagnostic" {
            c.put("tags_bytes", st(old_tags));
            c.put("tags", parse(old_tags).unwrap());
        }
    }
    record.put("registrations", arr(registrations));
    let mut fingerprint = parse(record.get("last_request_fingerprint").s()).unwrap();
    fingerprint.put("tags_bytes", st(old_tags));
    record.put("last_request_fingerprint", st(fingerprint.encode()));
    stale.put("record", record);
    assert_eq!(
        check_update(binding, hint, &stale),
        Err("requested_tags_not_observed")
    );
    controls.push(obj(vec![
        ("case", st("coherent_stale_raw_tags_neighbor")),
        ("rejection", st("requested_tags_not_observed")),
    ]));
    let mut older = hint.clone();
    assert_eq!(old_hint.key, binding.head_key);
    assert!(old_hint.version > 0 && old_hint.version < binding.kv_version);
    older.version = old_hint.version;
    assert_eq!(
        check_update(binding, &older, current),
        Err("older_same_head_hint")
    );
    controls.push(obj(vec![
        ("case", st("older_same_head_hint_current_record_neighbor")),
        ("rejection", st("older_same_head_hint")),
        ("actual_earlier_head_version", num(old_hint.version)),
    ]));
    obj(vec![("scope", st("controlled typed neighbors execute the same checker; no control is a published mutation or native adoption")), ("cases", arr(controls))])
}
fn pilot(
    resident: &Path,
    registry: &Path,
    identities: &Path,
    root: &Path,
    watch_seconds: u64,
) -> bool {
    assert!((1..=300).contains(&watch_seconds));
    let input = parse(&fs::read_to_string(identities).unwrap()).unwrap();
    assert!(
        !input.a().is_empty() && input.a().len() <= 5,
        "explicit bounded identity input, at most five"
    );
    fs::create_dir(root).expect("fresh owned pilot directory required");
    let (unique, rows, associations, conflicting) = input_rows(&input);
    if conflicting {
        write_json(
            root,
            "PILOT_RESULT.json",
            &obj(vec![
                ("disposition", st("conflicting_input")),
                ("success", J::Bool(false)),
                ("encounters", arr(rows)),
                ("owned_services_started", J::Bool(false)),
                ("confirmed_enrollments", num(0)),
                (
                    "scope",
                    st("input conflict; no service or enrollment attempted"),
                ),
            ]),
        );
        return false;
    }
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
    let mut distinct_encounters = Vec::new();
    let mut admitted = Vec::new();
    for entry in &unique {
        let role = entry.role.as_str();
        let pid = entry.pid;
        let created = entry.created;
        let id = entry.id.clone();
        let mut encounter = obj(vec![
            ("role", st(role)),
            ("pid", num(pid)),
            ("creation_filetime", num(created)),
            ("id", st(&id)),
        ]);
        match eligible(pid, created) {
            Ok(process) => {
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
                    ("op_id", st(format!("pilot-enroll-{role}-{pid}-{created}"))),
                ]);
                match c.exchange(2, &q) {
                    Ok(answer) => {
                        assert_eq!(answer.get("record").get("id").s(), id);
                        assert_eq!(
                            answer.get("record").get("process").get("pid").n(),
                            Some(u64::from(pid))
                        );
                        assert_eq!(answer.get("achieved_ack").s(), "os");
                        assert_eq!(
                            answer
                                .get("record")
                                .get("process")
                                .get("creation_filetime")
                                .n(),
                            Some(created)
                        );
                        assert_eq!(
                            contribution(answer.get("record"))
                                .unwrap()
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
            Err(error) => encounter.put("not_enrolled", st(error)),
        }
        distinct_encounters.push(encounter);
    }
    let encounters: Vec<J> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let mut outcome = distinct_encounters[associations[index]].clone();
            outcome.put("input_index", num(index));
            outcome.put("distinct_input_index", num(associations[index]));
            if let Some(first) = row.get("duplicate_of_input_index").n() {
                outcome.put("duplicate_of_input_index", num(first));
            }
            outcome
        })
        .collect();
    if admitted.is_empty() {
        let mut terminal = obj(vec![("disposition", st("zero_confirmed_enrollments")),
            ("success", J::Bool(false)), ("confirmed_enrollments", num(0)),
            ("input_rows", num(rows.len())), ("distinct_requested_heads", num(unique.len())),
            ("encounters", arr(encounters)), ("namespace", st(&ns)),
            ("store_population", st("unknown; unconfirmed or uncertain enrollment does not establish an empty Store"))]);
        let mut errors = Vec::new();
        match Client::connect(&endpoint, 5000) {
            Ok(mut cleanup) => match try_cancel(&mut cleanup, &store_pipe, &ns, &sub) {
                Ok(status) => terminal.put("known_subscription_cancellation", status),
                Err(error) => errors.push(st(format!(
                    "known subscription cancellation unresolved: {error}"
                ))),
            },
            Err(error) => errors.push(st(format!("cleanup connection unavailable: {error}"))),
        }
        if let Err(error) = daemon.try_stop() {
            errors.push(st(format!("Registry stop/wait unresolved: {error}")));
        }
        if let Err(error) = server.try_stop() {
            errors.push(st(format!("Store stop/wait unresolved: {error}")));
        }
        terminal.put(
            "owned_services_directly_stopped_waited",
            J::Bool(daemon.1 && server.1),
        );
        terminal.put("cleanup_errors", arr(errors));
        write_json(root, "PILOT_RESULT.json", &terminal);
        println!("zero confirmed enrollments; terminal descriptions retained; no READY or empty-Store claim");
        return false;
    }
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
        ("input_rows", num(rows.len())), ("distinct_requested_heads", num(unique.len())),
        ("confirmed_enrollments", num(admitted.len())), ("encounters", arr(encounters)), ("counts", counts), ("by_process", by_process),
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
    let mut update_qualified = false;
    let mut unrelated = Vec::new();
    for (id, process) in &admitted {
        if !matches!(process.ended(), Ok(false)) {
            continue;
        }
        let current = get(&mut c, id);
        let old_tags = contribution(current.get("record"))
            .unwrap()
            .get("tags_bytes")
            .s()
            .to_owned();
        let mut tags = parse(&old_tags).unwrap();
        tags.put("scope", st("diagnostic-receiving"));
        let tags = tags.encode();
        let q = obj(vec![
            ("op", st("register")),
            ("id", st(id)),
            ("pid", num(process.pid)),
            ("creation_filetime", num(process.created)),
            ("registration_id", st("runtime-diagnostic")),
            ("tags_bytes", st(&tags)),
            (
                "expected_revision",
                current.get("record").get("revision").clone(),
            ),
            ("op_id", st("pilot-receiving-update")),
        ]);
        match c.exchange(2, &q) {
            Ok(ack) => {
                ready.put("post_restart_update_ack", ack.clone());
                let committed = match get_result(&mut c, id) {
                    Ok(answer) => answer,
                    Err(error) => {
                        post_restart_wake = st(format!("inconclusive binding read: {error}"));
                        break;
                    }
                };
                let head_key = &hints
                    .iter()
                    .find(|(_, answer)| answer.get("record").get("id").s() == id)
                    .unwrap()
                    .0
                    .key;
                let binding = match bind_update(
                    (id, process),
                    current.get("record"),
                    head_key,
                    &tags,
                    &second_sub,
                    &ack,
                    &committed,
                ) {
                    Ok(binding) => binding,
                    Err(reason) => {
                        ready.put("post_restart_binding_read", committed);
                        post_restart_wake = st(format!("inconclusive update binding: {reason}"));
                        break;
                    }
                };
                ready.put(
                    "post_restart_update_binding",
                    obj(vec![
                        ("id", st(&binding.id)),
                        ("head_key", st(&binding.head_key)),
                        ("pid", num(binding.pid)),
                        ("creation_filetime", num(binding.created)),
                        ("generation", num(binding.generation)),
                        ("revision", num(binding.revision)),
                        ("kv_version", num(binding.kv_version)),
                        ("daemon_epoch", num(binding.daemon_epoch)),
                        ("store_epoch", num(binding.store_epoch)),
                        ("registration_id", st("runtime-diagnostic")),
                        ("op_id", st("pilot-receiving-update")),
                        ("tags_bytes", st(&binding.tags)),
                    ]),
                );
                ready.put("post_restart_binding_read", committed);
                // Connection establishment retains the separate outer Job bound.
                // Once connected, new frame reads have an absolute five-second
                // budget; each accepted public reconciliation has its own 5s bound.
                second_sink.connect().unwrap();
                let receive_end = Instant::now() + Duration::from_secs(5);
                loop {
                    let hint = match receive_until(&mut second_sink, receive_end) {
                        Ok(hint) => hint,
                        Err(error) => {
                            post_restart_wake =
                                st(format!("inconclusive bounded update receive: {error}"));
                            break;
                        }
                    };
                    if Instant::now() >= receive_end {
                        post_restart_wake = st("inconclusive update receive budget exhausted");
                        break;
                    }
                    let answer = match c.reconcile_hint(&second_sub, &hint) {
                        Ok(answer) => answer,
                        Err(error) => {
                            post_restart_wake =
                                st(format!("inconclusive current-head reconciliation: {error}"));
                            break;
                        }
                    };
                    match check_update(&binding, &hint, &answer) {
                        Ok(()) => {
                            ready.put(
                                "post_restart_update_hint",
                                obj(vec![("key", st(&hint.key)), ("version", num(hint.version))]),
                            );
                            let other = admitted.iter().find(|(other_id, _)| other_id != id).map(
                                |(other_id, _)| {
                                    let key = hints
                                        .iter()
                                        .find(|(_, a)| a.get("record").get("id").s() == other_id)
                                        .unwrap()
                                        .0
                                        .key
                                        .clone();
                                    (key, get(&mut c, other_id))
                                },
                            );
                            ready.put(
                                "update_oracle_controls",
                                update_controls(
                                    &binding,
                                    &hint,
                                    &answer,
                                    &old_tags,
                                    &hints
                                        .iter()
                                        .find(|(_, a)| a.get("record").get("id").s() == id)
                                        .unwrap()
                                        .0,
                                    other.as_ref().map(|(key, value)| (key.as_str(), value)),
                                ),
                            );
                            post_restart_wake = answer;
                            update_qualified = true;
                            break;
                        }
                        Err(reason @ ("other_head" | "older_same_head_hint")) => {
                            unrelated.push(obj(vec![
                                ("reason", st(reason)),
                                ("key", st(&hint.key)),
                                ("version", num(hint.version)),
                                ("answer", answer),
                            ]));
                        }
                        Err(reason) => {
                            post_restart_wake = obj(vec![
                                ("inconclusive", st(reason)),
                                ("key", st(&hint.key)),
                                ("version", num(hint.version)),
                                ("answer", answer),
                            ]);
                            break;
                        }
                    }
                }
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
    ready.put("metadata_update_qualified", J::Bool(update_qualified));
    ready.put("unrelated_or_older_update_hints", arr(unrelated));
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
    ready.put("disposition", st("completed_bounded_diagnostics"));
    write_json(root, "PILOT_RESULT.json", &ready);
    println!("bounded actual producer pilot completed: {} current diagnostic heads; owned services stopped; outer Job receipt required", admitted.len());
    true
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    match args.get(1).and_then(|s| s.to_str()) {
        Some("readonly") if args.len() == 4 => readonly(args[2].to_str().unwrap(), Path::new(&args[3])),
        Some("pilot") if args.len() == 7 => {
            if !pilot(Path::new(&args[2]), Path::new(&args[3]), Path::new(&args[4]), Path::new(&args[5]), args[6].to_str().unwrap().parse().unwrap()) {
                std::process::exit(2);
            }
        },
        _ => panic!("readonly EXISTING_PIPE NEW_REPORT_DIR | pilot RESIDENT_EXE REGISTRY_EXE IDENTITY_JSON NEW_OWNED_DIR WATCH_SECONDS"),
    }
}
