//! Registry-owned derived views over committed heads, never a second store.
use super::*;
use membus::client::Deadline;
use std::collections::BTreeMap;

const RECORDS: usize = 2000;
const BYTES: usize = 16 * 1024 * 1024;
const VIEW_BYTES: usize = 32 * 1024 * 1024;
const VIEW_LIMIT: usize = 8;
const VIEW_TTL: Duration = Duration::from_secs(30);
/// Bound the actual promised wrappers plus worst later internal diagnostics.
pub(super) fn representation(id: &str, namespace: &str, record: &J) -> Result<(), u16> {
    if json::parse_record(&record.encode()).is_err() {
        return Err(7);
    }
    fn widen(j: &mut J, k: &str, value: J) {
        if j.get(k).encode().len() < value.encode().len() {
            j.put(k, value);
        }
    }
    let mut worst = record.clone();
    for field in ["revision", "epoch", "generation"] {
        widen(&mut worst, field, num(u64::MAX));
    }
    widen(&mut worst, "state", st("unknown"));
    widen(&mut worst, "process_state", st("unknown"));
    widen(
        &mut worst,
        "down_basis",
        st("caller_reported; process lifetime independent"),
    );
    let internal = format!(
        "kernel-down:{}:{}:{}:{}:{}:{}",
        u64::MAX,
        u32::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        key(id)
    );
    widen(
        &mut worst,
        "last_op_id",
        st("w".repeat(internal.len().max(6 * 128))),
    );
    let mut event = worst.get("event").clone();
    if !matches!(event, J::Obj(_)) {
        event = obj(vec![]);
    }
    widen(&mut event, "kind", st("registration-down"));
    widen(
        &mut event,
        "delivery",
        st("committed_head_hint; socket_delivery_not_receipt"),
    );
    widen(&mut event, "revision", num(u64::MAX));
    widen(&mut worst, "event", event);
    let mut values = worst.get("registrations").a().to_vec();
    for v in &mut values {
        widen(v, "state", st("down"));
        widen(v, "process_state", st("unknown"));
        widen(v, "down_basis", st("kernel_creation_time_mismatch"));
    }
    worst.put("registrations", arr(values));
    if worst.encode().len() > MAX_FRAME - 2048 {
        return Err(7);
    }
    let query = obj(vec![
        ("records", arr(vec![worst.clone()])),
        ("snapshot", st(format!("{}-{}", u64::MAX, u64::MAX))),
        (
            "cursor",
            st(format!("{}-{}:{}", u64::MAX, u64::MAX, u64::MAX)),
        ),
        ("complete", J::Bool(true)),
        ("more", J::Bool(false)),
        ("snapshot_unix_ms", num(u64::MAX)),
        ("snapshot_age_ms", num(u128::MAX)),
        ("epoch", num(u64::MAX)),
        ("store_epoch", num(u64::MAX)),
        ("registered", num(RECORDS)),
        ("up", num(RECORDS)),
        ("unknown", num(RECORDS)),
        ("coverage", st("registered_only")),
        ("machine_complete", J::Bool(false)),
    ]);
    let subscription = obj(vec![
        ("subscription", st("f".repeat(32))),
        ("store_epoch", num(u64::MAX)),
        ("epoch", num(u64::MAX)),
        ("snapshot_required", J::Bool(true)),
        ("snapshot", query),
        ("hint_protocol", st("membus.change/1")),
        ("namespace", st(namespace)),
        ("coverage", st("registered_only")),
    ]);
    let get = obj(vec![
        ("record", worst),
        ("epoch", num(u64::MAX)),
        ("kv_version", num(u64::MAX)),
        ("store_epoch", num(u64::MAX)),
        ("coverage", st("registered_only")),
    ]);
    for body in [subscription, get] {
        let encoded = body.encode();
        if encoded.len() + 15 > MAX_FRAME || json::parse_response(&encoded).is_err() {
            return Err(7);
        }
    }
    Ok(())
}

struct View {
    at: Instant,
    unix_ms: u64,
    query: String,
    records: Vec<J>,
    bytes: usize,
    up: usize,
    unknown: usize,
    store_epoch: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SubscriptionOwner {
    HandedOff,
    InFlight,
    Cleanup,
}
pub(super) fn reply_token(response: &J) -> Result<[u8; 16], u16> {
    unhex(response.get("subscription").s())
}
pub(super) fn arm_handoff(s: &mut State, response: &J) {
    if let Ok(token) = reply_token(response) {
        s.m3.subscriptions
            .insert(token, SubscriptionOwner::InFlight);
    }
}
pub(super) struct Views {
    views: HashMap<String, View>,
    serial: u64,
    pub complete: bool,
    pub last_error: u16,
    pub refresh_after: Instant,
    pub store_epoch: u64,
    pub down_error: u16,
    pub(super) subscriptions: HashMap<[u8; 16], SubscriptionOwner>,
    pub(super) cleanup_after: Instant,
}
impl Default for Views {
    fn default() -> Self {
        Self {
            views: HashMap::new(),
            serial: 0,
            complete: false,
            last_error: 0,
            refresh_after: Instant::now(),
            store_epoch: 0,
            down_error: 0,
            subscriptions: HashMap::new(),
            cleanup_after: Instant::now(),
        }
    }
}
fn d(until: Instant) -> Result<Deadline, u16> {
    let left = until.checked_duration_since(Instant::now()).ok_or(5u16)?;
    Ok(Deadline {
        unix_ms: membus::now_ms().saturating_add(left.as_millis() as u64),
        local: until,
    })
}
fn connect(path: &str, until: Instant, subscriptions: bool) -> Result<backend::Kv, u16> {
    backend::Kv::connect_m3(path, until, subscriptions).map_err(kv_code)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}
fn unhex(s: &str) -> Result<[u8; 16], u16> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(3);
    }
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| 3u16)?;
    }
    Ok(out)
}
pub(super) fn validate(id: &str, record: &J) -> Result<(), u16> {
    if id.is_empty()
        || id.len() > 384
        || record.get("id").s() != id
        || number(record, "revision") == 0
        || number(record, "generation") == 0
        || !matches!(
            record.get("state").s(),
            "up" | "down" | "pending" | "unknown"
        )
        || !matches!(record.get("registrations"), J::Arr(_))
    {
        return Err(1004);
    }
    for r in record.get("registrations").a() {
        if !matches!(r.get("state").s(), "up" | "down")
            || !matches!(r.get("kind").s(), "host" | "launcher")
            || r.get("registration_id").s().is_empty()
            || r.get("registration_id").s().len() > 128
            || number(r.get("process"), "pid") == 0
            || number(r.get("process"), "pid") > u32::MAX as u64
            || number(r.get("process"), "creation_filetime") == 0
            || r.get("tags_bytes").s().len() > MAX_TAGS
            || !matches!(r.get("tags"), J::Obj(_))
        {
            return Err(1004);
        }
        let parsed = parse(r.get("tags_bytes").s()).map_err(|_| 1004u16)?;
        if &parsed != r.get("tags") {
            return Err(1004);
        }
    }
    Ok(())
}
pub(super) fn fetch_heads(
    pipe: &str,
    ns: &str,
    until: Instant,
) -> Result<(u64, HashMap<String, (u64, J)>), u16> {
    let mut kv = connect(pipe, until, false)?;
    let epoch = kv.epoch();
    let c = kv.client_mut();
    let token = c
        .snapshot_open(ns, "registry-rebuild-open", d(until)?)
        .map_err(kv_code)?;
    let result = (|| {
        let mut cursor = Vec::new();
        let mut bytes = 0usize;
        let mut result = HashMap::new();
        let mut previous = String::new();
        loop {
            let page = c
                .scan_prefix(
                    ns,
                    "head/",
                    &token,
                    &cursor,
                    128,
                    1024 * 1024,
                    "registry-rebuild-page",
                    d(until)?,
                )
                .map_err(kv_code)?;
            for (k, v) in page.items {
                bytes = bytes.checked_add(k.len() + v.bytes.len()).ok_or(1004u16)?;
                if result.len() >= RECORDS || bytes > BYTES || k <= previous {
                    return Err(1004);
                }
                let record =
                    json::parse_record(std::str::from_utf8(&v.bytes).map_err(|_| 1004u16)?)
                        .map_err(|_| 1004u16)?;
                let id = record.get("id").s().to_owned();
                validate(&id, &record)?;
                representation(&id, ns, &record).map_err(|_| 1004u16)?;
                if k != format!("head/{}", key(&id)) || result.contains_key(&id) {
                    return Err(1004);
                }
                previous = k;
                result.insert(id, (v.version, record));
            }
            if page.done {
                break;
            }
            cursor = page.cursor;
        }
        Ok(result)
    })();
    // Release even after a page error, with a distinct bounded cleanup budget.
    let release_until = Instant::now() + Duration::from_millis(250);
    let release = if c.is_usable() {
        c.snapshot_release(ns, &token, "registry-rebuild-release", d(release_until)?)
            .map_err(kv_code)
    } else {
        Err(1003)
    };
    match (result, release) {
        (Err(e), _) => Err(e),
        (Ok(_), Err(e)) => Err(e),
        (Ok(v), Ok(())) => Ok((epoch, v)),
    }
}
pub(super) fn fetch_head_entry(
    pipe: &str,
    ns: &str,
    id: &str,
    until: Instant,
) -> Result<(u64, Option<(u64, J, usize)>), u16> {
    let mut kv = backend::Kv::connect_read(pipe, until).map_err(kv_code)?;
    let epoch = kv.epoch();
    let value = kv
        .client_mut()
        .get(
            ns,
            &format!("head/{}", key(id)),
            "registry-current-head",
            d(until)?,
        )
        .map_err(kv_code)?;
    if let Some(v) = value {
        if v.bytes.len() > MAX_FRAME - 128 {
            return Err(1004);
        }
        let r = json::parse_record(std::str::from_utf8(&v.bytes).map_err(|_| 1004u16)?)
            .map_err(|_| 1004u16)?;
        validate(id, &r)?;
        representation(id, ns, &r).map_err(|_| 1004u16)?;
        Ok((epoch, Some((v.version, r, v.bytes.len()))))
    } else {
        Ok((epoch, None))
    }
}
fn project(mut record: J) -> J {
    let mut registrations = record.get("registrations").a().to_vec();
    for r in &mut registrations {
        put(r, "process_state", st(physical(ident(r.get("process")))));
    }
    let process_state = if pid(record.get("process")) == 0 {
        "unknown"
    } else {
        physical(ident(record.get("process")))
    };
    put(&mut record, "process_state", st(process_state));
    put(&mut record, "registrations", arr(registrations));
    record
}
impl Registry {
    pub(super) fn apply_rebuild(
        &self,
        s: &mut State,
        epoch: u64,
        records: HashMap<String, (u64, J)>,
    ) -> Result<(), u16> {
        check_observations(
            s.pending_down
                .iter()
                .flat_map(|(identity, ids)| ids.iter().map(move |id| (*identity, id.as_str())))
                .chain(records.iter().flat_map(|(id, (_, record))| {
                    record
                        .get("registrations")
                        .a()
                        .iter()
                        .filter(|v| v.get("state").s() == "up")
                        .map(move |v| (ident(v.get("process")), id.as_str()))
                })),
        )?;
        // No partial scan replaces a previously useful cache or its watchers.
        s.records = records;
        s.generation = s.generation.wrapping_add(1);
        prune(s, true);
        let mut live = Vec::new();
        let mut dead: HashMap<(u32, u64), Vec<String>> = HashMap::new();
        for (id, (_, r)) in &s.records {
            for v in r
                .get("registrations")
                .a()
                .iter()
                .filter(|v| v.get("state").s() == "up")
            {
                let identity = ident(v.get("process"));
                match Process::open(identity.0, None) {
                    Ok(p) if p.created == identity.1 && matches!(p.ended(), Ok(false)) => {
                        live.push((id.clone(), p))
                    }
                    Ok(p) if p.created != identity.1 => {
                        s.pending_basis
                            .entry((identity, id.clone()))
                            .or_insert("kernel_creation_time_mismatch");
                        dead.entry(identity).or_default().push(id.clone());
                    }
                    Ok(p) if matches!(p.ended(), Ok(true)) => {
                        s.pending_basis
                            .entry((identity, id.clone()))
                            .or_insert("kernel_wait_exact_identity");
                        dead.entry(identity).or_default().push(id.clone());
                    }
                    Err(e) if e.raw_os_error() == Some(87) => {
                        s.pending_basis
                            .entry((identity, id.clone()))
                            .or_insert("kernel_process_absent");
                        dead.entry(identity).or_default().push(id.clone());
                    }
                    _ => {} // unknown never becomes a down mutation
                }
            }
        }
        for (id, p) in live {
            Self::attach(s, &id, p);
        }
        for (identity, ids) in dead {
            let pending = s.pending_down.entry(identity).or_default();
            pending.extend(ids);
            pending.sort();
            pending.dedup();
        }
        s.m3.store_epoch = epoch;
        s.m3.complete = true;
        s.m3.last_error = 0;
        s.m3.refresh_after = Instant::now() + Duration::from_secs(60);
        Ok(())
    }
    pub(super) fn rebuild(&self, s: &mut State, until: Instant) -> Result<(), u16> {
        let (epoch, records) = fetch_heads(&self.kv_pipe, &self.namespace, until)?;
        self.apply_rebuild(s, epoch, records)
    }
    pub(super) fn apply_head_entry(
        &self,
        s: &mut State,
        id: &str,
        entry: Option<(u64, J, usize)>,
    ) -> Result<(), u16> {
        if let Some((version, r, byte_len)) = entry {
            let retained: usize = s
                .records
                .iter()
                .filter(|(name, _)| name.as_str() != id)
                .map(|(_, (_, r))| r.encode().len())
                .sum();
            if (!s.records.contains_key(id) && s.records.len() >= RECORDS)
                || retained + byte_len > 32 * 1024 * 1024
            {
                return Err(7);
            }
            s.records.insert(id.into(), (version, r));
        } else {
            s.records.remove(id);
            retire_watch_id(s, id);
        }
        s.generation = s.generation.wrapping_add(1);
        prune(s, false);
        Ok(())
    }
    pub(super) fn fresh_head(&self, s: &mut State, id: &str, until: Instant) -> Result<u64, u16> {
        let (epoch, entry) = fetch_head_entry(&self.kv_pipe, &self.namespace, id, until)?;
        self.apply_head_entry(s, id, entry)?;
        Ok(epoch)
    }
    pub(super) fn cleanup_subscriptions_unlocked(&self) {
        let owed = {
            let mut s = self.state.lock().unwrap();
            if Instant::now() < s.m3.cleanup_after {
                return;
            }
            s.m3.cleanup_after = Instant::now() + Duration::from_secs(5);
            s.m3.subscriptions
                .iter()
                .filter(|(_, owner)| **owner == SubscriptionOwner::Cleanup)
                .map(|(t, _)| *t)
                .collect::<Vec<_>>()
        };
        if owed.is_empty() {
            return;
        }
        let until = Instant::now() + Duration::from_millis(250);
        let Ok(mut kv) = connect(&self.kv_pipe, until, true) else {
            return;
        };
        let epoch = kv.epoch();
        let mut removable = Vec::new();
        for token in owed {
            if u64::from_le_bytes(token[..8].try_into().unwrap()) != epoch {
                removable.push(token);
                continue;
            }
            let Ok(deadline) = d(until) else {
                break;
            };
            if self.m3_seam("before_cancel").is_err() {
                continue;
            }
            match kv
                .client_mut()
                .unsubscribe(&self.namespace, &token, "registry-cleanup", deadline)
            {
                Ok(()) => removable.push(token),
                Err(membus::client::Error::Refused(r)) if r.code == 24 => removable.push(token),
                _ => {}
            }
        }
        if !removable.is_empty() {
            let mut s = self.state.lock().unwrap();
            for token in removable {
                if s.m3.subscriptions.get(&token) == Some(&SubscriptionOwner::Cleanup) {
                    s.m3.subscriptions.remove(&token);
                }
            }
        }
    }
    pub(super) fn subscription_health(s: &State) -> (usize, usize) {
        (
            s.m3.subscriptions.len(),
            s.m3.subscriptions
                .values()
                .filter(|v| **v == SubscriptionOwner::Cleanup)
                .count(),
        )
    }
    pub(super) fn m3_dispatch(
        &self,
        s: &mut State,
        opcode: u8,
        request: &J,
        until: Instant,
    ) -> Result<J, u16> {
        if opcode == 10 || opcode == 11 {
            let mut kv = connect(&self.kv_pipe, until, true)?;
            let epoch = kv.epoch();
            let c = kv.client_mut();
            s.m3.subscriptions
                .retain(|token, _| u64::from_le_bytes(token[..8].try_into().unwrap()) == epoch);
            if opcode == 10 && s.m3.subscriptions.len() >= 64 {
                return Err(7);
            }
            if opcode == 11 {
                let token = unhex(request.get("subscription").s())?;
                if let Some(owed) = s.m3.subscriptions.get_mut(&token) {
                    *owed = SubscriptionOwner::Cleanup;
                }
                self.m3_seam("before_cancel")?;
                c.unsubscribe(&self.namespace, &token, "registry-unsubscribe", d(until)?)
                    .map_err(kv_code)?;
                s.m3.subscriptions.remove(&token);
                return Ok(obj(vec![("coverage", st("registered_only"))]));
            }
            let sub = c
                .subscribe(
                    &self.namespace,
                    "head/",
                    request.get("endpoint").s(),
                    "registry-subscribe",
                    d(until)?,
                )
                .map_err(kv_code)?;
            s.m3.subscriptions
                .insert(sub.token, SubscriptionOwner::Cleanup);
            // This order matters. The caller already owns/listens on the endpoint;
            // notifications between subscribe and this snapshot must be buffered.
            let snapshot = self
                .m3_seam("after_subscribe")
                .and_then(|_| self.m3_dispatch(s, 8, &obj(vec![("op", st("list"))]), until))
                .and_then(|snapshot| {
                    if snapshot.get("store_epoch").n() != Some(epoch) {
                        Err(1004)
                    } else {
                        Ok(snapshot)
                    }
                });
            match snapshot {
                Ok(snapshot) => {
                    s.m3.subscriptions
                        .insert(sub.token, SubscriptionOwner::HandedOff);
                    Ok(obj(vec![
                        ("subscription", st(hex(&sub.token))),
                        ("store_epoch", num(epoch)),
                        ("epoch", num(self.epoch)),
                        ("snapshot_required", J::Bool(true)),
                        ("snapshot", snapshot),
                        ("hint_protocol", st("membus.change/1")),
                        ("namespace", st(&self.namespace)),
                        ("coverage", st("registered_only")),
                    ]))
                }
                Err(e) => {
                    let cleanup = Instant::now() + Duration::from_millis(250);
                    if self
                        .m3_seam("before_cancel")
                        .and_then(|_| {
                            c.unsubscribe(
                                &self.namespace,
                                &sub.token,
                                "registry-subscribe-abort",
                                d(cleanup)?,
                            )
                            .map_err(kv_code)
                        })
                        .is_ok()
                    {
                        s.m3.subscriptions.remove(&sub.token);
                    }
                    Err(e)
                }
            }
        } else {
            let mut query = request.clone();
            if let J::Obj(ref mut fields) = query {
                for k in ["cursor", "deadline_ms", "op_id"] {
                    fields.remove(k);
                }
            }
            let query = query.encode();
            s.m3.views.retain(|_, v| v.at.elapsed() < VIEW_TTL);
            let raw_cursor = request.get("cursor").s();
            if !request.get("cursor").is_null() && !matches!(request.get("cursor"), J::Str(_)) {
                return Err(3);
            }
            let (token, offset) = if raw_cursor.is_empty() {
                self.rebuild(s, until).map_err(|e| {
                    s.m3.complete = false;
                    s.m3.last_error = e;
                    e
                })?;
                let mut rows: Vec<_> = s
                    .records
                    .values()
                    .map(|(_, r)| project(r.clone()))
                    .collect();
                rows.sort_by(|a, b| a.get("id").s().cmp(b.get("id").s()));
                // Derived indexes are scoped to this immutable committed snapshot.
                let mut by_process: BTreeMap<(u32, u64), Vec<usize>> = BTreeMap::new();
                for (i, r) in rows.iter().enumerate() {
                    for v in r.get("registrations").a() {
                        by_process
                            .entry(ident(v.get("process")))
                            .or_default()
                            .push(i);
                    }
                }
                if opcode == 7 {
                    let p = request
                        .get("pid")
                        .n()
                        .filter(|p| *p > 0 && *p <= u32::MAX as u64)
                        .ok_or(3u16)? as u32;
                    let creation = request
                        .get("creation_filetime")
                        .n()
                        .filter(|v| *v > 0)
                        .ok_or(3u16)?;
                    let indexes = by_process.get(&(p, creation)).cloned().unwrap_or_default();
                    rows = rows
                        .into_iter()
                        .enumerate()
                        .filter(|(i, _)| indexes.contains(i))
                        .map(|(_, r)| r)
                        .collect();
                }
                let mut live_tags = None;
                if !request.get("tag_key").is_null() {
                    let field = match request.get("tag_key") {
                        J::Str(s) => s,
                        _ => return Err(3),
                    };
                    let bytes = match request.get("tag_value_bytes") {
                        J::Str(s) => s,
                        _ => return Err(3),
                    };
                    parse(bytes).map_err(|_| 3u16)?;
                    let mut tags: BTreeMap<String, Vec<usize>> = BTreeMap::new();
                    let mut live = std::collections::HashSet::new();
                    for (i, r) in rows.iter().enumerate() {
                        for v in r.get("registrations").a() {
                            d(until)?;
                            if let Some(raw) = json::member_bytes(v.get("tags_bytes").s(), field)
                                .map_err(|_| 1004u16)?
                            {
                                tags.entry(raw.to_owned()).or_default().push(i);
                                if raw == bytes
                                    && v.get("state").s() == "up"
                                    && v.get("process_state").s() == "up"
                                {
                                    live.insert(r.get("id").s().to_owned());
                                }
                            }
                        }
                    }
                    let indexes = tags.get(bytes).cloned().unwrap_or_default();
                    rows = rows
                        .into_iter()
                        .enumerate()
                        .filter(|(i, _)| indexes.contains(i))
                        .map(|(_, r)| r)
                        .collect();
                    live_tags = Some(live);
                } else if !request.get("tag_value_bytes").is_null() {
                    return Err(3);
                }
                if !request.get("state").is_null() {
                    let state = request.get("state").s();
                    if !matches!(state, "up" | "down" | "pending" | "unknown") {
                        return Err(3);
                    }
                    rows.retain(|r| r.get("state").s() == state);
                }
                if opcode == 7 && rows.is_empty() {
                    return Err(1001);
                }
                let up = rows
                    .iter()
                    .filter(|r| {
                        r.get("state").s() == "up"
                            && r.get("process_state").s() == "up"
                            && live_tags
                                .as_ref()
                                .is_none_or(|ids| ids.contains(r.get("id").s()))
                    })
                    .count();
                let unknown = rows
                    .iter()
                    .filter(|r| r.get("process_state").s() == "unknown")
                    .count();
                let bytes = rows.iter().map(|r| r.encode().len()).sum();
                if s.m3.views.len() >= VIEW_LIMIT
                    || s.m3.views.values().map(|v| v.bytes).sum::<usize>() + bytes > VIEW_BYTES
                {
                    return Err(7);
                }
                s.m3.serial = s.m3.serial.checked_add(1).ok_or(7u16)?;
                let token = format!("{}-{}", self.epoch, s.m3.serial);
                s.m3.views.insert(
                    token.clone(),
                    View {
                        at: Instant::now(),
                        unix_ms: membus::now_ms(),
                        store_epoch: s.m3.store_epoch,
                        query: query.clone(),
                        records: rows,
                        bytes,
                        up,
                        unknown,
                    },
                );
                (token, 0)
            } else {
                let (token, offset) = raw_cursor.rsplit_once(':').ok_or(3u16)?;
                (
                    token.to_string(),
                    offset.parse::<usize>().map_err(|_| 3u16)?,
                )
            };
            let view = s.m3.views.get(&token).ok_or(1004u16)?;
            if view.query != query || offset > view.records.len() {
                return Err(3);
            }
            let limit = match request.get("limit") {
                J::Null => 128,
                v => v.n().filter(|v| *v > 0 && *v <= 128).ok_or(3u16)? as usize,
            };
            let mut rows = Vec::new();
            let mut bytes = 0;
            if opcode != 9 {
                for r in view.records.iter().skip(offset).take(limit) {
                    let n = r.encode().len() + 1;
                    if bytes + n > MAX_FRAME - 2048 {
                        break;
                    }
                    bytes += n;
                    rows.push(r.clone());
                }
            }
            if opcode != 9 && rows.is_empty() && offset < view.records.len() {
                return Err(4);
            }
            let build = |rows: &[J]| -> J {
                let next = if opcode != 9 && offset + rows.len() < view.records.len() {
                    st(format!("{token}:{}", offset + rows.len()))
                } else {
                    J::Null
                };
                obj(vec![
                    ("records", arr(rows.to_vec())),
                    ("snapshot", st(token.clone())),
                    ("cursor", next.clone()),
                    ("complete", J::Bool(true)),
                    ("more", J::Bool(!next.is_null())),
                    ("snapshot_unix_ms", num(view.unix_ms)),
                    ("epoch", num(self.epoch)),
                    ("store_epoch", num(view.store_epoch)),
                    ("coverage", st("registered_only")),
                    ("registered", num(view.records.len())),
                    ("up", num(view.up)),
                    ("unknown", num(view.unknown)),
                    ("machine_complete", J::Bool(false)),
                    ("snapshot_age_ms", num(view.at.elapsed().as_millis())),
                ])
            };
            let mut response = build(&rows);
            while opcode != 9 && crate::reply(opcode, 0, 0, &response).len() > MAX_FRAME + 4 {
                if rows.pop().is_none() {
                    return Err(4);
                }
                if rows.is_empty() && offset < view.records.len() {
                    return Err(4);
                }
                response = build(&rows);
            }
            Ok(response)
        }
    }
}
