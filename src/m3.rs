//! Registry-owned derived views over committed heads, never a second store.
use super::*;
use membus::{
    client::{Client, Deadline, Options},
    pipe_io::Pipe,
};
use std::{collections::BTreeMap, path::Path};

const RECORDS: usize = 2000;
const BYTES: usize = 16 * 1024 * 1024;
const VIEW_BYTES: usize = 32 * 1024 * 1024;
const VIEW_LIMIT: usize = 8;
const VIEW_TTL: Duration = Duration::from_secs(30);

struct View {
    at: Instant,
    unix_ms: u64,
    query: String,
    records: Vec<J>,
    bytes: usize,
    up: usize,
    unknown: usize,
}
pub(super) struct Views {
    views: HashMap<String, View>,
    serial: u64,
    pub complete: bool,
    pub last_error: u16,
    pub refresh_after: Instant,
}
impl Default for Views {
    fn default() -> Self {
        Self {
            views: HashMap::new(),
            serial: 0,
            complete: false,
            last_error: 0,
            refresh_after: Instant::now(),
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
fn connect(path: &str, until: Instant, subscriptions: bool) -> Result<Client<Pipe>, u16> {
    let mut options = Options::new("registry-m3", membus::MAX_FRAME);
    options.scans = true;
    options.subscriptions = subscriptions;
    Client::connect_pipe(Path::new(path), options, until).map_err(kv_code)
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
fn validate(id: &str, record: &J) -> Result<(), u16> {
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
            || !matches!(parse(r.get("tags_bytes").s()), Ok(J::Obj(_)))
        {
            return Err(1004);
        }
    }
    Ok(())
}
fn heads(pipe: &str, ns: &str, until: Instant) -> Result<HashMap<String, (u64, J)>, u16> {
    let mut c = connect(pipe, until, false)?;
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
                let record = parse(std::str::from_utf8(&v.bytes).map_err(|_| 1004u16)?)
                    .map_err(|_| 1004u16)?;
                let id = record.get("id").s().to_owned();
                validate(&id, &record)?;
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
        (Ok(v), Ok(())) => Ok(v),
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
    pub(super) fn rebuild(&self, s: &mut State, until: Instant) -> Result<(), u16> {
        let records = heads(&self.kv_pipe, &self.namespace, until)?;
        // No partial scan replaces a previously useful cache or its watchers.
        s.records = records;
        prune(s);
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
                    Ok(p) if p.created != identity.1 || matches!(p.ended(), Ok(true)) => {
                        dead.entry(identity).or_default().push(id.clone());
                    }
                    Err(e) if e.raw_os_error() == Some(87) => {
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
            s.pending_down.insert(identity, ids);
        }
        s.m3.complete = true;
        s.m3.last_error = 0;
        s.m3.refresh_after = Instant::now() + Duration::from_secs(60);
        Ok(())
    }
    pub(super) fn m3_dispatch(
        &self,
        s: &mut State,
        opcode: u8,
        request: &J,
        until: Instant,
    ) -> Result<J, u16> {
        if opcode == 10 || opcode == 11 {
            let mut c = connect(&self.kv_pipe, until, true)?;
            if opcode == 11 {
                let token = unhex(request.get("subscription").s())?;
                c.unsubscribe(&self.namespace, &token, "registry-unsubscribe", d(until)?)
                    .map_err(kv_code)?;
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
            // This order matters. The caller already owns/listens on the endpoint;
            // notifications between subscribe and this snapshot must be buffered.
            let snapshot = self.m3_dispatch(s, 8, &obj(vec![("op", st("list"))]), until);
            match snapshot {
                Ok(snapshot) => Ok(obj(vec![
                    ("subscription", st(hex(&sub.token))),
                    ("store_epoch", num(c.negotiated().epoch)),
                    ("epoch", num(self.epoch)),
                    ("snapshot_required", J::Bool(true)),
                    ("snapshot", snapshot),
                    ("hint_protocol", st("membus.change/1")),
                    ("namespace", st(&self.namespace)),
                    ("coverage", st("registered_only")),
                ])),
                Err(e) => {
                    let cleanup = Instant::now() + Duration::from_millis(250);
                    let _ = c.unsubscribe(
                        &self.namespace,
                        &sub.token,
                        "registry-subscribe-abort",
                        d(cleanup)?,
                    );
                    Err(e)
                }
            }
        } else {
            let mut query = request.clone();
            if let J::Obj(ref mut fields) = query {
                for k in ["cursor", "deadline_ms"] {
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
                    let mut tags: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
                    for (i, r) in rows.iter().enumerate() {
                        for v in r.get("registrations").a() {
                            if let Ok(J::Obj(fields)) = parse(v.get("tags_bytes").s()) {
                                for name in fields.keys() {
                                    if let Some(raw) =
                                        json::member_bytes(v.get("tags_bytes").s(), name)
                                            .map_err(|_| 1004u16)?
                                    {
                                        tags.entry((name.clone(), raw.to_owned()))
                                            .or_default()
                                            .push(i);
                                    }
                                }
                            }
                        }
                    }
                    let indexes = tags
                        .get(&(field.clone(), bytes.clone()))
                        .cloned()
                        .unwrap_or_default();
                    rows = rows
                        .into_iter()
                        .enumerate()
                        .filter(|(i, _)| indexes.contains(i))
                        .map(|(_, r)| r)
                        .collect();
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
                    .filter(|r| r.get("state").s() == "up" && r.get("process_state").s() == "up")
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
                    let n = r.encode().len();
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
            let next = if opcode != 9 && offset + rows.len() < view.records.len() {
                st(format!("{token}:{}", offset + rows.len()))
            } else {
                J::Null
            };
            Ok(obj(vec![
                ("records", arr(rows)),
                ("snapshot", st(token)),
                ("cursor", next.clone()),
                ("complete", J::Bool(true)),
                ("more", J::Bool(!next.is_null())),
                ("snapshot_unix_ms", num(view.unix_ms)),
                ("epoch", num(self.epoch)),
                ("coverage", st("registered_only")),
                ("registered", num(view.records.len())),
                ("up", num(view.up)),
                ("unknown", num(view.unknown)),
                ("machine_complete", J::Bool(false)),
                ("snapshot_age_ms", num(view.at.elapsed().as_millis())),
            ]))
        }
    }
}
