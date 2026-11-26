//! Registry-owned derived views over committed heads, never a second store.
use super::{
    check_observations, ident, key, number, physical, pid, prune, put, retire_watch_id, Registry,
    State,
};
use crate::{
    boundaries::{
        backend::{self, kv_code},
        native::Process,
    },
    protocol::{
        json::{self, arr, num, obj, parse, st, J},
        reply, ERR_CAPACITY, ERR_DEADLINE, ERR_INCOMPLETE, ERR_MALFORMED, ERR_NOT_REGISTERED,
        ERR_TOO_LARGE, ERR_UNAVAILABLE, MAX_FRAME, MAX_TAGS, OP_BY_PROCESS, OP_COUNTS, OP_LIST,
        OP_SUBSCRIBE, OP_UNSUBSCRIBE,
    },
};
use membus::client::Deadline;
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

pub const RECORDS: usize = 2000;
const BYTES: usize = 16 * 1024 * 1024;
const VIEW_BYTES: usize = 32 * 1024 * 1024;
pub const VIEW_LIMIT: usize = 8;
const VIEW_TTL: Duration = Duration::from_secs(30);
pub const MAX_PAGE_LIMIT: usize = 128;
pub const SUBSCRIPTION_LIMIT: usize = 64;
const KV_ERR_SUBSCRIPTION_MISSING: u16 = 24;
const WIN32_ERROR_INVALID_PARAMETER: i32 = 87;

/// Typed M3 wire operations handled by this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum M3Op {
    ByProcess,
    List,
    Summary,
    Subscribe,
    Unsubscribe,
}

impl M3Op {
    pub fn from_opcode(opcode: u8) -> Option<Self> {
        match opcode {
            OP_BY_PROCESS => Some(Self::ByProcess),
            OP_LIST => Some(Self::List),
            OP_COUNTS => Some(Self::Summary),
            OP_SUBSCRIBE => Some(Self::Subscribe),
            OP_UNSUBSCRIBE => Some(Self::Unsubscribe),
            _ => None,
        }
    }
}

/// Paginated row-returning view operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewOp {
    ByProcess,
    List,
}

impl ViewOp {
    pub fn opcode(self) -> u8 {
        match self {
            Self::ByProcess => OP_BY_PROCESS,
            Self::List => OP_LIST,
        }
    }
}

/// Distinguishes snapshot-query semantics across row views and summary-only counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKind {
    ByProcess,
    List,
    Summary,
}

impl From<ViewOp> for QueryKind {
    fn from(op: ViewOp) -> Self {
        match op {
            ViewOp::ByProcess => Self::ByProcess,
            ViewOp::List => Self::List,
        }
    }
}

/// Extracts the originating membus store epoch from a 16-byte subscription token.
///
/// The membus resident encodes each subscription token as two little-endian `u64`
/// words: `[store_epoch: u64 LE, sequence: u64 LE]`. `membus` does not expose a
/// public epoch accessor on `[u8; 16]`, so this helper isolates that wire-token
/// prefix invariant in one place.
pub fn subscription_token_epoch(token: &[u8; 16]) -> u64 {
    let mut epoch_bytes = [0u8; 8];
    epoch_bytes.copy_from_slice(&token[..8]);
    u64::from_le_bytes(epoch_bytes)
}

/// Bound the actual promised wrappers plus worst later internal diagnostics.
pub(super) fn representation(id: &str, namespace: &str, record: &J) -> Result<(), u16> {
    if json::parse_record(&record.encode()).is_err() {
        return Err(ERR_CAPACITY);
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
        return Err(ERR_CAPACITY);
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
            return Err(ERR_CAPACITY);
        }
    }
    Ok(())
}

pub struct View {
    pub at: Instant,
    pub unix_ms: u64,
    pub query: String,
    pub records: Vec<J>,
    pub bytes: usize,
    pub up: usize,
    pub unknown: usize,
    pub store_epoch: u64,
}

/// TTL- and memory-bounded cache of derived query snapshots.
#[derive(Default)]
pub struct ViewCache {
    entries: HashMap<String, View>,
    serial: u64,
}

impl ViewCache {
    fn evict_expired(&mut self) {
        self.entries.retain(|_, v| v.at.elapsed() < VIEW_TTL);
    }

    fn get(&self, token: &str) -> Option<&View> {
        self.entries.get(token)
    }

    fn total_bytes(&self) -> usize {
        self.entries.values().map(|v| v.bytes).sum()
    }

    pub fn insert(&mut self, daemon_epoch: u64, view: View) -> Result<String, u16> {
        if self.entries.len() >= VIEW_LIMIT
            || self.total_bytes().saturating_add(view.bytes) > VIEW_BYTES
        {
            return Err(ERR_CAPACITY);
        }
        self.serial = self.serial.checked_add(1).ok_or(ERR_CAPACITY)?;
        let token = format!("{daemon_epoch}-{}", self.serial);
        self.entries.insert(token.clone(), view);
        Ok(token)
    }
}

/// Committed-head reconstruction and background reconciliation status.
pub(super) struct RebuildStatus {
    pub complete: bool,
    pub last_error: u16,
    pub refresh_after: Instant,
    pub store_epoch: u64,
    pub down_error: u16,
}

impl Default for RebuildStatus {
    fn default() -> Self {
        Self {
            complete: false,
            last_error: 0,
            refresh_after: Instant::now(),
            store_epoch: 0,
            down_error: 0,
        }
    }
}

impl RebuildStatus {
    pub(super) fn record_complete(&mut self, store_epoch: u64) {
        self.store_epoch = store_epoch;
        self.complete = true;
        self.last_error = 0;
        self.refresh_after = Instant::now() + Duration::from_secs(60);
    }

    pub(super) fn record_incomplete(&mut self, error_code: u16) {
        self.complete = false;
        self.last_error = error_code;
    }

    pub(super) fn record_background_failure(&mut self, error_code: u16) {
        self.record_incomplete(error_code);
        self.refresh_after = Instant::now() + Duration::from_secs(5);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionOwner {
    HandedOff,
    InFlight,
    Cleanup,
}

/// Bounded ownership registry for known membus subscriptions and owed cleanup.
pub struct SubscriptionTable {
    entries: HashMap<[u8; 16], SubscriptionOwner>,
    pub(super) cleanup_after: Instant,
}

impl Default for SubscriptionTable {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            cleanup_after: Instant::now(),
        }
    }
}

impl SubscriptionTable {
    pub fn is_full(&self) -> bool {
        self.entries.len() >= SUBSCRIPTION_LIMIT
    }

    pub fn insert(&mut self, token: [u8; 16], owner: SubscriptionOwner) {
        self.entries.insert(token, owner);
    }

    pub fn remove(&mut self, token: &[u8; 16]) {
        self.entries.remove(token);
    }

    pub fn owner_of(&self, token: &[u8; 16]) -> Option<SubscriptionOwner> {
        self.entries.get(token).copied()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn retain_epoch(&mut self, epoch: u64) {
        self.entries
            .retain(|token, _| subscription_token_epoch(token) == epoch);
    }

    pub fn mark_cleanup_if_tracked(&mut self, token: &[u8; 16]) {
        if let Some(owner) = self.entries.get_mut(token) {
            *owner = SubscriptionOwner::Cleanup;
        }
    }

    pub fn arm_handoff(&mut self, token: [u8; 16]) {
        self.entries.insert(token, SubscriptionOwner::InFlight);
    }

    pub fn complete_handoff(&mut self, token: &[u8; 16]) {
        if let Some(owner) = self.entries.get_mut(token) {
            if *owner == SubscriptionOwner::InFlight {
                *owner = SubscriptionOwner::HandedOff;
            }
        }
    }

    pub fn abort_handoff(&mut self, token: &[u8; 16]) {
        if let Some(owner) = self.entries.get_mut(token) {
            *owner = SubscriptionOwner::Cleanup;
            self.cleanup_after = Instant::now();
        }
    }

    fn take_due_cleanup(&mut self) -> Option<Vec<[u8; 16]>> {
        let now = Instant::now();
        if now < self.cleanup_after {
            return None;
        }
        self.cleanup_after = now + Duration::from_secs(5);
        Some(
            self.entries
                .iter()
                .filter(|(_, owner)| **owner == SubscriptionOwner::Cleanup)
                .map(|(t, _)| *t)
                .collect(),
        )
    }

    fn remove_if_cleanup(&mut self, token: &[u8; 16]) {
        if self.entries.get(token) == Some(&SubscriptionOwner::Cleanup) {
            self.entries.remove(token);
        }
    }

    pub fn health(&self) -> (usize, usize) {
        let cleanup_owed = self
            .entries
            .values()
            .filter(|v| **v == SubscriptionOwner::Cleanup)
            .count();
        (self.entries.len(), cleanup_owed)
    }

    #[cfg(feature = "m3-test-hooks")]
    pub(super) fn tokens(&self) -> Vec<[u8; 16]> {
        self.entries.keys().copied().collect()
    }
}

/// Cohesive M3 subsystem state partitioned by independent lifecycle.
#[derive(Default)]
pub(super) struct M3State {
    pub(super) views: ViewCache,
    pub(super) rebuild: RebuildStatus,
    pub(super) subscriptions: SubscriptionTable,
}

pub(super) fn reply_token(response: &J) -> Result<[u8; 16], u16> {
    unhex(response.get("subscription").s())
}

pub(super) fn arm_handoff(s: &mut State, response: &J) {
    if let Ok(token) = reply_token(response) {
        s.m3.subscriptions.arm_handoff(token);
    }
}

fn d(until: Instant) -> Result<Deadline, u16> {
    let left = until
        .checked_duration_since(Instant::now())
        .ok_or(ERR_DEADLINE)?;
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
        return Err(ERR_MALFORMED);
    }
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| ERR_MALFORMED)?;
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
        return Err(ERR_INCOMPLETE);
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
            return Err(ERR_INCOMPLETE);
        }
        let parsed = parse(r.get("tags_bytes").s()).map_err(|_| ERR_INCOMPLETE)?;
        if &parsed != r.get("tags") {
            return Err(ERR_INCOMPLETE);
        }
    }
    Ok(())
}

pub(super) type HeadMap = HashMap<String, (u64, J)>;
pub(super) type HeadEntry = (u64, J, usize);

pub(super) fn fetch_heads(pipe: &str, ns: &str, until: Instant) -> Result<(u64, HeadMap), u16> {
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
                bytes = bytes
                    .checked_add(k.len() + v.bytes.len())
                    .ok_or(ERR_INCOMPLETE)?;
                if result.len() >= RECORDS || bytes > BYTES || k <= previous {
                    return Err(ERR_INCOMPLETE);
                }
                let record = json::parse_record(
                    std::str::from_utf8(&v.bytes).map_err(|_| ERR_INCOMPLETE)?,
                )
                .map_err(|_| ERR_INCOMPLETE)?;
                let id = record.get("id").s().to_owned();
                validate(&id, &record)?;
                representation(&id, ns, &record).map_err(|_| ERR_INCOMPLETE)?;
                if k != format!("head/{}", key(&id)) || result.contains_key(&id) {
                    return Err(ERR_INCOMPLETE);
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
        Err(ERR_UNAVAILABLE)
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
) -> Result<(u64, Option<HeadEntry>), u16> {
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
            return Err(ERR_INCOMPLETE);
        }
        let r = json::parse_record(std::str::from_utf8(&v.bytes).map_err(|_| ERR_INCOMPLETE)?)
            .map_err(|_| ERR_INCOMPLETE)?;
        validate(id, &r)?;
        representation(id, ns, &r).map_err(|_| ERR_INCOMPLETE)?;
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

/// Canonical query cache key ignoring transient request fields (`cursor`, `deadline_ms`, `op_id`).
pub fn parse_query_key(request: &J) -> String {
    let mut query = request.clone();
    if let J::Obj(ref mut fields) = query {
        for k in ["cursor", "deadline_ms", "op_id"] {
            fields.remove(k);
        }
    }
    query.encode()
}

/// Parses an optional `cursor` field into `(snapshot_token, offset)`.
pub fn parse_cursor(request: &J) -> Result<Option<(String, usize)>, u16> {
    match request.get("cursor") {
        J::Null => Ok(None),
        J::Str(raw) if raw.is_empty() => Ok(None),
        J::Str(raw) => {
            let (token, offset) = raw.rsplit_once(':').ok_or(ERR_MALFORMED)?;
            let offset = offset.parse::<usize>().map_err(|_| ERR_MALFORMED)?;
            Ok(Some((token.to_string(), offset)))
        }
        _ => Err(ERR_MALFORMED),
    }
}

pub fn parse_limit(request: &J) -> Result<usize, u16> {
    match request.get("limit") {
        J::Null => Ok(MAX_PAGE_LIMIT),
        v => v
            .n()
            .filter(|v| *v > 0 && *v <= MAX_PAGE_LIMIT as u64)
            .map(|v| v as usize)
            .ok_or(ERR_MALFORMED),
    }
}

pub struct QueryFilter<'a> {
    process: Option<(u32, u64)>,
    tag: Option<(&'a str, &'a str)>,
    state: Option<&'a str>,
}

impl<'a> QueryFilter<'a> {
    pub fn parse(request: &'a J, kind: QueryKind) -> Result<Self, u16> {
        let process = if kind == QueryKind::ByProcess {
            let p = request
                .get("pid")
                .n()
                .filter(|p| *p > 0 && *p <= u32::MAX as u64)
                .ok_or(ERR_MALFORMED)? as u32;
            let creation = request
                .get("creation_filetime")
                .n()
                .filter(|v| *v > 0)
                .ok_or(ERR_MALFORMED)?;
            Some((p, creation))
        } else {
            None
        };

        let tag = match (request.get("tag_key"), request.get("tag_value_bytes")) {
            (J::Null, J::Null) => None,
            (J::Str(field), J::Str(bytes)) => {
                parse(bytes).map_err(|_| ERR_MALFORMED)?;
                Some((field.as_str(), bytes.as_str()))
            }
            _ => return Err(ERR_MALFORMED),
        };

        let state = match request.get("state") {
            J::Null => None,
            J::Str(s) if matches!(s.as_str(), "up" | "down" | "pending" | "unknown") => {
                Some(s.as_str())
            }
            _ => return Err(ERR_MALFORMED),
        };

        Ok(Self {
            process,
            tag,
            state,
        })
    }
}

fn filter_by_process(rows: &mut Vec<J>, target: (u32, u64)) {
    rows.retain(|r| {
        r.get("registrations")
            .a()
            .iter()
            .any(|v| ident(v.get("process")) == target)
    });
}

/// Retains records with at least one registration matching `(tag_key, tag_value_bytes)`
/// and collects the IDs whose matching registration is currently live (`up` + `process_state == up`).
pub fn filter_by_tag(
    rows: Vec<J>,
    tag_key: &str,
    tag_value_bytes: &str,
    until: Instant,
) -> Result<(Vec<J>, HashSet<String>), u16> {
    let mut filtered = Vec::new();
    let mut live = HashSet::new();
    for r in rows {
        let mut matched = false;
        for v in r.get("registrations").a() {
            d(until)?;
            if let Some(raw) =
                json::member_bytes(v.get("tags_bytes").s(), tag_key).map_err(|_| ERR_INCOMPLETE)?
            {
                if raw == tag_value_bytes {
                    matched = true;
                    if v.get("state").s() == "up" && v.get("process_state").s() == "up" {
                        live.insert(r.get("id").s().to_owned());
                    }
                }
            }
        }
        if matched {
            filtered.push(r);
        }
    }
    Ok((filtered, live))
}

fn filter_by_state(rows: &mut Vec<J>, state: &str) {
    rows.retain(|r| r.get("state").s() == state);
}

pub fn build_view_from_rows(
    mut rows: Vec<J>,
    kind: QueryKind,
    filter: &QueryFilter<'_>,
    query: String,
    store_epoch: u64,
    until: Instant,
) -> Result<View, u16> {
    rows.sort_by(|a, b| a.get("id").s().cmp(b.get("id").s()));
    if let Some(target) = filter.process {
        filter_by_process(&mut rows, target);
    }
    let live_tags = if let Some((tag_key, tag_value_bytes)) = filter.tag {
        let (filtered, live) = filter_by_tag(rows, tag_key, tag_value_bytes, until)?;
        rows = filtered;
        Some(live)
    } else {
        None
    };
    if let Some(state) = filter.state {
        filter_by_state(&mut rows, state);
    }
    if kind == QueryKind::ByProcess && rows.is_empty() {
        return Err(ERR_NOT_REGISTERED);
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
    Ok(View {
        at: Instant::now(),
        unix_ms: membus::now_ms(),
        store_epoch,
        query,
        records: rows,
        bytes,
        up,
        unknown,
    })
}

fn build_view_envelope(
    daemon_epoch: u64,
    token: &str,
    view: &View,
    rows: &[J],
    next_cursor: Option<String>,
) -> J {
    let cursor = next_cursor.map(st).unwrap_or(J::Null);
    obj(vec![
        ("records", arr(rows.to_vec())),
        ("snapshot", st(token)),
        ("cursor", cursor.clone()),
        ("complete", J::Bool(true)),
        ("more", J::Bool(!cursor.is_null())),
        ("snapshot_unix_ms", num(view.unix_ms)),
        ("epoch", num(daemon_epoch)),
        ("store_epoch", num(view.store_epoch)),
        ("coverage", st("registered_only")),
        ("registered", num(view.records.len())),
        ("up", num(view.up)),
        ("unknown", num(view.unknown)),
        ("machine_complete", J::Bool(false)),
        ("snapshot_age_ms", num(view.at.elapsed().as_millis())),
    ])
}

pub fn build_summary_response(daemon_epoch: u64, token: &str, view: &View) -> J {
    build_view_envelope(daemon_epoch, token, view, &[], None)
}

pub fn paginate_and_frame(
    op: ViewOp,
    daemon_epoch: u64,
    token: &str,
    view: &View,
    offset: usize,
    limit: usize,
) -> Result<J, u16> {
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    for r in view.records.iter().skip(offset).take(limit) {
        let n = r.encode().len() + 1;
        if bytes + n > MAX_FRAME - 2048 {
            break;
        }
        bytes += n;
        rows.push(r.clone());
    }
    if rows.is_empty() && offset < view.records.len() {
        return Err(ERR_TOO_LARGE);
    }
    let opcode = op.opcode();
    loop {
        let next_cursor = (offset + rows.len() < view.records.len())
            .then(|| format!("{token}:{}", offset + rows.len()));
        let response = build_view_envelope(daemon_epoch, token, view, &rows, next_cursor);
        if reply(opcode, 0, 0, &response).len() <= MAX_FRAME + 4 {
            return Ok(response);
        }
        if rows.pop().is_none() || (rows.is_empty() && offset < view.records.len()) {
            return Err(ERR_TOO_LARGE);
        }
    }
}

impl Registry {
    pub(super) fn apply_rebuild(
        &self,
        s: &mut State,
        epoch: u64,
        records: HeadMap,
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
                    Err(e) if e.raw_os_error() == Some(WIN32_ERROR_INVALID_PARAMETER) => {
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
        s.m3.rebuild.record_complete(epoch);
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
        entry: Option<HeadEntry>,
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
                return Err(ERR_CAPACITY);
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
            let Some(owed) = s.m3.subscriptions.take_due_cleanup() else {
                return;
            };
            owed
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
            if subscription_token_epoch(&token) != epoch {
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
                Err(membus::client::Error::Refused(r)) if r.code == KV_ERR_SUBSCRIPTION_MISSING => {
                    removable.push(token);
                }
                _ => {}
            }
        }
        if !removable.is_empty() {
            let mut s = self.state.lock().unwrap();
            for token in removable {
                s.m3.subscriptions.remove_if_cleanup(&token);
            }
        }
    }

    pub(super) fn m3_dispatch(
        &self,
        s: &mut State,
        op: M3Op,
        request: &J,
        until: Instant,
    ) -> Result<J, u16> {
        match op {
            M3Op::ByProcess => self.handle_query_view(s, ViewOp::ByProcess, request, until),
            M3Op::List => self.handle_query_view(s, ViewOp::List, request, until),
            M3Op::Summary => self.handle_summary(s, request, until),
            M3Op::Subscribe => self.handle_subscribe(s, request, until),
            M3Op::Unsubscribe => self.handle_unsubscribe(s, request, until),
        }
    }

    fn handle_subscribe(&self, s: &mut State, request: &J, until: Instant) -> Result<J, u16> {
        let mut kv = connect(&self.kv_pipe, until, true)?;
        let epoch = kv.epoch();
        s.m3.subscriptions.retain_epoch(epoch);
        if s.m3.subscriptions.is_full() {
            return Err(ERR_CAPACITY);
        }
        let c = kv.client_mut();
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
        let list_req = obj(vec![("op", st("list"))]);
        let snapshot = self
            .m3_seam("after_subscribe")
            .and_then(|_| self.handle_query_view(s, ViewOp::List, &list_req, until))
            .and_then(|snapshot| {
                if snapshot.get("store_epoch").n() != Some(epoch) {
                    Err(ERR_INCOMPLETE)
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
    }

    fn handle_unsubscribe(&self, s: &mut State, request: &J, until: Instant) -> Result<J, u16> {
        let mut kv = connect(&self.kv_pipe, until, true)?;
        let epoch = kv.epoch();
        s.m3.subscriptions.retain_epoch(epoch);
        let token = unhex(request.get("subscription").s())?;
        s.m3.subscriptions.mark_cleanup_if_tracked(&token);
        self.m3_seam("before_cancel")?;
        kv.client_mut()
            .unsubscribe(&self.namespace, &token, "registry-unsubscribe", d(until)?)
            .map_err(kv_code)?;
        s.m3.subscriptions.remove(&token);
        Ok(obj(vec![("coverage", st("registered_only"))]))
    }

    fn resolve_query_view(
        &self,
        s: &mut State,
        kind: QueryKind,
        request: &J,
        until: Instant,
    ) -> Result<(String, usize), u16> {
        let query = parse_query_key(request);
        s.m3.views.evict_expired();
        let (token, offset) = match parse_cursor(request)? {
            None => {
                let filter = QueryFilter::parse(request, kind)?;
                self.rebuild(s, until).inspect_err(|&e| {
                    s.m3.rebuild.record_incomplete(e);
                })?;
                let rows: Vec<J> = s
                    .records
                    .values()
                    .map(|(_, r)| project(r.clone()))
                    .collect();
                let view = build_view_from_rows(
                    rows,
                    kind,
                    &filter,
                    query.clone(),
                    s.m3.rebuild.store_epoch,
                    until,
                )?;
                let token = s.m3.views.insert(self.epoch, view)?;
                (token, 0)
            }
            Some((token, offset)) => (token, offset),
        };
        let view = s.m3.views.get(&token).ok_or(ERR_INCOMPLETE)?;
        if view.query != query || offset > view.records.len() {
            return Err(ERR_MALFORMED);
        }
        Ok((token, offset))
    }

    fn handle_query_view(
        &self,
        s: &mut State,
        op: ViewOp,
        request: &J,
        until: Instant,
    ) -> Result<J, u16> {
        let limit = parse_limit(request)?;
        let (token, offset) = self.resolve_query_view(s, op.into(), request, until)?;
        let view = s.m3.views.get(&token).ok_or(ERR_INCOMPLETE)?;
        paginate_and_frame(op, self.epoch, &token, view, offset, limit)
    }

    fn handle_summary(&self, s: &mut State, request: &J, until: Instant) -> Result<J, u16> {
        let _limit = parse_limit(request)?;
        let (token, _offset) = self.resolve_query_view(s, QueryKind::Summary, request, until)?;
        let view = s.m3.views.get(&token).ok_or(ERR_INCOMPLETE)?;
        Ok(build_summary_response(self.epoch, &token, view))
    }
}
