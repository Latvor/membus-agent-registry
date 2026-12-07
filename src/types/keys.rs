//! Primary key and secondary index encodings for persisted registry records.

use std::collections::BTreeSet;

use membus::index::encode_order_preserving;
use membus::{IndexMutations, OrderedIndexEntry};

use super::{validate_id, AgentRecord, AgentState, RegistryError, MAX_ID_BYTES};

/// Ordered secondary index for O(log N) lookup by `(pid_be, creation_be, id)`.
pub const IDX_BY_PID: &str = "by_pid";

/// Ordered secondary index for O(log N) listing and counting by `(state, id)`.
pub const IDX_BY_STATE: &str = "by_state";

/// Ordered secondary index for O(log N) queries by `(tag_key, tag_value, id)`.
pub const IDX_BY_TAG: &str = "by_tag";

/// Maximum indexed tag entries per agent record (bounds `IndexMutations` postings).
pub const MAX_TAG_INDEX_ENTRIES: usize = 64;

/// Maximum canonicalized tag value length in bytes when indexed in `by_tag`.
pub const MAX_TAG_VAL_BYTES: usize = 512;

/// Prefix for primary agent KV keys (`agent/<hex-id>`).
pub const AGENT_KEY_PREFIX: &[u8] = b"agent/";

/// Prefix for monotonic lease-generation fence keys (`lease_fence/<hex-resource>`).
pub const LEASE_FENCE_KEY_PREFIX: &[u8] = b"lease_fence/";

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decode lowercase hex written by [`hex_encode`].
///
/// Only the canonical spelling is accepted, so every decoded identifier maps back to
/// exactly the key it was read from and two stored keys can never alias one identifier.
pub(super) fn hex_decode(hex: &str) -> Result<Vec<u8>, RegistryError> {
    if !hex.len().is_multiple_of(2) {
        return Err(RegistryError::Corrupt("odd-length hex key".to_owned()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(chunk[0])?;
        let lo = from_hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, RegistryError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(RegistryError::Corrupt(
            "invalid or non-canonical hex byte in key".to_owned(),
        )),
    }
}

/// Encode primary `CF_KV` key `agent/<hex_id>` for an agent.
pub fn agent_key(id: &str) -> Result<Vec<u8>, RegistryError> {
    validate_id(id)?;
    let mut out = Vec::with_capacity(AGENT_KEY_PREFIX.len() + id.len() * 2);
    out.extend_from_slice(AGENT_KEY_PREFIX);
    out.extend_from_slice(hex_encode(id.as_bytes()).as_bytes());
    Ok(out)
}

/// Decode a primary `CF_KV` key `agent/<hex_id>` back into the UTF-8 agent identifier.
pub fn decode_agent_id(key: &[u8]) -> Result<String, RegistryError> {
    let hex_part = key
        .strip_prefix(AGENT_KEY_PREFIX)
        .ok_or_else(|| RegistryError::Corrupt("key missing agent/ prefix".to_owned()))?;
    let hex_str = std::str::from_utf8(hex_part)
        .map_err(|_| RegistryError::Corrupt("non-utf8 hex agent key".to_owned()))?;
    let raw = hex_decode(hex_str)?;
    let id =
        String::from_utf8(raw).map_err(|_| RegistryError::Corrupt("non-utf8 agent id".to_owned()))?;
    validate_id(&id)
        .map_err(|_| RegistryError::Corrupt("agent key does not name a valid agent id".to_owned()))?;
    Ok(id)
}

fn is_valid_lease_resource(resource: &str) -> bool {
    !resource.is_empty() && resource.len() <= MAX_ID_BYTES && !resource.as_bytes().contains(&0)
}

/// Encode monotonic lease-generation fence key `lease_fence/<hex_resource>` stored in `CF_KV`.
pub fn lease_fence_key(resource: &str) -> Result<Vec<u8>, RegistryError> {
    if !is_valid_lease_resource(resource) {
        return Err(RegistryError::InvalidArgument(
            "lease resource must be non-empty UTF-8 without NUL".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(LEASE_FENCE_KEY_PREFIX.len() + resource.len() * 2);
    out.extend_from_slice(LEASE_FENCE_KEY_PREFIX);
    out.extend_from_slice(hex_encode(resource.as_bytes()).as_bytes());
    Ok(out)
}

/// Decode the lease resource named by a `lease_fence/<hex-resource>` key.
pub fn lease_fence_resource(key: &[u8]) -> Result<String, RegistryError> {
    let hex = key
        .strip_prefix(LEASE_FENCE_KEY_PREFIX)
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .ok_or_else(|| RegistryError::Corrupt("invalid lease fence key".to_owned()))?;
    let resource = String::from_utf8(hex_decode(hex)?)
        .map_err(|_| RegistryError::Corrupt("lease fence resource is not UTF-8".to_owned()))?;
    if !is_valid_lease_resource(&resource) {
        return Err(RegistryError::Corrupt(
            "lease fence key does not name a valid resource".to_owned(),
        ));
    }
    Ok(resource)
}

/// Encode `idx_ord("by_pid")` sort key: `(pid_be: 4B, creation_be: 8B, id_bytes)`.
pub fn encode_pid_sort_key(pid: u32, creation_filetime: u64, id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + id.len());
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(&creation_filetime.to_be_bytes());
    out.extend_from_slice(id.as_bytes());
    out
}

/// Encode `idx_ord("by_pid")` prefix filter for a PID with optional exact `creation_filetime`.
pub fn encode_pid_prefix(pid: u32, creation_filetime: Option<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&pid.to_be_bytes());
    if let Some(created) = creation_filetime {
        out.extend_from_slice(&created.to_be_bytes());
    }
    out
}

/// Encode `idx_ord("by_state")` sort key: `state_ascii + 0x1F + id_bytes`.
pub fn encode_state_sort_key(state: AgentState, id: &str) -> Vec<u8> {
    let s = state.as_str().as_bytes();
    let mut out = Vec::with_capacity(s.len() + 1 + id.len());
    out.extend_from_slice(s);
    out.push(0x1F);
    out.extend_from_slice(id.as_bytes());
    out
}

/// Encode `idx_ord("by_state")` prefix filter for one [`AgentState`].
pub fn encode_state_prefix(state: AgentState) -> Vec<u8> {
    let s = state.as_str().as_bytes();
    let mut out = Vec::with_capacity(s.len() + 1);
    out.extend_from_slice(s);
    out.push(0x1F);
    out
}

/// Canonical string form of a JSON tag value for deterministic `by_tag` indexing.
pub fn canonical_tag_value(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Encode `idx_ord("by_tag")` sort key using order-preserving escaping:
/// `esc(tag_key) || esc(tag_value) || id_bytes`.
pub fn encode_tag_sort_key(tag_key: &str, tag_value: &str, id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag_key.len() + tag_value.len() + id.len() + 8);
    encode_order_preserving(tag_key.as_bytes(), &mut out);
    encode_order_preserving(tag_value.as_bytes(), &mut out);
    out.extend_from_slice(id.as_bytes());
    out
}

/// Encode `idx_ord("by_tag")` prefix filter for `tag_key` and optional exact `tag_value`.
pub fn encode_tag_prefix(tag_key: &str, tag_value: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag_key.len() + tag_value.map_or(0, str::len) + 8);
    encode_order_preserving(tag_key.as_bytes(), &mut out);
    if let Some(v) = tag_value {
        encode_order_preserving(v.as_bytes(), &mut out);
    }
    out
}

/// Build the complete declarative secondary `IndexMutations` emitted atomically alongside `agent/<hex_id>`.
pub fn build_index_mutations(record: &AgentRecord) -> Result<IndexMutations, RegistryError> {
    let summary_bytes = serde_json::to_vec(&record.summary())
        .map_err(|e| RegistryError::Corrupt(format!("summary encode: {e}")))?;

    let mut ordered = Vec::with_capacity(2 + record.tags.len() + record.registrations.len());

    // 1. `by_state`: exactly one entry per agent record for O(log N) list & counts.
    ordered.push(OrderedIndexEntry {
        index_id: IDX_BY_STATE.to_owned(),
        sort_key: encode_state_sort_key(record.state, &record.id),
        summary: summary_bytes.clone(),
    });

    // 2. `by_pid`: primary process identity + every distinct active contribution process identity.
    let mut pids = BTreeSet::new();
    pids.insert(record.process);
    for reg in &record.registrations {
        if reg.state == AgentState::Up {
            pids.insert(reg.process);
        }
    }
    for proc_id in pids {
        ordered.push(OrderedIndexEntry {
            index_id: IDX_BY_PID.to_owned(),
            sort_key: encode_pid_sort_key(proc_id.pid, proc_id.creation_filetime, &record.id),
            summary: summary_bytes.clone(),
        });
    }

    // 3. `by_tag`: every merged tag must fit within the indexed bounds (fail closed, never skip).
    if record.tags.len() > MAX_TAG_INDEX_ENTRIES {
        return Err(RegistryError::Capacity(format!(
            "tag entry count {} exceeds {MAX_TAG_INDEX_ENTRIES}",
            record.tags.len()
        )));
    }
    for (k, v) in &record.tags {
        let val = canonical_tag_value(v);
        if val.len() > MAX_TAG_VAL_BYTES {
            return Err(RegistryError::Capacity(format!(
                "tag '{k}' value {} bytes exceeds indexed limit {MAX_TAG_VAL_BYTES}",
                val.len()
            )));
        }
        ordered.push(OrderedIndexEntry {
            index_id: IDX_BY_TAG.to_owned(),
            sort_key: encode_tag_sort_key(k, &val, &record.id),
            summary: summary_bytes.clone(),
        });
    }

    Ok(IndexMutations {
        ordered,
        edges: Vec::new(),
    })
}
