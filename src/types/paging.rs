//! Scoped, resumable pagination with an explicit coverage indicator.
//!
//! A bounded page is never complete coverage on its own. Every [`AgentPage`] states the
//! scope it covers, how many rows the traversal has delivered so far (`covered_count`), a
//! lower bound on the scope size (`total_or_more`), whether rows remain (`truncated`) and an
//! opaque [`PageCursor`] that resumes the traversal at the next authorized page.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{
    encode_pid_prefix, encode_state_prefix, encode_tag_prefix, validate_node_id, AgentState,
    RegistryError, VersionedAgent, IDX_BY_PID, IDX_BY_STATE, IDX_BY_TAG, NODE_ID_TAG_KEY,
};

const CURSOR_TAG: &str = "pc1";

/// One queryable agent scope backed by an ordered secondary index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentScope {
    /// Agents bound to an OS process (`idx_ord("by_pid")`).
    Process {
        pid: u32,
        creation_filetime: Option<u64>,
    },
    /// All agents (`None`) or one [`AgentState`] (`idx_ord("by_state")`).
    State(Option<AgentState>),
    /// Agents carrying tag `key` (any value, or one exact canonical value) (`idx_ord("by_tag")`).
    Tag { key: String, value: Option<String> },
}

impl AgentScope {
    /// Agents belonging to one machine `node_id`.
    pub fn node(node_id: &str) -> Result<Self, RegistryError> {
        validate_node_id(node_id)?;
        Ok(Self::Tag {
            key: NODE_ID_TAG_KEY.to_owned(),
            value: Some(node_id.to_owned()),
        })
    }

    /// Agents on every machine, ordered by `node_id`.
    pub fn all_nodes() -> Self {
        Self::Tag {
            key: NODE_ID_TAG_KEY.to_owned(),
            value: None,
        }
    }

    /// Reject scopes the ordered indexes cannot serve.
    pub fn validate(&self) -> Result<(), RegistryError> {
        match self {
            Self::Process { pid: 0, .. } => Err(RegistryError::ProcessUnknown(
                "pid must be non-zero".to_owned(),
            )),
            Self::Tag { key, .. } if key.is_empty() || key.as_bytes().contains(&0) => Err(
                RegistryError::InvalidArgument("tag_key must be non-empty without NUL".to_owned()),
            ),
            _ => Ok(()),
        }
    }

    /// Ordered index serving this scope.
    pub fn index_id(&self) -> &'static str {
        match self {
            Self::Process { .. } => IDX_BY_PID,
            Self::State(_) => IDX_BY_STATE,
            Self::Tag { .. } => IDX_BY_TAG,
        }
    }

    /// Ordered index key prefix (`None` scans the whole index).
    pub fn index_prefix(&self) -> Option<Vec<u8>> {
        match self {
            Self::Process {
                pid,
                creation_filetime,
            } => Some(encode_pid_prefix(*pid, *creation_filetime)),
            Self::State(Some(state)) => Some(encode_state_prefix(*state)),
            Self::State(None) => None,
            Self::Tag { key, value } => Some(encode_tag_prefix(key, value.as_deref())),
        }
    }

    /// Human-readable scope label reported with every page.
    pub fn label(&self) -> String {
        match self {
            Self::Process {
                pid,
                creation_filetime: Some(created),
            } => format!("{IDX_BY_PID}:{pid}@{created}"),
            Self::Process { pid, .. } => format!("{IDX_BY_PID}:{pid}"),
            Self::State(Some(state)) => format!("{IDX_BY_STATE}:{}", state.as_str()),
            Self::State(None) => format!("{IDX_BY_STATE}:*"),
            Self::Tag {
                key,
                value: Some(value),
            } => format!("{IDX_BY_TAG}:{key}={value}"),
            Self::Tag { key, value: None } => format!("{IDX_BY_TAG}:{key}"),
        }
    }

    /// Stable digest binding a cursor to `(namespace, index, prefix)`.
    pub fn digest(&self, namespace: &str) -> u64 {
        scope_digest(
            namespace,
            self.index_id(),
            self.index_prefix().as_deref(),
            &[],
        )
    }
}

/// Stable digest binding a cursor to `(namespace, index, prefix, qualifiers...)`.
///
/// Qualifiers bind query parameters that change which rows a page reports (for example an
/// overlap threshold); with no qualifiers the digest equals the [`AgentScope::digest`] form.
pub(crate) fn scope_digest(
    namespace: &str,
    index_id: &str,
    prefix: Option<&[u8]>,
    qualifiers: &[&[u8]],
) -> u64 {
    let mut hash = Fnv64::new();
    hash.field(namespace.as_bytes());
    hash.field(index_id.as_bytes());
    match prefix {
        Some(prefix) => {
            hash.field(b"prefix");
            hash.field(prefix);
        }
        None => hash.field(b"all"),
    }
    for qualifier in qualifiers {
        hash.field(qualifier);
    }
    hash.finish()
}

/// Opaque resumable pagination cursor bound to one scope.
///
/// Serialized as `pc1-<scope digest>-<covered count>-<index cursor hex>` so CLI callers can
/// pass it back verbatim. Resuming carries the running `covered_count` forward; a cursor
/// replayed against a different namespace or scope is refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PageCursor {
    scope_digest: u64,
    covered: u64,
    after: Vec<u8>,
}

impl PageCursor {
    pub(crate) fn new(scope_digest: u64, covered: usize, after: Vec<u8>) -> Self {
        Self {
            scope_digest,
            covered: covered as u64,
            after,
        }
    }

    /// Rows already delivered before the page this cursor resumes.
    pub fn covered_count(&self) -> usize {
        usize::try_from(self.covered).unwrap_or(usize::MAX)
    }

    /// Validate the cursor belongs to `scope` in `namespace` and return the raw index cursor.
    pub fn resume(&self, namespace: &str, scope: &AgentScope) -> Result<Vec<u8>, RegistryError> {
        self.resume_bound(scope.digest(namespace), &scope.label(), namespace)
    }

    /// Validate the cursor carries `digest` (a scope bound by [`scope_digest`]) and return the
    /// raw index cursor; `label` and `namespace` only shape the refusal message.
    pub(crate) fn resume_bound(
        &self,
        digest: u64,
        label: &str,
        namespace: &str,
    ) -> Result<Vec<u8>, RegistryError> {
        if self.scope_digest != digest {
            return Err(RegistryError::InvalidArgument(format!(
                "page cursor does not belong to scope '{label}' in namespace '{namespace}'"
            )));
        }
        Ok(self.after.clone())
    }
}

impl fmt::Display for PageCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{CURSOR_TAG}-{:016x}-{}-",
            self.scope_digest, self.covered
        )?;
        for byte in &self.after {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for PageCursor {
    type Err = RegistryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let bad = || RegistryError::InvalidArgument(format!("malformed page cursor '{raw}'"));
        let mut parts = raw.split('-');
        let (Some(CURSOR_TAG), Some(digest), Some(covered), Some(after), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(bad());
        };
        if digest.len() != 16 || after.is_empty() || after.len() % 2 != 0 {
            return Err(bad());
        }
        let scope_digest = u64::from_str_radix(digest, 16).map_err(|_| bad())?;
        if covered.is_empty() || !covered.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let covered = covered.parse::<u64>().map_err(|_| bad())?;
        let after = after
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    .ok_or_else(bad)
            })
            .collect::<Result<Vec<u8>, _>>()?;
        Ok(Self {
            scope_digest,
            covered,
            after,
        })
    }
}

impl Serialize for PageCursor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PageCursor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Coverage arithmetic for one page of a scoped traversal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageCoverage {
    /// Rows delivered by this page and every earlier page of the traversal.
    pub covered_count: usize,
    /// Lower bound on the scope size: exact when not truncated, otherwise `covered_count + 1`
    /// because the index proved at least one in-scope row lies past this page.
    pub total_or_more: usize,
    /// Rows remain past this page.
    pub truncated: bool,
}

impl PageCoverage {
    /// Coverage after a page of `page_len` rows following `prior` covered rows.
    pub fn after_page(prior: usize, page_len: usize, truncated: bool) -> Self {
        let covered_count = prior.saturating_add(page_len);
        Self {
            covered_count,
            total_or_more: covered_count.saturating_add(usize::from(truncated)),
            truncated,
        }
    }
}

/// Paginated agent query result with an explicit scoped coverage indicator.
///
/// `truncated == true` means the scope holds more rows than this page delivered: follow
/// `next_cursor` (or use a full traversal) before treating the result as complete coverage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPage {
    /// Scope label this page covers (e.g. `by_tag:node_id`).
    pub scope: String,
    pub items: Vec<VersionedAgent>,
    /// Resumable cursor for the next page; present exactly when `truncated`.
    pub next_cursor: Option<PageCursor>,
    /// More in-scope rows exist past this page.
    pub truncated: bool,
    /// Rows delivered by this page plus every earlier page of the same traversal.
    pub covered_count: usize,
    /// Exact scope size when not truncated, otherwise a strict lower bound (`covered_count + 1`).
    pub total_or_more: usize,
    pub snapshot_seq: u64,
}

impl AgentPage {
    /// Whether this page closes the traversal (every in-scope row has been delivered).
    pub fn is_complete(&self) -> bool {
        !self.truncated
    }
}

/// Deterministic FNV-1a over length-prefixed fields.
pub(crate) struct Fnv64(u64);

impl Fnv64 {
    pub(crate) fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn bytes(&mut self, data: &[u8]) {
        for byte in data {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    pub(crate) fn field(&mut self, data: &[u8]) {
        self.bytes(&(data.len() as u64).to_be_bytes());
        self.bytes(data);
    }

    pub(crate) fn finish(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 50;

    /// Walk `total` machines in fixed pages and return the coverage of each page.
    fn walk(total: usize) -> Vec<(std::ops::Range<usize>, PageCoverage)> {
        let mut out = Vec::new();
        let mut prior = 0;
        loop {
            let len = PAGE.min(total - prior);
            let truncated = prior + len < total;
            let cov = PageCoverage::after_page(prior, len, truncated);
            out.push((prior + 1..prior + len + 1, cov));
            prior = cov.covered_count;
            if !truncated {
                return out;
            }
        }
    }

    #[test]
    fn fixed_page_of_fifty_never_reports_complete_coverage_of_fifty_one() {
        let pages = walk(51);
        assert_eq!(pages.len(), 2);
        let (first_rows, first) = &pages[0];
        assert!(first_rows.contains(&50) && !first_rows.contains(&51));
        assert_eq!(
            *first,
            PageCoverage {
                covered_count: 50,
                total_or_more: 51,
                truncated: true
            }
        );
        let (second_rows, second) = &pages[1];
        assert!(second_rows.contains(&51));
        assert_eq!(
            *second,
            PageCoverage {
                covered_count: 51,
                total_or_more: 51,
                truncated: false
            }
        );
    }

    #[test]
    fn exactly_fifty_machines_is_complete_on_one_page() {
        let pages = walk(50);
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].1.covered_count, 50);
        assert_eq!(pages[0].1.total_or_more, 50);
        assert!(!pages[0].1.truncated);
    }

    #[test]
    fn machine_one_fifty_is_reached_on_third_page_with_exact_total() {
        let pages = walk(150);
        let covered: Vec<_> = pages
            .iter()
            .map(|(_, c)| (c.covered_count, c.total_or_more, c.truncated))
            .collect();
        assert_eq!(
            covered,
            vec![(50, 51, true), (100, 101, true), (150, 150, false)]
        );
        assert!(pages[2].0.contains(&150));
        assert!(!pages[0].0.contains(&51));
        assert!(pages[1].0.contains(&51) && pages[1].0.contains(&100));
    }

    #[test]
    fn cursor_round_trips_and_carries_covered_count() {
        let scope = AgentScope::all_nodes();
        let cursor = PageCursor::new(scope.digest("ns"), 50, vec![0x00, 0x1f, 0xab, 0xff]);
        let text = cursor.to_string();
        assert!(text.starts_with("pc1-"));
        let parsed: PageCursor = text.parse().unwrap();
        assert_eq!(parsed, cursor);
        assert_eq!(parsed.covered_count(), 50);
        assert_eq!(
            parsed.resume("ns", &scope).unwrap(),
            vec![0x00, 0x1f, 0xab, 0xff]
        );

        let json = serde_json::to_string(&cursor).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(serde_json::from_str::<PageCursor>(&json).unwrap(), cursor);
    }

    #[test]
    fn cursor_is_refused_outside_its_scope_and_namespace() {
        let fleet = AgentScope::all_nodes();
        let cursor = PageCursor::new(fleet.digest("ns"), 50, vec![1]);
        assert!(cursor.resume("other-ns", &fleet).is_err());
        assert!(cursor.resume("ns", &AgentScope::State(None)).is_err());
        assert!(cursor
            .resume("ns", &AgentScope::node("machine-051").unwrap())
            .is_err());
        assert_ne!(
            AgentScope::State(Some(AgentState::Up)).digest("ns"),
            AgentScope::State(None).digest("ns")
        );
    }

    /// The digest as computed before qualifiers existed; cursors issued then must still resume.
    fn unqualified_digest(namespace: &str, scope: &AgentScope) -> u64 {
        let mut hash = Fnv64::new();
        hash.field(namespace.as_bytes());
        hash.field(scope.index_id().as_bytes());
        match scope.index_prefix() {
            Some(prefix) => {
                hash.field(b"prefix");
                hash.field(&prefix);
            }
            None => hash.field(b"all"),
        }
        hash.finish()
    }

    #[test]
    fn agent_scope_digests_are_unchanged_by_qualified_scopes() {
        for scope in [
            AgentScope::all_nodes(),
            AgentScope::node("machine-051").unwrap(),
            AgentScope::State(None),
            AgentScope::State(Some(AgentState::Up)),
            AgentScope::Process {
                pid: 7,
                creation_filetime: Some(9),
            },
        ] {
            assert_eq!(scope.digest("ns"), unqualified_digest("ns", &scope));
            let qualified = scope_digest(
                "ns",
                scope.index_id(),
                scope.index_prefix().as_deref(),
                &[b"q"],
            );
            assert_ne!(qualified, scope.digest("ns"));
        }
    }

    #[test]
    fn malformed_cursors_are_rejected() {
        for bad in [
            "",
            "pc1",
            "pc0-0000000000000000-0-00",
            "pc1-000000000000000-0-00",
            "pc1-0000000000000000--00",
            "pc1-0000000000000000-+1-00",
            "pc1-0000000000000000-1-",
            "pc1-0000000000000000-1-0",
            "pc1-0000000000000000-1-zz",
            "pc1-0000000000000000-1-00-extra",
        ] {
            assert!(bad.parse::<PageCursor>().is_err(), "accepted '{bad}'");
        }
    }

    #[test]
    fn scope_labels_are_explicit() {
        assert_eq!(AgentScope::all_nodes().label(), "by_tag:node_id");
        assert_eq!(
            AgentScope::node("machine-051").unwrap().label(),
            "by_tag:node_id=machine-051"
        );
        assert_eq!(AgentScope::State(None).label(), "by_state:*");
        assert_eq!(
            AgentScope::Process {
                pid: 7,
                creation_filetime: Some(9)
            }
            .label(),
            "by_pid:7@9"
        );
        assert!(AgentScope::Process {
            pid: 0,
            creation_filetime: None
        }
        .validate()
        .is_err());
        assert!(AgentScope::node("").is_err());
    }
}
