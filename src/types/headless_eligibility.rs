//! Offline adapter for the published managed-ai-node headless eligibility definition.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

/// Supported policy version of the bundled Node eligibility definition.
pub const HEADLESS_POLICY_VERSION: u32 = 1;

#[derive(Deserialize)]
struct EligibilityDefinition {
    format: String,
    edition: u32,
    policy_version: u32,
    compact_substrings: Vec<String>,
    whole_tokens: Vec<String>,
    executable_suffixes: Vec<String>,
    legacy_tag_keys: Vec<String>,
}

fn definition() -> &'static EligibilityDefinition {
    static DEFINITION: OnceLock<EligibilityDefinition> = OnceLock::new();
    DEFINITION.get_or_init(|| {
        let definition: EligibilityDefinition =
            serde_json::from_str(include_str!("headless_eligibility_v1.json"))
                .expect("valid bundled Node eligibility definition");
        assert_eq!(definition.format, "managed-ai-node/headless-eligibility");
        assert_eq!(definition.edition, 1);
        assert_eq!(definition.policy_version, HEADLESS_POLICY_VERSION);
        definition
    })
}

fn prohibited_alias(raw: &str) -> Option<&'static str> {
    let lower = raw.to_lowercase();
    let compact: String = lower.chars().filter(char::is_ascii_alphanumeric).collect();
    let rules = definition();
    rules
        .compact_substrings
        .iter()
        .find(|alias| compact.contains(alias.as_str()))
        .or_else(|| {
            rules.whole_tokens.iter().find(|alias| {
                lower
                    .split(|ch: char| !ch.is_ascii_alphanumeric())
                    .any(|token| token == alias.as_str())
            })
        })
        .map(String::as_str)
}

/// Returns whether the Node contract prohibits this raw harness, alias, or path.
pub fn is_headless_prohibited_harness(raw: &str) -> bool {
    prohibited_alias(raw).is_some()
}

fn owner_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch)
}

/// Normalize a harness basename while preserving prohibition from the full input.
pub fn canonicalize_harness(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim_matches(owner_whitespace)
        .to_lowercase();
    let stem = definition()
        .executable_suffixes
        .iter()
        .find_map(|suffix| base.strip_suffix(suffix.as_str()))
        .unwrap_or(&base);
    let normalized = stem
        .split(|ch| owner_whitespace(ch) || ch == '_' || ch == '-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if let Some(alias) = prohibited_alias(raw) {
        if !is_headless_prohibited_harness(&normalized) {
            return alias.to_owned();
        }
    }
    normalized
}

fn prohibited_text(text: &str) -> Option<String> {
    is_headless_prohibited_harness(text).then(|| canonicalize_harness(text))
}

fn prohibited_value(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => prohibited_text(text),
        Value::Object(fields) => fields
            .iter()
            .find_map(|(key, value)| prohibited_text(key).or_else(|| prohibited_value(value))),
        Value::Array(items) => items.iter().find_map(prohibited_value),
        _ => None,
    }
}

pub(super) fn prohibited_tag(tags: &BTreeMap<String, Value>) -> Option<(&str, String)> {
    tags.iter().find_map(|(key, value)| {
        let signal = prohibited_text(key).or_else(|| prohibited_value(value));
        // The owner preserves compact matching across compound values on legacy keys.
        let signal = signal.or_else(|| {
            if (value.is_array() || value.is_object())
                && definition().legacy_tag_keys.contains(&key.to_lowercase())
            {
                prohibited_text(&value.to_string())
            } else {
                None
            }
        });
        signal.map(|signal| (key.as_str(), signal))
    })
}
