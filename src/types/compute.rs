//! Token-free references to accepted compute work and its retained custody.

use serde::{Deserialize, Serialize};

const MAX_REFERENCE_BYTES: usize = 256;

/// A graph-scoped continuation task identity, as returned by compute admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeTaskRef {
    pub graph_id: String,
    pub node_id: String,
}

/// The durable submission and follow-up task returned by compute admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeContinuation {
    /// SHA-256 key of the original submission.
    pub job_key: String,
    /// SHA-256 of the accepted compute request.
    pub request_digest: String,
    pub continuation: ComputeTaskRef,
}

/// Locates the owner's retained custody record for the original admission.
///
/// The owner resolves the reference and authorizes any recovery. The generation
/// belongs to the original admission and is independent of the Registry lease
/// and the submitting process generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerExitCustody {
    pub job_key: String,
    pub namespace: String,
    pub record_id: String,
    pub generation: u64,
}

pub(crate) fn validate_compute_references(
    continuation: Option<&ComputeContinuation>,
    custody: Option<&CallerExitCustody>,
) -> Result<(), &'static str> {
    if let Some(value) = continuation {
        validate_digest(&value.job_key, "compute_continuation.job_key")?;
        validate_digest(&value.request_digest, "compute_continuation.request_digest")?;
        validate_reference(&value.continuation.graph_id, "continuation.graph_id")?;
        validate_reference(&value.continuation.node_id, "continuation.node_id")?;
    }
    if let Some(value) = custody {
        validate_digest(&value.job_key, "caller_exit_custody.job_key")?;
        validate_reference(&value.namespace, "caller_exit_custody.namespace")?;
        validate_reference(&value.record_id, "caller_exit_custody.record_id")?;
        if value.generation == 0 {
            return Err("caller_exit_custody.generation");
        }
        if continuation.is_some_and(|reference| reference.job_key != value.job_key) {
            return Err("compute continuation and caller-exit custody job keys differ");
        }
    }
    Ok(())
}

fn validate_reference(value: &str, field: &'static str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_REFERENCE_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(field);
    }
    Ok(())
}

fn validate_digest(value: &str, field: &'static str) -> Result<(), &'static str> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(field);
    }
    Ok(())
}
