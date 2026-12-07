//! Plan the exact retry or new record for a host or launcher registration.

use membus::{ExpectedVersion, LeaseGrant};

use super::host_supersession::apply_host_supersession;
use super::node_leases::resolve_register_policy;
use crate::types::{
    canonicalize_harness, evaluate_headless_policy, validate_compute_references, validate_id,
    validate_identity_policy_fields, validate_optional_fields, validate_registration_id,
    validate_tags, AgentRecord, AgentState, EventKind, RegisterRequest, RegistrationEntry,
    RegistrationKind, RegistryError, VersionedAgent, HEADLESS_POLICY_VERSION,
    MAX_REGISTRATIONS_PER_AGENT, PROTOCOL_VERSION,
};

pub(super) enum RegistrationPlan {
    Unchanged(VersionedAgent),
    Write {
        expected_version: ExpectedVersion,
        record: AgentRecord,
    },
}

pub(super) fn plan_registration(
    req: RegisterRequest,
    kind: RegistrationKind,
    normalized_harness: Option<String>,
    existing: Option<VersionedAgent>,
    fence: Option<&LeaseGrant>,
) -> Result<RegistrationPlan, RegistryError> {
    let reg_id = registration_id(&req, kind);
    let (expected_version, mut record) = match existing {
        Some(v) => (ExpectedVersion::Version(v.kv_version), v.record),
        None => (
            ExpectedVersion::Absent,
            AgentRecord {
                protocol: PROTOCOL_VERSION.to_owned(),
                id: req.id.clone(),
                generation: 1,
                revision: 0,
                state: AgentState::Pending,
                process: req.process,
                socket: req.socket.clone(),
                codec_id: req.codec_id.clone(),
                tags: req.tags.clone(),
                registrations: Vec::new(),
                last_event: EventKind::AgentUp,
                down_basis: None,
                lease_resource: fence.map(|g| g.resource.clone()),
                lease_generation: fence.map(|g| g.generation),
                logical_id: req.logical_id.clone(),
                canonical_harness: normalized_harness.clone(),
                headless_capable: false,
                headless_policy_version: HEADLESS_POLICY_VERSION,
            },
        ),
    };

    // Check if superseding a different host process identity.
    if kind == RegistrationKind::Host {
        apply_host_supersession(&mut record, req.process)?;
    }

    // Evaluate policy against the same registration list a write will persist.
    let position = record
        .registrations
        .iter()
        .position(|r| r.registration_id == reg_id);
    let previous = position.map(|pos| &record.registrations[pos]);
    let new_entry = plan_entry(&req, kind, reg_id, previous)?;
    let mut registrations = record.registrations.clone();
    match position {
        Some(pos) => registrations[pos] = new_entry,
        None => registrations.push(new_entry),
    }
    let (next_logical_id, next_harness, final_policy) =
        resolve_register_policy(&record, &req, kind, &registrations, normalized_harness)?;

    if let Some(pos) = position {
        if record.registrations[pos] == registrations[pos]
            && record.tags == AgentRecord::merged_tags(&registrations)
            && fence.map(|g| g.generation) == record.lease_generation
            && fence.map(|g| g.resource.as_str()) == record.lease_resource.as_deref()
            && next_logical_id == record.logical_id
            && next_harness == record.canonical_harness
            && final_policy.headless_capable == record.headless_capable
            && final_policy.policy_version == record.headless_policy_version
        {
            // Exact idempotent registration: no write needed if already persisted.
            if let ExpectedVersion::Version(ver) = expected_version {
                return Ok(RegistrationPlan::Unchanged(VersionedAgent {
                    kv_version: ver,
                    record,
                }));
            }
        }
    } else if record.registrations.len() >= MAX_REGISTRATIONS_PER_AGENT {
        return Err(RegistryError::Capacity(format!(
            "registration count exceeds {MAX_REGISTRATIONS_PER_AGENT}"
        )));
    }
    record.registrations = registrations;

    let has_live_host = record
        .registrations
        .iter()
        .any(|r| r.kind == RegistrationKind::Host && r.state == AgentState::Up);

    if kind == RegistrationKind::Host || !has_live_host {
        let identity_changed = record.process != req.process;
        record.process = req.process;
        if identity_changed || req.socket.is_some() {
            record.socket = req.socket;
        }
        if identity_changed || req.codec_id.is_some() {
            record.codec_id = req.codec_id;
        }
    }

    record.state = AgentRecord::compute_state(&record.registrations);
    record.tags = AgentRecord::merged_tags(&record.registrations);
    record.logical_id = next_logical_id;
    record.canonical_harness = next_harness;
    record.headless_capable = final_policy.headless_capable;
    record.headless_policy_version = final_policy.policy_version;
    record.down_basis = None;
    record.last_event = match kind {
        RegistrationKind::Host => EventKind::AgentUp,
        RegistrationKind::Launcher => EventKind::LauncherPending,
    };
    record.revision = record
        .revision
        .checked_add(1)
        .ok_or_else(|| RegistryError::Capacity("revision overflow".to_owned()))?;
    if let Some(grant) = fence {
        record.lease_resource = Some(grant.resource.clone());
        record.lease_generation = Some(grant.generation);
    }

    validate_tags(&record.tags)?;
    record.validate(&record.id)?;

    Ok(RegistrationPlan::Write {
        expected_version,
        record,
    })
}

fn plan_entry(
    req: &RegisterRequest,
    kind: RegistrationKind,
    registration_id: &str,
    previous: Option<&RegistrationEntry>,
) -> Result<RegistrationEntry, RegistryError> {
    let refresh = previous.filter(|entry| entry.kind == kind && entry.process == req.process);
    let compute_continuation = req
        .compute_continuation
        .as_ref()
        .or_else(|| refresh.and_then(|entry| entry.compute_continuation.as_ref()));
    let caller_exit_custody = req
        .caller_exit_custody
        .as_ref()
        .or_else(|| refresh.and_then(|entry| entry.caller_exit_custody.as_ref()));
    validate_compute_references(compute_continuation, caller_exit_custody).map_err(|field| {
        RegistryError::InvalidArgument(format!("invalid compute reference: {field}"))
    })?;
    Ok(RegistrationEntry {
        registration_id: registration_id.to_owned(),
        kind,
        state: AgentState::Up,
        process: req.process,
        socket: req.socket.clone(),
        codec_id: req.codec_id.clone(),
        tags: req.tags.clone(),
        down_basis: None,
        compute_continuation: compute_continuation.cloned(),
        caller_exit_custody: caller_exit_custody.cloned(),
    })
}

fn registration_id(req: &RegisterRequest, kind: RegistrationKind) -> &str {
    req.registration_id
        .as_deref()
        .unwrap_or_else(|| kind.default_registration_id())
}

pub(super) fn validate_register_request(
    req: &RegisterRequest,
    kind: RegistrationKind,
) -> Result<Option<String>, RegistryError> {
    validate_id(&req.id)?;
    req.process.validate()?;
    validate_optional_fields(req.socket.as_deref(), req.codec_id.as_deref())?;
    validate_identity_policy_fields(req.logical_id.as_deref(), req.canonical_harness.as_deref())?;
    validate_tags(&req.tags)?;
    let normalized_harness = req.canonical_harness.as_deref().map(canonicalize_harness);
    let req_policy = evaluate_headless_policy(
        req.headless_capable,
        normalized_harness.as_deref(),
        req.codec_id.as_deref(),
        &req.tags,
    );
    if req.headless_capable && !req_policy.headless_capable {
        return Err(RegistryError::InvalidArgument(format!(
            "headless execution is prohibited: {}",
            req_policy
                .denied_reason
                .unwrap_or_else(|| "headless_prohibited_harness".to_owned())
        )));
    }
    validate_registration_id(registration_id(req, kind))?;
    Ok(normalized_harness)
}

pub(super) fn validate_register_preconditions(
    req: &RegisterRequest,
    existing: Option<&VersionedAgent>,
    fence: Option<&LeaseGrant>,
) -> Result<(), RegistryError> {
    if let Some(prev) = existing {
        if let Some(bound_resource) = &prev.record.lease_resource {
            match fence {
                None => {
                    return Err(RegistryError::Conflict(format!(
                        "agent '{}' is lease-fenced by '{bound_resource}'; fenced mutation required",
                        req.id
                    )));
                }
                Some(grant) => {
                    if grant.resource != *bound_resource {
                        return Err(RegistryError::Conflict(format!(
                            "lease resource mismatch for agent '{}': expected '{bound_resource}', got '{}'",
                            req.id, grant.resource
                        )));
                    }
                    if let Some(prev_gen) = prev.record.lease_generation {
                        if grant.generation < prev_gen {
                            return Err(RegistryError::Conflict(format!(
                                "stale lease generation {} < agent fence {prev_gen}",
                                grant.generation
                            )));
                        }
                    }
                }
            }
        }
    }
    if let Some(expected_kv) = req.expected_kv_version {
        let actual_kv = existing.map_or(0, |v| v.kv_version);
        if actual_kv != expected_kv {
            return Err(RegistryError::Conflict(format!(
                "expected kv_version {expected_kv}, actual {actual_kv}"
            )));
        }
    }
    if let Some(expected_rev) = req.expected_revision {
        let actual_rev = existing.map_or(0, |v| v.record.revision);
        if actual_rev != expected_rev {
            return Err(RegistryError::Conflict(format!(
                "expected revision {expected_rev}, actual {actual_rev}"
            )));
        }
    }
    Ok(())
}
