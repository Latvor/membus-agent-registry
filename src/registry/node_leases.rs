//! Pure registration headless-policy resolution helper for `AgentRegistryV2`.

use crate::types::{
    evaluate_headless_policy, evaluate_record_headless_policy, is_headless_prohibited_harness,
    AgentRecord, AgentState, HeadlessPolicy, RegisterRequest, RegistrationEntry, RegistrationKind,
    RegistryError, HEADLESS_POLICY_VERSION,
};

pub(super) fn resolve_register_policy(
    record: &AgentRecord,
    req: &RegisterRequest,
    kind: RegistrationKind,
    registrations: &[RegistrationEntry],
    normalized_harness: Option<String>,
) -> Result<(Option<String>, Option<String>, HeadlessPolicy), RegistryError> {
    if record.headless_policy_version > HEADLESS_POLICY_VERSION {
        return Err(RegistryError::Conflict(format!(
            "cannot downgrade headless policy version {}",
            record.headless_policy_version
        )));
    }

    let existing_has_up = record
        .registrations
        .iter()
        .any(|r| r.state == AgentState::Up);
    if existing_has_up
        && record
            .canonical_harness
            .as_deref()
            .is_some_and(is_headless_prohibited_harness)
    {
        if req.headless_capable {
            return Err(RegistryError::InvalidArgument(
                "headless execution is prohibited: existing active prohibited harness cannot be elevated"
                    .to_owned(),
            ));
        }
        if let Some(ref incoming) = normalized_harness {
            if !is_headless_prohibited_harness(incoming) {
                return Err(RegistryError::InvalidArgument(format!(
                    "cannot overwrite active prohibited canonical_harness with '{incoming}'"
                )));
            }
        }
    }

    let next_logical_id = req.logical_id.clone().or_else(|| record.logical_id.clone());
    let next_harness = normalized_harness.or_else(|| record.canonical_harness.clone());

    let has_live_host_after = registrations
        .iter()
        .any(|r| r.kind == RegistrationKind::Host && r.state == AgentState::Up);
    let next_codec_preview = if kind == RegistrationKind::Host || !has_live_host_after {
        if record.process != req.process || req.codec_id.is_some() {
            req.codec_id.as_deref()
        } else {
            record.codec_id.as_deref()
        }
    } else {
        record.codec_id.as_deref()
    };

    let merged_tags_preview = AgentRecord::merged_tags(registrations);
    let mut final_policy = evaluate_record_headless_policy(
        true,
        next_harness.as_deref(),
        next_codec_preview,
        &merged_tags_preview,
        registrations,
    );
    if final_policy.headless_capable
        && record
            .registrations
            .iter()
            .filter(|entry| entry.state == AgentState::Up)
            .any(|entry| {
                !evaluate_headless_policy(true, None, entry.codec_id.as_deref(), &entry.tags)
                    .headless_capable
            })
    {
        return Err(RegistryError::InvalidArgument(
            "cannot remove headless prohibition from an active registration".to_owned(),
        ));
    }
    if req.headless_capable && !final_policy.headless_capable {
        return Err(RegistryError::InvalidArgument(format!(
            "headless execution is prohibited: {}",
            final_policy
                .denied_reason
                .unwrap_or_else(|| "headless_prohibited_harness".to_owned())
        )));
    }
    final_policy.headless_capable &= req.headless_capable;
    Ok((next_logical_id, next_harness, final_policy))
}
