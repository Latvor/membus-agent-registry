//! Host replacement requires a recorded down state or an exact process probe.

use std::collections::BTreeSet;

use crate::platform::{probe_process, ProcessProbe};
use crate::types::{AgentRecord, AgentState, ProcessIdentity, RegistrationKind, RegistryError};

pub(super) fn apply_host_supersession(
    record: &mut AgentRecord,
    new_process: ProcessIdentity,
) -> Result<(), RegistryError> {
    let former_hosts: BTreeSet<ProcessIdentity> = record
        .registrations
        .iter()
        .filter(|r| r.kind == RegistrationKind::Host && r.process != new_process)
        .map(|r| r.process)
        .collect();
    if former_hosts.is_empty() {
        return Ok(());
    }
    for former in &former_hosts {
        let any_recorded_up = record.registrations.iter().any(|r| {
            r.kind == RegistrationKind::Host && r.process == *former && r.state == AgentState::Up
        });
        if any_recorded_up && !matches!(probe_process(*former), ProcessProbe::Down(_)) {
            return Err(RegistryError::Conflict(
                "live_or_unknown_host_conflict".to_owned(),
            ));
        }
    }
    record.generation = record
        .generation
        .checked_add(1)
        .ok_or_else(|| RegistryError::Capacity("generation overflow".to_owned()))?;
    record
        .registrations
        .retain(|r| r.kind == RegistrationKind::Launcher && r.state == AgentState::Up);
    Ok(())
}
