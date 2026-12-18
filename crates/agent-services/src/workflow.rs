//! Pure workflow persistence adapter. The host owns atomic storage of
//! snapshots and the input journal, and authenticates any non-timer inputs.

pub use tixology_workflow::managed_workflows::{
    Bundle, Catalog, DefinitionPin, Instance, Snapshot, WorkflowError,
};

use tixology_workflow::managed_workflows::{Action, Input, InputEvent};

/// Start a workflow from the exact catalog digest pinned by its child-workflow
/// adapter. The registered ID is also the catalog workflow name.
pub fn start_registered_child(
    registry: &crate::Registry,
    action: &crate::Action,
    catalog: &Catalog,
    initiator: &str,
    now: u64,
) -> crate::Result<Instance> {
    if action.kind() != crate::ActionKind::ChildWorkflow {
        return Err(crate::Error::Registration);
    }
    let registration = registry.lookup(action)?;
    Ok(Instance::start(
        catalog,
        registration.definition_digest,
        action.id(),
        initiator,
        now,
    )?)
}

const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;

pub fn restore(catalog: &Catalog, bytes: &[u8]) -> Result<Instance, WorkflowError> {
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(WorkflowError::Limit);
    }
    let snapshot: Snapshot =
        serde_json::from_slice(bytes).map_err(|_| WorkflowError::Checkpoint)?;
    Instance::restore(catalog, snapshot)
}

pub fn resume_timer(
    catalog: &Catalog,
    instance: &mut Instance,
    now: u64,
) -> Result<Vec<Action>, WorkflowError> {
    instance.advance(
        catalog,
        &Input {
            at: now,
            event: InputEvent::Timer,
            evidence: Default::default(),
        },
    )
}
