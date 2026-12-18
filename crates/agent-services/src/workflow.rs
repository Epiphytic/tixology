//! Pure workflow persistence adapter. The host owns atomic storage of
//! snapshots and the input journal, and authenticates any non-timer inputs.

pub use tixology_workflow::managed_workflows::{
    Bundle, Catalog, DefinitionPin, Instance, Snapshot, WorkflowError,
};

use tixology_workflow::managed_workflows::{Action, Input, InputEvent};

use tixology_agent_journal::ops::EffectFence;
use tixology_workflow::managed_authority::{Admission, AuthorityPolicy};

use crate::{ActionKind, Error, Executor, Intent, Registry};

impl Executor<'_> {
    /// Validate the pinned child before claiming. Return an instance only
    /// after a fresh durable claim has committed under current authority.
    pub fn start_registered_child(
        &mut self,
        intent: &Intent,
        catalog: &Catalog,
        authority: AuthorityPolicy,
        admission: Admission<'_>,
        now: u64,
    ) -> crate::Result<(Instance, EffectFence)> {
        let action = &intent.action;
        if action.kind() != ActionKind::ChildWorkflow {
            return Err(Error::Registration);
        }
        let registration = self.registry.lookup(action)?;
        let instance = Instance::start(
            catalog,
            registration.definition_digest,
            action.id(),
            &admission.envelope.actor,
            now,
        )?;
        let fence = self.claim(intent, authority, admission, now)?;
        Ok((instance, fence))
    }
}

const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;

/// Recover a trusted caller-owned snapshot of an existing registered child.
/// The root frame, rather than the currently active nested frame, names the
/// registered workflow. Restore supplies no new execution authority.
pub fn restore(
    registry: &Registry,
    action: &crate::Action,
    catalog: &Catalog,
    bytes: &[u8],
) -> crate::Result<Instance> {
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(WorkflowError::Limit.into());
    }
    if action.kind() != ActionKind::ChildWorkflow {
        return Err(Error::Registration);
    }
    let registration = registry.lookup(action)?;
    let snapshot_json: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| WorkflowError::Checkpoint)?;
    // Parse the typed snapshot from the original bytes to reject duplicate fields.
    let snapshot: Snapshot =
        serde_json::from_slice(bytes).map_err(|_| WorkflowError::Checkpoint)?;
    let instance = Instance::restore(catalog, snapshot)?;
    if instance.pin() != registration.definition_digest
        || snapshot_json["frames"][0]["workflow"].as_str() != Some(action.id())
    {
        return Err(WorkflowError::Pin.into());
    }
    Ok(instance)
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
