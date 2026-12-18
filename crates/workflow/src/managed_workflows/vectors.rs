use serde::{Deserialize, Serialize};

use super::*;

mod examples;
pub use examples::demonstration_vectors;

pub const MAX_VECTOR_INPUTS: usize = 256;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayVector {
    pub name: String,
    /// Start with index zero. The last bundle becomes current at resume.
    pub definitions: Vec<Bundle>,
    pub workflow: String,
    pub initiator: String,
    pub started_at: u64,
    pub before_checkpoint: Vec<Input>,
    pub after_checkpoint: Vec<Input>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayCheckpoint {
    snapshot: Snapshot,
    steps: Vec<Step>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub at: u64,
    pub workflow: String,
    pub state: State,
    pub actions: Vec<Action>,
    pub error: Option<WorkflowError>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReport {
    pub final_state: State,
    pub active_definition: DefinitionPin,
    pub instance_pin: DefinitionPin,
    pub steps: Vec<Step>,
}

pub fn checkpoint_vector(vector: &ReplayVector) -> Result<ReplayCheckpoint, WorkflowError> {
    validate_vector(vector)?;
    let mut catalog = Catalog::default();
    let initial = catalog.register(vector.definitions[0].clone())?;
    let mut instance = Instance::start(
        &catalog,
        initial,
        &vector.workflow,
        &vector.initiator,
        vector.started_at,
    )?;
    let steps = play(&catalog, &mut instance, &vector.before_checkpoint);
    Ok(ReplayCheckpoint {
        snapshot: instance.snapshot(),
        steps,
    })
}

/// Resume with the checkpoint from trusted persistence and the same input
/// vector. Keep its old bundle available even when a newer bundle is current.
pub fn resume_vector(
    vector: &ReplayVector,
    mut checkpoint: ReplayCheckpoint,
) -> Result<ReplayReport, WorkflowError> {
    validate_vector(vector)?;
    if checkpoint.steps.len() != vector.before_checkpoint.len() {
        return Err(WorkflowError::Checkpoint);
    }
    let mut catalog = Catalog::default();
    let initial = catalog.register(vector.definitions[0].clone())?;
    let mut active = initial;
    for definition in &vector.definitions[1..] {
        active = catalog.register(definition.clone())?;
    }
    let mut instance = Instance::restore(&catalog, checkpoint.snapshot)?;
    if instance.pin() != initial {
        return Err(WorkflowError::Checkpoint);
    }
    checkpoint
        .steps
        .extend(play(&catalog, &mut instance, &vector.after_checkpoint));
    Ok(ReplayReport {
        final_state: instance.state(),
        instance_pin: instance.pin(),
        active_definition: active,
        steps: checkpoint.steps,
    })
}

pub fn replay_vector(vector: &ReplayVector) -> Result<ReplayReport, WorkflowError> {
    resume_vector(vector, checkpoint_vector(vector)?)
}

fn validate_vector(vector: &ReplayVector) -> Result<(), WorkflowError> {
    if !(1..=MAX_BUNDLES).contains(&vector.definitions.len())
        || vector
            .before_checkpoint
            .len()
            .saturating_add(vector.after_checkpoint.len())
            > MAX_VECTOR_INPUTS
    {
        return Err(WorkflowError::Limit);
    }
    if !valid_id(&vector.name) {
        return Err(WorkflowError::Input);
    }
    Ok(())
}

fn play(catalog: &Catalog, instance: &mut Instance, inputs: &[Input]) -> Vec<Step> {
    inputs
        .iter()
        .map(|input| {
            let (actions, error) = match instance.advance(catalog, input) {
                Ok(actions) => (actions, None),
                Err(error) => (Vec::new(), Some(error)),
            };
            Step {
                at: input.at,
                workflow: instance.workflow().into(),
                state: instance.state(),
                actions,
                error,
            }
        })
        .collect()
}
