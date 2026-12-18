use std::time::Instant;

use tixology_workflow::managed_workflows::{
    Action, Catalog, Effect, State, Trigger, WorkflowError, checkpoint_vector,
    demonstration_vectors, replay_vector, resume_vector,
};

#[test]
fn all_resource_vectors_finish_and_survive_a_serialized_checkpoint() {
    let vectors = demonstration_vectors().unwrap();
    let names: Vec<_> = vectors.iter().map(|vector| vector.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "host",
            "service",
            "session",
            "deployment",
            "release",
            "infrastructure",
            "upgrade"
        ]
    );
    for vector in vectors {
        let checkpoint = checkpoint_vector(&vector).unwrap();
        let bytes = serde_json::to_vec(&checkpoint).unwrap();
        let checkpoint = serde_json::from_slice(&bytes).unwrap();
        let report = resume_vector(&vector, checkpoint).unwrap();
        assert_eq!(report, replay_vector(&vector).unwrap());
        assert!(matches!(
            report.final_state,
            State::Completed | State::Failed
        ));
        if vector.name == "upgrade" {
            assert_ne!(report.active_definition, report.instance_pin);
            assert_eq!(report.final_state, State::Completed);
        }
    }
}

#[test]
fn lifecycle_vectors_exercise_guards_and_effects() {
    let vectors = demonstration_vectors().unwrap();
    let reports: Vec<_> = vectors
        .iter()
        .map(|vector| replay_vector(vector).unwrap())
        .collect();
    assert!(
        reports
            .iter()
            .flat_map(|report| &report.steps)
            .any(|step| step.actions.contains(&Action::Escalate))
    );
    assert!(
        reports
            .iter()
            .flat_map(|report| &report.steps)
            .any(|step| step.actions.contains(&Action::Compensate))
    );
    assert!(
        reports
            .iter()
            .flat_map(|report| &report.steps)
            .any(|step| step.actions.contains(&Action::Retry { attempt: 1 }))
    );
    assert!(
        reports
            .iter()
            .flat_map(|report| &report.steps)
            .any(|step| matches!(step.error, Some(WorkflowError::TooEarly)))
    );
    assert!(
        reports
            .iter()
            .flat_map(|report| &report.steps)
            .any(|step| matches!(step.error, Some(WorkflowError::Approval)))
    );
    assert!(
        reports
            .iter()
            .flat_map(|report| &report.steps)
            .any(|step| matches!(step.error, Some(WorkflowError::Evidence)))
    );
}

#[test]
fn validates_local_graphs_and_nested_graphs_before_registration() {
    let vectors = demonstration_vectors().unwrap();
    let service = vectors.iter().find(|v| v.name == "service").unwrap();
    let mut cyclic = service.definitions[0].clone();
    let transition = cyclic.workflows[0]
        .transitions
        .iter_mut()
        .find(|t| t.to == State::Completed)
        .unwrap();
    transition.to = State::Pending;
    assert_eq!(
        Catalog::default().register(cyclic),
        Err(WorkflowError::Cycle)
    );
    let mut invalid = service.definitions[0].clone();
    invalid.workflows[0].transitions[0].from = State::Completed;
    assert_eq!(
        Catalog::default().register(invalid),
        Err(WorkflowError::Definition)
    );
    let mut recursive = service.definitions[0].clone();
    let flow = &mut recursive.workflows[0];
    flow.transitions[0].to = State::WaitingChild;
    flow.transitions[0].effect = Effect::StartChild {
        workflow: flow.name.clone(),
    };
    let mut child_success = flow.transitions[1].clone();
    child_success.from = State::WaitingChild;
    child_success.trigger = Trigger::ChildSucceeded;
    child_success.guard = tixology_workflow::managed_workflows::Guard::Internal;
    child_success.required.clear();
    child_success.to = State::Completed;
    let mut child_failure = child_success.clone();
    child_failure.trigger = Trigger::ChildFailed;
    child_failure.to = State::Failed;
    flow.transitions = vec![flow.transitions[0].clone(), child_success, child_failure];
    assert_eq!(
        Catalog::default().register(recursive),
        Err(WorkflowError::Cycle)
    );
}

#[test]
#[ignore = "profile release mode explicitly"]
fn profile_workflow_replay() {
    let vectors = demonstration_vectors().unwrap();
    let start = Instant::now();
    let mut steps = 0;
    for _ in 0..1000 {
        for vector in &vectors {
            steps += replay_vector(vector).unwrap().steps.len();
        }
    }
    eprintln!(
        "{steps} inputs across {} replays in {:?}",
        vectors.len() * 1000,
        start.elapsed()
    );
}
