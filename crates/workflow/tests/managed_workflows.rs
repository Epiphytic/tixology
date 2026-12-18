use std::time::Instant;

use tixology_workflow::managed_workflows::{
    Action, Catalog, Effect, Guard, Instance, State, Topic, Trigger, WorkflowError,
    checkpoint_vector, demonstration_vectors, replay_vector, resume_vector,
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
fn rejects_an_unarmed_timer_in_a_definition() {
    let mut bundle = demonstration_vectors()
        .unwrap()
        .remove(0)
        .definitions
        .remove(0);
    let start = &mut bundle.workflows[0].transitions[0];
    start.trigger = Trigger::Timer;
    start.guard = Guard::Internal;
    start.required.clear();
    assert_eq!(
        Catalog::default().register(bundle),
        Err(WorkflowError::Definition)
    );
}

#[test]
fn rejects_mixed_timer_entries_and_unarmed_retry_exhaustion() {
    let vectors = demonstration_vectors().unwrap();
    let mut mixed = vectors[0].definitions[0].clone();
    let transitions = &mut mixed.workflows[0].transitions;
    let mut scheduled = transitions[0].clone();
    scheduled.trigger = Trigger::Signal(Topic::ChangeReady);
    scheduled.effect = Effect::ScheduleTimer { delay_ms: 20 };
    let mut timer = transitions[1].clone();
    timer.trigger = Trigger::Timer;
    timer.guard = Guard::Internal;
    timer.required.clear();
    transitions.extend([scheduled, timer]);
    assert_eq!(
        Catalog::default().register(mixed),
        Err(WorkflowError::Definition)
    );

    let mut exhaustion = vectors[1].definitions[0].clone();
    let mut timer = exhaustion.workflows[0].transitions[4].clone();
    timer.trigger = Trigger::Timer;
    timer.guard = Guard::Internal;
    exhaustion.workflows[0].transitions.push(timer);
    assert_eq!(
        Catalog::default().register(exhaustion),
        Err(WorkflowError::Definition)
    );
}

#[test]
fn rejects_missing_approval_and_silent_escalation() {
    let vectors = demonstration_vectors().unwrap();
    let mut release = vectors[4].definitions[0].clone();
    release.workflows[0]
        .transitions
        .retain(|transition| transition.trigger != Trigger::Rejected);
    assert_eq!(
        Catalog::default().register(release),
        Err(WorkflowError::Definition)
    );

    let mut infrastructure = vectors[5].definitions[0].clone();
    infrastructure.workflows[0].transitions[1].effect = Effect::None;
    assert_eq!(
        Catalog::default().register(infrastructure),
        Err(WorkflowError::Definition)
    );
}

#[test]
fn old_and_new_pins_diverge_and_rejected_steps_are_atomic() {
    let vector = demonstration_vectors().unwrap().pop().unwrap();
    let mut catalog = Catalog::default();
    let old = catalog.register(vector.definitions[0].clone()).unwrap();
    let new = catalog.register(vector.definitions[1].clone()).unwrap();
    assert_ne!(old, new);
    let mut old_instance = Instance::start(&catalog, old, "host", "supervisor", 0).unwrap();
    let mut new_instance = Instance::start(&catalog, new, "host", "supervisor", 0).unwrap();
    assert_eq!(
        old_instance.subscriptions(&catalog).unwrap(),
        [Topic::Start].into()
    );
    let start = &vector.before_checkpoint[0];
    old_instance.advance(&catalog, start).unwrap();
    new_instance.advance(&catalog, start).unwrap();
    let saved = new_instance.snapshot();
    let mut earlier = vector.after_checkpoint[0].clone();
    earlier.at = 9;
    assert_eq!(
        new_instance.advance(&catalog, &earlier),
        Err(WorkflowError::Clock)
    );
    assert_eq!(new_instance.snapshot(), saved);
    let health = &vector.after_checkpoint[0];
    assert_eq!(
        new_instance.advance(&catalog, health),
        Err(WorkflowError::Evidence)
    );
    assert_eq!(new_instance.snapshot(), saved);
    old_instance.advance(&catalog, health).unwrap();
    assert_eq!(old_instance.state(), State::Completed);
    let mut newer_catalog = Catalog::default();
    newer_catalog
        .register(vector.definitions[1].clone())
        .unwrap();
    assert!(matches!(
        Instance::restore(&newer_catalog, old_instance.snapshot()),
        Err(WorkflowError::Pin)
    ));
}

fn nested_vector(depth: usize) -> tixology_workflow::managed_workflows::ReplayVector {
    let mut vector = demonstration_vectors().unwrap().remove(3);
    let template = vector.definitions[0].workflows[0].clone();
    let mut leaf = vector.definitions[0].workflows[1].clone();
    let child_start = vector.before_checkpoint[2].clone();
    let start = vector.before_checkpoint[0].clone();
    let approval = vector.before_checkpoint[1].clone();
    vector.definitions[0].workflows.clear();
    vector.before_checkpoint.clear();
    vector.workflow = "stage-0".into();
    for level in 0..depth - 1 {
        let mut definition = template.clone();
        definition.name = format!("stage-{level}");
        definition.transitions[1].effect = Effect::StartChild {
            workflow: format!("stage-{}", level + 1),
        };
        vector.definitions[0].workflows.push(definition);
        vector
            .before_checkpoint
            .extend([start.clone(), approval.clone()]);
    }
    leaf.name = format!("stage-{}", depth - 1);
    vector.definitions[0].workflows.push(leaf);
    vector.before_checkpoint.push(child_start);
    for (index, input) in vector
        .before_checkpoint
        .iter_mut()
        .chain(&mut vector.after_checkpoint)
        .enumerate()
    {
        input.at = index as u64 + 1;
    }
    vector
}

#[test]
fn validates_and_replays_the_child_depth_limit() {
    use tixology_workflow::managed_workflows::MAX_CHILD_DEPTH;
    let nested = nested_vector(MAX_CHILD_DEPTH);
    let report = replay_vector(&nested).unwrap();
    assert_eq!(report.final_state, State::Completed);
    assert_eq!(
        report.steps.last().unwrap().actions.len(),
        MAX_CHILD_DEPTH - 1
    );
    let excessive = nested_vector(MAX_CHILD_DEPTH + 1);
    assert_eq!(replay_vector(&excessive), Err(WorkflowError::Limit));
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
    let nested = nested_vector(tixology_workflow::managed_workflows::MAX_CHILD_DEPTH);
    let start = Instant::now();
    let mut steps = 0;
    for _ in 0..1000 {
        steps += replay_vector(&nested).unwrap().steps.len();
    }
    eprintln!(
        "{steps} inputs across 1000 depth-eight replays in {:?}",
        start.elapsed()
    );
}
