use tixology_agent_services::{
    ActionKind, Registration, Registry,
    workflow::{Catalog, WorkflowError, restore, resume_timer, start_registered_child},
};
use tixology_workflow::managed_workflows::{
    Action, Effect, Guard, InputEvent, State, Transition, Trigger, demonstration_vectors,
};

#[test]
fn restores_nested_timeout_and_refuses_cyclic_child_calls() {
    let deployment = demonstration_vectors().unwrap().remove(3);
    let mut bundle = deployment.definitions[0].clone();
    let mut cyclic = bundle.clone();
    cyclic.workflows[0].transitions[1].effect = Effect::StartChild {
        workflow: deployment.workflow.clone(),
    };
    assert_eq!(
        Catalog::default().register(cyclic),
        Err(WorkflowError::Cycle)
    );

    let child = &mut bundle.workflows[1];
    child.transitions[0].effect = Effect::ScheduleTimer { delay_ms: 10 };
    child.transitions.push(Transition {
        from: State::Active,
        trigger: Trigger::Timer,
        to: State::Failed,
        guard: Guard::Internal,
        required: Default::default(),
        effect: Effect::None,
    });
    let mut catalog = Catalog::default();
    let pin = catalog.register(bundle.clone()).unwrap();
    let registry = Registry::new(vec![Registration {
        id: deployment.workflow.clone(),
        kind: ActionKind::ChildWorkflow,
        definition_digest: pin,
        callback_key: None,
    }])
    .unwrap();
    let mut run = start_registered_child(
        &registry,
        &tixology_agent_services::Action::ChildWorkflow {
            id: deployment.workflow.clone(),
        },
        &catalog,
        &deployment.initiator,
        0,
    )
    .unwrap();
    run.advance(&catalog, &deployment.before_checkpoint[0])
        .unwrap();
    let mut false_approval = deployment.before_checkpoint[1].clone();
    let InputEvent::Approval { actor, .. } = &mut false_approval.event else {
        panic!("expected approval")
    };
    *actor = deployment.initiator.clone();
    assert_eq!(
        run.advance(&catalog, &false_approval),
        Err(WorkflowError::Approval)
    );
    run.advance(&catalog, &deployment.before_checkpoint[1])
        .unwrap();
    run.advance(&catalog, &deployment.before_checkpoint[2])
        .unwrap();
    assert_eq!(run.deadline(), Some(22));
    let snapshot = serde_json::to_vec(&run.snapshot()).unwrap();

    let mut restarted = Catalog::default();
    assert_eq!(restarted.register(bundle).unwrap(), pin);
    let mut run = restore(&restarted, &snapshot).unwrap();
    assert_eq!(
        resume_timer(&restarted, &mut run, 21),
        Err(WorkflowError::TooEarly)
    );
    assert_eq!(serde_json::to_vec(&run.snapshot()).unwrap(), snapshot);
    assert_eq!(
        resume_timer(&restarted, &mut run, 22).unwrap(),
        vec![Action::FinishChild {
            workflow: "session".into(),
            state: State::Failed
        }]
    );
    assert_eq!(run.state(), State::Failed);
}
