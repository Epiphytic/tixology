mod support;

use std::{fs, os::unix::fs::PermissionsExt};
use support::*;
use tixology_agent_journal::{Journal, ops::OpsError};
use tixology_agent_services::{
    ActionKind, Error, Executor, Intent, Registration, Registry,
    workflow::{Catalog, WorkflowError, restore, resume_timer},
};
use tixology_identity::managed_authority::{Grant, Scope, sign_grant, sign_request};
use tixology_workflow::managed_workflows::{
    Action, Effect, Guard, InputEvent, State, Transition, Trigger, demonstration_vectors,
};
use tixology_workflow::{
    managed_authority::{Admission, Permission, Role, request_claim},
    managed_events::{Cursor, Envelope, EnvelopeKind, digest},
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
    let intent = Intent {
        action: tixology_agent_services::Action::ChildWorkflow {
            id: deployment.workflow.clone(),
        },
        not_before: 5,
    };
    let payload = registry.payload(&intent).unwrap();
    let stream = stream();
    let envelope = Envelope {
        version: 1,
        kind: EnvelopeKind::Command,
        actor: actor(2),
        stream: stream.clone(),
        correlation: "nested".into(),
        operation_key: "nested-1".into(),
        sequence: 1,
        cursor: Cursor {
            stream: stream.clone(),
            sequence: 1,
        },
        payload_digest: digest(&payload),
        expires_at: 100,
    };
    let grants = [sign_grant(
        &key(1),
        Grant {
            issuer: actor(1),
            recipient: actor(2),
            scope: Scope {
                project: stream.scope,
                resource: stream.subject,
                generation: 1,
            },
            permissions: [Permission::Execute].into(),
            issued_at: 1,
            expires_at: 100,
            parent: None,
        },
    )
    .unwrap()];
    let request = sign_request(
        &key(2),
        request_claim(
            &envelope,
            Permission::Execute,
            grants[0].grant.digest().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let admission = || Admission {
        permission: Permission::Execute,
        envelope: &envelope,
        payload: &payload,
        request: &request,
        chain: &grants,
    };
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut journal = Journal::create(&dir.path().join("journal"), "fixture", 1).unwrap();
    let mut executor = Executor::new(&mut journal, &registry);
    assert!(matches!(
        executor.start_registered_child(&intent, &catalog, policy(Role::Worker), admission(), 5),
        Err(Error::Journal(OpsError::Missing))
    ));
    executor
        .admit(&intent, policy(Role::Worker), admission(), 1)
        .unwrap();
    assert!(matches!(
        executor.start_registered_child(&intent, &catalog, policy(Role::Worker), admission(), 4),
        Err(Error::TooEarly)
    ));
    assert!(matches!(
        executor.start_registered_child(&intent, &catalog, policy(Role::Reviewer), admission(), 5),
        Err(Error::Journal(OpsError::Authority(_)))
    ));
    let (mut run, fence) = executor
        .start_registered_child(&intent, &catalog, policy(Role::Worker), admission(), 5)
        .unwrap();
    assert_eq!(fence.attempt(), 1);
    run.advance(&catalog, &deployment.before_checkpoint[0])
        .unwrap();
    let mut false_approval = deployment.before_checkpoint[1].clone();
    let InputEvent::Approval { actor, .. } = &mut false_approval.event else {
        panic!("expected approval")
    };
    *actor = envelope.actor.clone();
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
    for (id, definition_digest) in [("session", pin), (intent.action.id(), [9; 32])] {
        let wrong = Registry::new(vec![Registration {
            id: id.into(),
            kind: ActionKind::ChildWorkflow,
            definition_digest,
            callback_key: None,
        }])
        .unwrap();
        let action = tixology_agent_services::Action::ChildWorkflow { id: id.into() };
        assert!(matches!(
            restore(&wrong, &action, &restarted, &snapshot),
            Err(Error::Workflow(WorkflowError::Pin))
        ));
    }
    let mut run = restore(&registry, &intent.action, &restarted, &snapshot).unwrap();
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
