mod common;

use common::*;
use tixology_agent_host::{AgentLedger, ControlAction};
use tixology_agent_supervisor::*;

#[derive(Default)]
struct BrokerFixture {
    command: Option<Dispatch>,
    response: Option<CommandState>,
    reads: usize,
}

impl Broker for BrokerFixture {
    fn submit(&mut self, exact: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        assert!(
            self.command.replace(exact.clone()).is_none(),
            "command was resubmitted"
        );
        Ok(receipt(exact, CommandState::Submitted))
    }

    fn result(&mut self, exact: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        assert!(self.command.as_ref().unwrap() == exact);
        self.reads += 1;
        self.response
            .map(|state| receipt(exact, state))
            .ok_or(BrokerError::Unavailable)
    }
}

fn receipt(exact: &Dispatch, state: CommandState) -> Receipt {
    let (version, result) = match state {
        CommandState::Submitted => (1, None),
        CommandState::Running => (3, None),
        CommandState::Succeeded => (4, Some("restarted".into())),
        _ => panic!("unexpected fixture state"),
    };
    Receipt {
        grant: exact.grant.clone(),
        issuer: exact.issuer.clone(),
        target: exact.target.clone(),
        audience: exact.audience.clone(),
        command: exact.command.clone(),
        generation: exact.generation.clone(),
        operation: exact.operation.clone(),
        expires_at: exact.expires_at,
        payload: exact.payload.clone(),
        digest: exact.digest.clone(),
        version,
        state,
        result,
        updated_at: NOW,
    }
}

fn ready(path: &std::path::Path, policy: &Policy, live: Live<'_>) -> Supervisor {
    let mut supervisor = Supervisor::create(path, policy.clone(), live.now).unwrap();
    route(
        &mut supervisor,
        policy,
        live.revocations,
        event(EventKind::AgentFailure, "failure"),
    );
    let decision = approval();
    let authorization = authorize(policy, &decision, 6);
    supervisor.approve(decision, authorization, live).unwrap();
    supervisor
}

#[test]
fn running_receipts_continue_beyond_eight_reads_and_stop_at_deadline() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let mut ledger = ledger();
    let mut supervisor = ready(&path, &policy, live(&ledger, auth.revocations(), NOW));
    let mut broker = BrokerFixture {
        response: Some(CommandState::Running),
        ..BrokerFixture::default()
    };
    supervisor
        .tick(live(&ledger, auth.revocations(), NOW), &mut broker)
        .unwrap();
    for i in 1..=u64::from(MAX_RESULT_READS) + 2 {
        let at = NOW + i * policy.reconcile_ms;
        report(&mut ledger, at);
        supervisor
            .tick(live(&ledger, auth.revocations(), at), &mut broker)
            .unwrap();
        let action = supervisor.item("failure").unwrap().unwrap().action.unwrap();
        assert_eq!((action.phase, action.reads), (Phase::AwaitingReceipt, 0));
    }
    assert_eq!(broker.reads, usize::from(MAX_RESULT_READS) + 2);
    let deadline = approval().expires_at;
    report(&mut ledger, deadline);
    supervisor
        .tick(live(&ledger, auth.revocations(), deadline), &mut broker)
        .unwrap();
    let action = supervisor.item("failure").unwrap().unwrap().action.unwrap();
    assert_eq!(action.phase, Phase::Held(HoldReason::Deadline));
    assert!(matches!(
        supervisor
            .tick(
                live(&ledger, auth.revocations(), deadline + 250),
                &mut NoWrites
            )
            .unwrap(),
        Tick::Sleep { .. }
    ));
}

#[test]
fn an_operator_can_query_an_exhausted_operation_once_without_resubmitting() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let mut ledger = ledger();
    let mut supervisor = ready(&path, &policy, live(&ledger, auth.revocations(), NOW));
    let mut broker = BrokerFixture::default();
    supervisor
        .tick(live(&ledger, auth.revocations(), NOW), &mut broker)
        .unwrap();
    for i in 1..=u64::from(MAX_RESULT_READS) {
        let at = NOW + i * policy.reconcile_ms;
        report(&mut ledger, at);
        supervisor
            .tick(live(&ledger, auth.revocations(), at), &mut broker)
            .unwrap();
    }
    drop(supervisor);
    let interval = policy.reconcile_ms;
    let mut supervisor = Supervisor::open(&path, policy).unwrap();
    let mut at = NOW + (u64::from(MAX_RESULT_READS) + 1) * interval;
    report(&mut ledger, at);
    let context = live(&ledger, auth.revocations(), at);
    assert!(matches!(
        supervisor.tick(context, &mut NoWrites).unwrap(),
        Tick::Sleep { .. }
    ));
    let Tick::Advanced { action, .. } = supervisor
        .recover_result("failure", context, &mut broker)
        .unwrap()
    else {
        panic!("missing recovery")
    };
    assert_eq!(action.phase, Phase::Held(HoldReason::RetryLimit));
    assert_eq!(broker.reads, usize::from(MAX_RESULT_READS) + 1);
    assert_eq!(
        supervisor
            .recover_result("failure", context, &mut NoWrites)
            .unwrap(),
        Tick::Sleep {
            until: at + interval
        }
    );

    at += interval;
    broker.response = Some(CommandState::Succeeded);
    let Tick::Advanced { action, .. } = supervisor
        .recover_result(
            "failure",
            live(&ledger, auth.revocations(), at),
            &mut broker,
        )
        .unwrap()
    else {
        panic!("missing recovery")
    };
    assert_eq!(action.phase, Phase::Finished);
    assert_eq!(broker.reads, usize::from(MAX_RESULT_READS) + 2);
}

#[test]
fn a_target_fence_changed_before_dispatch_remains_auditable_after_acknowledgement() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let mut ledger = ledger();
    let mut supervisor = ready(&path, &policy, live(&ledger, auth.revocations(), NOW));
    change_worker(&mut ledger, 1, ControlAction::Hold, NOW + 1);
    let context = live(&ledger, auth.revocations(), NOW + 1);
    let Tick::Advanced { action, .. } = supervisor.tick(context, &mut NoWrites).unwrap() else {
        panic!("missing hold")
    };
    assert_eq!(action.phase, Phase::Held(HoldReason::Target));
    supervisor.acknowledge("failure", context).unwrap();
    drop(supervisor);
    let mut reopened = Supervisor::open(&path, policy).unwrap();
    assert!(reopened.pending().unwrap().is_empty());
    assert_eq!(
        reopened.item("failure").unwrap().unwrap().action,
        Some(action)
    );
    assert!(matches!(
        reopened.tick(context, &mut NoWrites).unwrap(),
        Tick::Sleep { .. }
    ));
}

#[test]
fn target_verifies_the_payload_and_rejects_a_changed_ledger_fence() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let mut ledger = ledger();
    let mut supervisor = ready(&path, &policy, live(&ledger, auth.revocations(), NOW));
    let mut broker = BrokerFixture::default();
    supervisor
        .tick(live(&ledger, auth.revocations(), NOW), &mut broker)
        .unwrap();
    let exact = broker.command.unwrap();
    let running = receipt(&exact, CommandState::Running);
    let principal = actor(5);
    let verify = |ledger: &AgentLedger, receipt: &Receipt, now| {
        policy.verify_target(
            "specialist-handoff",
            TargetExecution {
                project: &exact.project,
                task: &exact.task,
                principal: &principal,
                receipt,
                ledger,
                now,
            },
        )
    };
    assert_eq!(
        verify(&ledger, &running, NOW).unwrap(),
        TargetPayload {
            choice: "specialist".into(),
            event: "failure".into(),
            agent: "worker".into(),
            agent_generation: 1,
            desired_revision: 1,
        }
    );
    let mut tampered = running.clone();
    tampered.payload = tampered.payload.replace("specialist", "evil");
    tampered.digest = hex::encode(tixology_workflow::managed_events::digest(
        tampered.payload.as_bytes(),
    ));
    assert_eq!(verify(&ledger, &tampered, NOW), Err(Error::Denied));
    assert_eq!(
        verify(&ledger, &running, running.expires_at),
        Err(Error::Denied)
    );
    let mut revised = ledger.clone();
    change_worker(
        &mut revised,
        1,
        ControlAction::Release {
            desired_revision: 2,
            assignment: None,
        },
        NOW + 1,
    );
    assert_eq!(verify(&revised, &running, NOW + 1), Err(Error::Denied));
    change_worker(
        &mut ledger,
        2,
        ControlAction::Recover {
            desired_revision: 1,
            assignment: None,
        },
        NOW + 1,
    );
    assert_eq!(verify(&ledger, &running, NOW + 1), Err(Error::Denied));
}
