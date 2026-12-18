mod common;

use common::*;
use tixology_agent_supervisor::*;
use tixology_workflow::{managed_authority::Permission, managed_events::EnvelopeKind};

#[derive(Default)]
struct Offline {
    writes: Vec<Dispatch>,
    result_reads: Vec<String>,
}

impl Broker for Offline {
    fn submit(&mut self, exact: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        assert!(
            self.writes
                .iter()
                .all(|sent| sent.operation != exact.operation)
        );
        self.writes.push(exact.clone());
        Err(BrokerError::Unavailable)
    }

    fn result(&mut self, exact: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        assert!(self.writes.iter().any(|sent| sent == exact));
        self.result_reads.push(exact.operation.clone());
        Err(BrokerError::NotFound)
    }
}

#[test]
fn all_broker_calls_share_durable_pacing_and_each_operation_has_a_read_limit() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let mut supervisor = Supervisor::create(&path, policy.clone(), NOW).unwrap();
    let mut ledger = ledger();

    for id in ["failure", "other-failure"] {
        let event = event(EventKind::AgentFailure, id);
        let mut approval = approval();
        approval.event = id.into();
        approval.event_digest = event.decision_digest(&actor(4)).unwrap();
        route(&mut supervisor, &policy, auth.revocations(), event);
        let signed = authorize(&policy, &approval, 6);
        supervisor
            .approve(approval, signed, live(&ledger, auth.revocations(), NOW))
            .unwrap();
    }
    let mut offline = Offline::default();
    let interval = policy.reconcile_ms;
    let context = live(&ledger, auth.revocations(), NOW);
    assert!(matches!(
        supervisor.tick(context, &mut offline).unwrap(),
        Tick::Advanced { .. }
    ));
    drop(supervisor);
    let mut supervisor = Supervisor::open(&path, policy).unwrap();
    assert_eq!(
        supervisor.tick(context, &mut offline).unwrap(),
        Tick::Sleep {
            until: NOW + interval
        }
    );
    for offset in 1..=2 * u64::from(MAX_RESULT_READS) + 3 {
        let now = NOW + offset * interval;
        report(&mut ledger, now);
        let context = live(&ledger, auth.revocations(), now);
        supervisor.tick(context, &mut offline).unwrap();
        assert_eq!(
            supervisor.tick(context, &mut offline).unwrap(),
            Tick::Sleep {
                until: now + interval
            }
        );
    }
    assert_eq!(offline.writes.len(), 2);
    assert_eq!(
        offline.result_reads.len(),
        2 * usize::from(MAX_RESULT_READS)
    );
    for item in supervisor.pending().unwrap() {
        let action = item.action.unwrap();
        assert_eq!(action.reads, MAX_RESULT_READS);
        assert_eq!(action.phase, Phase::Held(HoldReason::RetryLimit));
    }
}

#[test]
fn the_full_journal_retains_acknowledged_fences_and_refuses_a_new_event() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let ledger = ledger();
    let mut supervisor = Supervisor::create(&path, policy.clone(), NOW).unwrap();
    let first = format!("plan-{}", "a".repeat(64));
    route(
        &mut supervisor,
        &policy,
        auth.revocations(),
        event(EventKind::Proposal, &first),
    );
    supervisor
        .acknowledge(&first, live(&ledger, auth.revocations(), NOW))
        .unwrap();
    for index in 1..MAX_EVENTS {
        route(
            &mut supervisor,
            &policy,
            auth.revocations(),
            event(EventKind::Proposal, &format!("proposal-{index}")),
        );
    }
    drop(supervisor);
    let mut supervisor = Supervisor::open(&path, policy.clone()).unwrap();
    assert_eq!(supervisor.pending().unwrap().len(), MAX_EVENTS - 1);
    let original = event(EventKind::Proposal, &first);
    let signed = proof(
        &policy,
        4,
        Permission::Message,
        EnvelopeKind::Command,
        &original.id,
        &original.payload().unwrap(),
    );
    assert!(
        !supervisor
            .route(original, &signed, auth.revocations(), NOW)
            .unwrap()
    );
    let mut new = event(EventKind::CapacityAlert, "after-limit");
    new.task = first.clone();
    let signed = proof(
        &policy,
        4,
        Permission::Message,
        EnvelopeKind::Command,
        &new.id,
        &new.payload().unwrap(),
    );
    assert_eq!(
        supervisor.route(new, &signed, auth.revocations(), NOW),
        Err(Error::Capacity)
    );
    assert!(supervisor.item(&first).unwrap().unwrap().acknowledged);
}
