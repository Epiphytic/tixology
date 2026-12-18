mod common;

use std::{fs, path::Path, process::Command};

use common::*;
use tixology_agent_host::AgentLedger;
use tixology_agent_supervisor::*;
use tixology_workflow::{managed_authority::Permission, managed_events::EnvelopeKind};

#[test]
fn all_topics_route_without_authorizing_effects_and_approvals_are_independent() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let policy = policy();
    let auth = empty_authority(&policy);
    let mut supervisor = Supervisor::create(&path, policy.clone(), NOW).unwrap();
    for (kind, name) in [
        (EventKind::Proposal, "proposal"),
        (EventKind::DependencyChange, "dependency"),
        (EventKind::AgentFailure, "failure"),
        (EventKind::StaleWork, "stale"),
        (EventKind::ReviewFeedback, "review"),
        (EventKind::CapacityAlert, "capacity"),
        (EventKind::UserInstruction, "instruction"),
    ] {
        let item = event(kind, name);
        if kind == EventKind::UserInstruction {
            let p = proof(
                &policy,
                6,
                Permission::Message,
                EnvelopeKind::Command,
                name,
                &item.payload().unwrap(),
            );
            assert!(supervisor.route(item, &p, auth.revocations(), NOW).unwrap());
        } else {
            route(&mut supervisor, &policy, auth.revocations(), item);
        }
    }
    assert_eq!(supervisor.pending().unwrap().len(), 7);
    let ledger = ledger();
    let context = live(&ledger, auth.revocations(), NOW);
    assert!(matches!(
        supervisor.tick(context, &mut NoWrites).unwrap(),
        Tick::Sleep { .. }
    ));
    let approval = approval();
    for signer in [3, 4, 5] {
        assert_eq!(
            supervisor.approve(
                approval.clone(),
                authorize(&policy, &approval, signer),
                context
            ),
            Err(Error::Denied)
        );
    }
    let mut lifecycle_only = authorize(&policy, &approval, 6);
    lifecycle_only.delegation = None;
    assert_eq!(
        supervisor.approve(approval.clone(), lifecycle_only, context),
        Err(Error::Denied)
    );
    let mut amended = approval.clone();
    amended.action = "arbitrary-restart".into();
    let signed = Authorization {
        approval: proof(
            &policy,
            6,
            Permission::Lifecycle,
            EnvelopeKind::Command,
            &amended.event,
            &amended.payload().unwrap(),
        ),
        delegation: None,
    };
    assert_eq!(
        supervisor.approve(amended, signed, context),
        Err(Error::Denied)
    );
    supervisor.acknowledge("proposal", context).unwrap();
    assert_eq!(supervisor.pending().unwrap().len(), 6);
}

#[test]
fn approval_binds_the_policy_and_revocation_before_dispatch() {
    let dir = directory();
    let path = dir.path().canonicalize().unwrap().join("queue.db");
    let original = policy();
    let mut policy = original.clone();
    policy.actions.get_mut("specialist-handoff").unwrap().choice = "other-profile".into();
    let mut auth = empty_authority(&policy);
    let mut supervisor = Supervisor::create(&path, policy.clone(), NOW).unwrap();
    let ledger = ledger();
    route(
        &mut supervisor,
        &policy,
        auth.revocations(),
        event(EventKind::AgentFailure, "failure"),
    );
    let mut approval = approval();
    let signed = authorize(&original, &approval, 6);
    assert_eq!(
        supervisor.approve(
            approval.clone(),
            signed,
            live(&ledger, auth.revocations(), NOW)
        ),
        Err(Error::Denied)
    );

    approval.policy_digest = policy.digest().unwrap();
    let signed = authorize(&policy, &approval, 6);
    let revoked = signed.delegation.as_ref().unwrap().chain[0]
        .grant
        .digest()
        .unwrap();
    supervisor
        .approve(approval, signed, live(&ledger, auth.revocations(), NOW))
        .unwrap();
    auth.revoke(revoked).unwrap();
    let Tick::Advanced { action, .. } = supervisor
        .tick(live(&ledger, auth.revocations(), NOW), &mut NoWrites)
        .unwrap()
    else {
        panic!("expected hold")
    };
    assert_eq!(action.phase, Phase::Held(HoldReason::Authority));
    let context = live(&ledger, auth.revocations(), NOW);
    supervisor.acknowledge("failure", context).unwrap();
    assert!(supervisor.pending().unwrap().is_empty());
    assert_eq!(
        supervisor.recover_result("failure", context, &mut NoWrites),
        Err(Error::Conflict)
    );
    drop(supervisor);
    let reopened = Supervisor::open(&path, policy).unwrap();
    let item = reopened.item("failure").unwrap().unwrap();
    assert!(item.acknowledged);
    assert_eq!(item.action, Some(action));
    drop(reopened);
    assert!(matches!(
        Supervisor::open(&path, original),
        Err(Error::Invalid)
    ));
}

struct CrashBroker<'a>(&'a Path);
impl Broker for CrashBroker<'_> {
    fn submit(&mut self, dispatch: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        let file = fs::File::options()
            .write(true)
            .create_new(true)
            .open(self.0)
            .unwrap();
        serde_json::to_writer(&file, dispatch).unwrap();
        file.sync_all().unwrap();
        std::process::exit(44)
    }
    fn result(&mut self, _: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        panic!("unexpected reconciliation")
    }
}

struct Remote<'a>(&'a Path, u8);
impl Broker for Remote<'_> {
    fn submit(&mut self, _: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        panic!("replayed side effect")
    }
    fn result(&mut self, exact: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        self.1 += 1;
        let sent: Dispatch = serde_json::from_reader(fs::File::open(self.0).unwrap()).unwrap();
        assert!(sent == *exact);
        Ok(Receipt {
            grant: sent.grant,
            issuer: sent.issuer,
            target: sent.target,
            audience: sent.audience,
            command: sent.command,
            generation: sent.generation,
            operation: sent.operation,
            expires_at: sent.expires_at,
            payload: sent.payload,
            digest: sent.digest,
            version: 4,
            state: CommandState::Succeeded,
            result: Some("restarted".into()),
            updated_at: NOW + 50,
        })
    }
}

#[test]
fn restart_after_dispatch_uses_only_the_exact_broker_result() {
    const CHILD_DIR: &str = "TIX_SUPERVISOR_CRASH_FIXTURE";
    let policy = policy();
    let auth = empty_authority(&policy);
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let root = Path::new(&path);
        let mut supervisor = Supervisor::open(&root.join("queue.db"), policy).unwrap();
        supervisor
            .tick(
                live(&ledger(), auth.revocations(), NOW),
                &mut CrashBroker(&root.join("remote")),
            )
            .unwrap();
        panic!("did not reach the broker")
    }

    let dir = directory();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("queue.db");
    let mut supervisor = Supervisor::create(&path, policy.clone(), NOW).unwrap();
    let ledger = ledger();
    route(
        &mut supervisor,
        &policy,
        auth.revocations(),
        event(EventKind::AgentFailure, "failure"),
    );
    let approval = approval();
    let signed = authorize(&policy, &approval, 6);
    let operation = supervisor
        .approve(approval, signed, live(&ledger, auth.revocations(), NOW))
        .unwrap();
    drop(supervisor);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "restart_after_dispatch_uses_only_the_exact_broker_result",
        ])
        .env(CHILD_DIR, &root)
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(44),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );

    let mut supervisor = Supervisor::open(&path, policy.clone()).unwrap();
    let at = NOW + 250;
    let mut restarted =
        AgentLedger::recover(ledger_policy(), &ledger.checkpoint().unwrap(), at).unwrap();
    let remote_path = root.join("remote");
    let mut remote = Remote(&remote_path, 0);
    assert!(matches!(
        supervisor
            .tick(live(&restarted, auth.revocations(), at), &mut remote)
            .unwrap(),
        Tick::Sleep { .. }
    ));
    assert_eq!(remote.1, 0);
    report(&mut restarted, at);
    let outcome = supervisor
        .tick(live(&restarted, auth.revocations(), at), &mut remote)
        .unwrap();
    let Tick::Advanced { action, .. } = outcome else {
        panic!("missing reconciliation")
    };
    assert_eq!(
        (action.operation, action.phase, action.state),
        (operation, Phase::Finished, Some(CommandState::Succeeded))
    );
    drop(supervisor);
    let mut supervisor = Supervisor::open(&path, policy).unwrap();
    supervisor
        .tick(live(&restarted, auth.revocations(), at + 500), &mut remote)
        .unwrap();
    assert_eq!(remote.1, 1);
}
