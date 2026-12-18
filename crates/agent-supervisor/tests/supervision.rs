use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use tixology_agent_host::{
    AgentControl, AgentLedger, AgentReport, Arch, Budget, ControlAction, Enrollment, HostSpec,
    LedgerPolicy, ObservedState, Operation, Os, Runtime, Sandbox, sign_agent_control,
    sign_agent_report, sign_enrollment,
};
use tixology_agent_supervisor::*;
use tixology_identity::{
    managed_authority::{Grant, Scope, sign_grant, sign_request},
    public_key,
};
use tixology_workflow::{
    managed_authority::{
        Authority, AuthorityPolicy, Permission, Principal, RevocationSnapshot, Role, request_claim,
    },
    managed_events::{Cursor, Envelope, EnvelopeKind, Stream, VERSION, digest},
};

const NOW: u64 = 1_000_000;
const HOST: &str = "host";

fn key(n: u8) -> String {
    format!("{n:064x}")
}
fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

fn policy() -> Policy {
    Policy {
        stream: Stream {
            scope: "fixture".into(),
            subject: "urn:tixology:managed:resource/fixture/agent/supervisor".into(),
            generation: 1,
        },
        host: HOST.into(),
        supervisor_agent: "supervisor".into(),
        supervisor_generation: 1,
        supervisor: actor(3),
        authority_root: actor(1),
        publishers: [actor(4), actor(6)].into(),
        instruction_senders: [actor(6)].into(),
        approvers: [actor(4), actor(6)].into(),
        actions: [(
            "specialist-handoff".into(),
            ActionPin {
                effect: Effect::Restart,
                trigger: EventKind::AgentFailure,
                agent: "worker".into(),
                task: "task".into(),
                grant: "restart-worker".into(),
                target: actor(5),
                audience: HOST.into(),
                command: "restart".into(),
                generation: "a".repeat(64),
                choice: "specialist".into(),
            },
        )]
        .into(),
        reconcile_ms: 250,
    }
}

fn empty_authority(policy: &Policy) -> Authority {
    let principal = Principal {
        key: policy.authority_root.clone(),
        role: Role::Supervisor,
        permissions: Default::default(),
    };
    Authority::new(
        AuthorityPolicy::new(
            policy.stream.clone(),
            policy.authority_root.clone(),
            vec![principal],
        )
        .unwrap(),
        1,
    )
    .unwrap()
}

fn ledger_policy() -> LedgerPolicy {
    LedgerPolicy {
        operator: actor(1),
        enrollment: sign_enrollment(
            &key(1),
            Enrollment {
                project: "fixture".into(),
                host: HostSpec {
                    id: HOST.into(),
                    dedicated_account: "fixture-account".into(),
                    public_key: actor(2),
                    os: Os::Linux,
                    arch: Arch::X86_64,
                    maximum: Budget {
                        slots: 4,
                        cpu_millis: 400,
                        memory_mib: 1024,
                    },
                    sandboxes: [Sandbox::Namespaces].into(),
                    runtimes: [(Runtime::Codex, "1".into())].into(),
                    capabilities: Default::default(),
                    operations: [Operation::Admit].into(),
                },
            },
        )
        .unwrap(),
        cadence_ms: 1_000,
        ttl_ms: 10_000,
        max_recovery_attempts: 2,
    }
}

fn ledger() -> AgentLedger {
    let mut ledger = AgentLedger::new(ledger_policy(), NOW).unwrap();
    for (sequence, agent) in [(1, "supervisor"), (2, "worker")] {
        ledger
            .apply_control(
                &sign_agent_control(
                    &key(1),
                    AgentControl {
                        project: "fixture".into(),
                        host: HOST.into(),
                        agent: agent.into(),
                        epoch: 1,
                        generation: 1,
                        sequence,
                        action: ControlAction::Register {
                            desired_revision: 1,
                            assignment: None,
                        },
                        issued_at: NOW,
                        expires_at: NOW + 10_000,
                    },
                )
                .unwrap(),
                NOW,
            )
            .unwrap();
    }
    report(&mut ledger, NOW);
    ledger
}

fn report(ledger: &mut AgentLedger, at: u64) {
    ledger
        .apply_report(
            &sign_agent_report(
                &key(2),
                AgentReport {
                    project: "fixture".into(),
                    host: HOST.into(),
                    agent: "supervisor".into(),
                    epoch: ledger.epoch(),
                    generation: 1,
                    sequence: at - NOW + 1,
                    progress: 0,
                    state: ObservedState::Ready,
                    runtime_versions: BTreeMap::from([(Runtime::Codex, "1".into())]),
                    acked_revision: 1,
                    issued_at: at,
                    expires_at: at + 10_000,
                },
            )
            .unwrap(),
            at,
        )
        .unwrap();
}

fn proof(
    policy: &Policy,
    signer: u8,
    permission: Permission,
    kind: EnvelopeKind,
    id: &str,
    payload: &[u8],
) -> Proof {
    let stream = policy.stream.clone();
    let grant = sign_grant(
        &key(1),
        Grant {
            issuer: actor(1),
            recipient: actor(signer),
            scope: Scope {
                project: stream.scope.clone(),
                resource: stream.subject.clone(),
                generation: stream.generation,
            },
            permissions: [permission].into(),
            issued_at: NOW,
            expires_at: NOW + 9_000,
            parent: None,
        },
    )
    .unwrap();
    let envelope = Envelope {
        version: VERSION,
        kind,
        stream: stream.clone(),
        actor: actor(signer),
        correlation: id.into(),
        operation_key: id.into(),
        sequence: 1,
        payload_digest: digest(payload),
        expires_at: NOW + 8_000,
        cursor: Cursor {
            stream,
            sequence: 1,
        },
    };
    let request = sign_request(
        &key(signer),
        request_claim(&envelope, permission, grant.grant.digest().unwrap()).unwrap(),
    )
    .unwrap();
    Proof {
        envelope,
        request,
        chain: vec![grant],
    }
}

fn event(kind: EventKind, id: &str) -> Event {
    Event {
        id: id.into(),
        kind,
        task: "task".into(),
        reference: "broker-event".into(),
    }
}

fn approval() -> Approval {
    Approval {
        event: "failure".into(),
        action: "specialist-handoff".into(),
        agent_generation: 1,
        event_digest: event(EventKind::AgentFailure, "failure")
            .decision_digest(&actor(4))
            .unwrap(),
        policy_digest: policy().digest().unwrap(),
        desired_revision: 1,
        expires_at: NOW + 8_000,
    }
}

fn authorize(policy: &Policy, decision: &Approval, actor: u8) -> Authorization {
    let pin = &policy.actions[&decision.action];
    Authorization {
        approval: proof(
            policy,
            actor,
            Permission::Lifecycle,
            EnvelopeKind::Command,
            &decision.event,
            &decision.payload().unwrap(),
        ),
        delegation: Some(proof(
            policy,
            actor,
            Permission::Delegate,
            EnvelopeKind::Command,
            &decision.event,
            &decision.delegation_payload(pin).unwrap(),
        )),
    }
}

fn route(
    supervisor: &mut Supervisor,
    policy: &Policy,
    revocations: &RevocationSnapshot,
    event: Event,
) {
    let proof = proof(
        policy,
        4,
        Permission::Message,
        EnvelopeKind::Command,
        &event.id,
        &event.payload().unwrap(),
    );
    assert!(supervisor.route(event, &proof, revocations, NOW).unwrap());
}

fn live<'a>(ledger: &'a AgentLedger, revocations: &'a RevocationSnapshot, now: u64) -> Live<'a> {
    Live {
        ledger,
        revocations,
        now,
    }
}

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

struct NoWrites;

impl Broker for NoWrites {
    fn submit(&mut self, _: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        panic!("unexpected dispatch")
    }
    fn result(&mut self, _: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        panic!("unexpected reconciliation")
    }
}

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
    drop(supervisor);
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
