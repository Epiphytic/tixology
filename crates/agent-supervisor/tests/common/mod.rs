#![allow(dead_code)]

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt};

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

pub const NOW: u64 = 1_000_000;
const HOST: &str = "host";

fn key(n: u8) -> String {
    format!("{n:064x}")
}
pub fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

pub fn policy() -> Policy {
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

pub fn empty_authority(policy: &Policy) -> Authority {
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

pub fn ledger_policy() -> LedgerPolicy {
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

pub fn ledger() -> AgentLedger {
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

pub fn change_worker(ledger: &mut AgentLedger, generation: u64, action: ControlAction, now: u64) {
    let control = AgentControl {
        project: "fixture".into(),
        host: HOST.into(),
        agent: "worker".into(),
        epoch: ledger.epoch(),
        generation,
        sequence: ledger.control_sequence() + 1,
        action,
        issued_at: now,
        expires_at: now + 10_000,
    };
    ledger
        .apply_control(&sign_agent_control(&key(1), control).unwrap(), now)
        .unwrap();
}

pub fn report(ledger: &mut AgentLedger, at: u64) {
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

pub fn proof(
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

pub fn event(kind: EventKind, id: &str) -> Event {
    Event {
        id: id.into(),
        kind,
        task: "task".into(),
        reference: "broker-event".into(),
    }
}

pub fn approval() -> Approval {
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

pub fn authorize(policy: &Policy, decision: &Approval, actor: u8) -> Authorization {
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

pub fn route(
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

pub fn live<'a>(
    ledger: &'a AgentLedger,
    revocations: &'a RevocationSnapshot,
    now: u64,
) -> Live<'a> {
    Live {
        ledger,
        revocations,
        now,
    }
}

pub fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

pub struct NoWrites;

impl Broker for NoWrites {
    fn submit(&mut self, _: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        panic!("unexpected dispatch")
    }
    fn result(&mut self, _: &Dispatch) -> std::result::Result<Receipt, BrokerError> {
        panic!("unexpected reconciliation")
    }
}
