use std::path::Path;

use tixology_agent_host::AgentLedger;
use tixology_agent_supervisor::{
    ActionPin, Approval, Authorization, Broker, BrokerError, CommandState, Dispatch, Effect, Event,
    EventKind, Live, Policy, Proof, Receipt, Supervisor, TargetExecution,
};
use tixology_workflow::{
    managed_authority::{
        Authority, AuthorityPolicy, Permission, Principal, RevocationSnapshot, Role,
    },
    managed_events::digest,
};

use crate::{hosts::BUILD_HOST, local::*};

pub const PROPOSAL: &str = "project-proposal";
pub const FEEDBACK: &str = "review-feedback";
const ESCALATE: &str = "escalate-review";
const NOTIFY: &str = "operator-review-notification";

pub fn policy() -> Policy {
    Policy {
        stream: stream("agent", "supervisor"),
        host: BUILD_HOST.id.into(),
        supervisor_agent: "supervisor".into(),
        supervisor_generation: 1,
        supervisor: actor(SUPERVISOR),
        authority_root: actor(AUTHORITY),
        publishers: [actor(INITIATOR), actor(REVIEWER)].into(),
        instruction_senders: [actor(INITIATOR)].into(),
        approvers: [actor(APPROVER)].into(),
        actions: [(
            ESCALATE.into(),
            ActionPin {
                effect: Effect::Escalate,
                trigger: EventKind::ReviewFeedback,
                agent: "operator-desk".into(),
                task: "review".into(),
                grant: "notify-operator".into(),
                target: actor(OPERATOR),
                audience: BUILD_HOST.id.into(),
                command: NOTIFY.into(),
                generation: hex::encode(digest(b"operator fixture lease")),
                choice: "artifact-review".into(),
            },
        )]
        .into(),
        reconcile_ms: 250,
    }
}

pub fn current<'a>(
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

pub fn authority(policy: &Policy) -> Authority {
    let root = Principal {
        key: actor(AUTHORITY),
        role: Role::Supervisor,
        permissions: [Permission::Message].into(),
    };
    Authority::new(
        AuthorityPolicy::new(policy.stream.clone(), actor(AUTHORITY), vec![root]).unwrap(),
        1,
    )
    .unwrap()
}

pub fn route(
    supervisor: &mut Supervisor,
    policy: &Policy,
    event: Event,
    who: u8,
    revocations: &RevocationSnapshot,
    now: u64,
) {
    let signed = envelope(policy, &event.id, &event.payload().unwrap(), who);
    assert!(supervisor.route(event, &signed, revocations, now).unwrap());
}

pub fn approve(
    supervisor: &mut Supervisor,
    policy: &Policy,
    event: &Event,
    live: Live<'_>,
) -> String {
    let approval = Approval {
        event: event.id.clone(),
        action: ESCALATE.into(),
        policy_digest: policy.digest().unwrap(),
        event_digest: event.decision_digest(&actor(REVIEWER)).unwrap(),
        agent_generation: 1,
        desired_revision: 1,
        expires_at: DEADLINE,
    };
    let proof = envelope(policy, &event.id, &approval.payload().unwrap(), APPROVER);
    supervisor
        .approve(
            approval,
            Authorization {
                approval: proof,
                delegation: None,
            },
            live,
        )
        .unwrap()
}

fn envelope(policy: &Policy, id: &str, bytes: &[u8], who: u8) -> Proof {
    let grant = grant(&policy.stream, who, Permission::Message);
    let envelope = command(&policy.stream, who, id, bytes);
    let request = proof(&envelope, who, Permission::Message, &grant);
    Proof {
        envelope,
        request,
        chain: vec![grant],
    }
}

pub struct Ports<'a> {
    root: &'a Path,
    pub now: u64,
    pub broker_calls: u32,
    pub model_calls: u32,
}

impl<'a> Ports<'a> {
    pub fn new(root: &'a Path, now: u64) -> Self {
        Self {
            root,
            now,
            broker_calls: 0,
            model_calls: 0,
        }
    }

    pub fn require_operator(&self, policy: &Policy, ledger: &AgentLedger, exact: &Dispatch) {
        let running = receipt(exact, CommandState::Running, self.now);
        let target = policy
            .verify_target(
                ESCALATE,
                TargetExecution {
                    project: PROJECT,
                    task: "review",
                    principal: &actor(OPERATOR),
                    receipt: &running,
                    ledger,
                    now: self.now,
                },
            )
            .unwrap();
        assert_eq!(target.choice, "artifact-review");
        assert_eq!(target.event, FEEDBACK);
        assert_eq!(target.agent, "operator-desk");
    }
}

impl Broker for Ports<'_> {
    fn submit(&mut self, command: &Dispatch) -> Result<Receipt, BrokerError> {
        self.broker_calls += 1;
        if command.command != NOTIFY {
            // The fixture's model adapter records requests without executing them.
            self.model_calls += 1;
            return Err(BrokerError::Rejected);
        }
        once(&self.root.join("escalation.json"), command);
        Ok(receipt(command, CommandState::Submitted, self.now))
    }

    fn result(&mut self, command: &Dispatch) -> Result<Receipt, BrokerError> {
        self.broker_calls += 1;
        let sent: Dispatch = load(&self.root.join("escalation.json"));
        assert!(sent == *command);
        once(&self.root.join("escalation-read.json"), &sent.operation);
        let terminal: Receipt = load(&self.root.join("operator-confirmed.json"));
        Ok(terminal)
    }
}

pub fn receipt(exact: &Dispatch, state: CommandState, at: u64) -> Receipt {
    let (version, result) = match state {
        CommandState::Submitted => (1, None),
        CommandState::Running => (3, None),
        CommandState::Succeeded => (4, Some("operator-confirmed".into())),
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
        updated_at: at,
    }
}
