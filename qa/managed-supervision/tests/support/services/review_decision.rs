use serde::{Deserialize, Serialize};
use tixology_agent_pool::Binding;
use tixology_identity::managed_authority::{SignedGrant, SignedRequest};
use tixology_workflow::{
    managed_authority::{Admission, Authority, AuthorityError, Permission},
    managed_events::Envelope,
    managed_workflows::{
        Bundle, Catalog, Definition, Effect, EvidenceKind, Guard, Input, InputEvent, Instance,
        ObjectKind, Role, State, Topic, Transition, Trigger, WorkflowError,
    },
};

use crate::local::{REVOKED, command, grant, proof};

use super::{Artifact, Service};

const DECISION: &str = "artifact-verdict";

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Approve,
    Reject,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDecision {
    pub verdict: Verdict,
    envelope: Envelope,
    grant: SignedGrant,
    signature: SignedRequest,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReviewError {
    Authority(AuthorityError),
    Workflow(WorkflowError),
    Binding,
}

fn payload(
    artifact: &Artifact,
    builder: &Binding,
    reviewer: &Binding,
    verdict: Verdict,
) -> Vec<u8> {
    serde_json::to_vec(&(
        "ms05-artifact-verdict-v1",
        artifact.digest,
        builder,
        reviewer,
        verdict,
    ))
    .unwrap()
}

impl Service {
    pub fn sign_review(
        &self,
        artifact: &Artifact,
        builder: &Binding,
        reviewer: &Binding,
        who: u8,
        verdict: Verdict,
    ) -> ReviewDecision {
        let grant = grant(&self.stream, who, Permission::Execute);
        let envelope = command(
            &self.stream,
            who,
            DECISION,
            &payload(artifact, builder, reviewer, verdict),
        );
        let signature = proof(&envelope, who, Permission::Execute, &grant);
        ReviewDecision {
            verdict,
            envelope,
            grant,
            signature,
        }
    }

    pub fn verify_review(
        &self,
        artifact: &Artifact,
        builder: &Binding,
        reviewer: &Binding,
        decision: &ReviewDecision,
        now: u64,
    ) -> Result<(), ReviewError> {
        let envelope = &decision.envelope;
        if envelope.operation_key != DECISION || envelope.correlation != DECISION {
            return Err(ReviewError::Binding);
        }
        let body = payload(artifact, builder, reviewer, decision.verdict);
        let mut authority = Authority::new(self.authority(), 1).map_err(ReviewError::Authority)?;
        authority
            .revoke(
                grant(&self.stream, REVOKED, Permission::Execute)
                    .grant
                    .digest()
                    .unwrap(),
            )
            .map_err(ReviewError::Authority)?;
        authority
            .admit(
                Admission {
                    permission: Permission::Execute,
                    envelope,
                    payload: &body,
                    request: &decision.signature,
                    chain: std::slice::from_ref(&decision.grant),
                },
                now,
            )
            .map_err(ReviewError::Authority)?;

        // Both candidate actors have the same signed Execute scope. The
        // authenticated artifact author is a participant, so the product
        // workflow refuses that actor's attempted review on independence.
        artifact.verify(builder);
        let outcome =
            independent_workflow(artifact, decision, now).map_err(ReviewError::Workflow)?;
        if outcome != State::Completed || envelope.actor != reviewer.exact.signer {
            return Err(ReviewError::Binding);
        }
        Ok(())
    }
}

fn independent_workflow(
    artifact: &Artifact,
    decision: &ReviewDecision,
    now: u64,
) -> Result<State, WorkflowError> {
    let step = |from, trigger, to, guard| Transition {
        from,
        trigger,
        to,
        guard,
        required: [EvidenceKind::ReleaseAttestation].into(),
        effect: Effect::None,
    };
    let mut catalog = Catalog::default();
    let pin = catalog.register(Bundle {
        workflows: vec![Definition {
            name: DECISION.into(),
            kind: ObjectKind::Release,
            transitions: vec![
                step(
                    State::Pending,
                    Trigger::Signal(Topic::ChangeReady),
                    State::AwaitingApproval,
                    Guard::Role(Role::Worker),
                ),
                step(
                    State::AwaitingApproval,
                    Trigger::Approved,
                    State::Completed,
                    Guard::IndependentReviewer,
                ),
                step(
                    State::AwaitingApproval,
                    Trigger::Rejected,
                    State::Failed,
                    Guard::IndependentReviewer,
                ),
            ],
        }],
    })?;
    let builder = &artifact.builder.request.actor;
    let mut workflow = Instance::start(&catalog, pin, DECISION, builder, now)?;
    let input = |event| Input {
        at: now,
        event,
        evidence: [(EvidenceKind::ReleaseAttestation, artifact.digest)].into(),
    };
    workflow.advance(
        &catalog,
        &input(InputEvent::Signal {
            topic: Topic::ChangeReady,
            actor: builder.clone(),
            role: Role::Worker,
        }),
    )?;
    workflow.advance(
        &catalog,
        &input(InputEvent::Approval {
            accepted: decision.verdict == Verdict::Approve,
            actor: decision.envelope.actor.clone(),
            role: Role::Reviewer,
        }),
    )?;
    Ok(workflow.state())
}
