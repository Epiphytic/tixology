use std::path::Path;

use serde::{Deserialize, Serialize};
use tixology_agent_journal::{
    Journal, inspect_journal,
    ops::{DeliveryVerdict, MessageId, OpsError},
};
use tixology_agent_pool::Binding;
use tixology_agent_services::{
    Action, ActionKind, Callback, CallbackClaim, Error, Executor, Intent, Receipt, Registration,
    Registry,
};
use tixology_identity::managed_authority::{Request, SignedGrant, SignedRequest};
use tixology_workflow::{
    managed_authority::{Admission, AuthorityError, AuthorityPolicy, Permission, Principal, Role},
    managed_events::{CommandResult, Cursor, Envelope, EnvelopeKind, Stream, digest},
};

use crate::local::*;

#[path = "services/operator_evidence.rs"]
mod operator_evidence;
#[path = "services/review_decision.rs"]
mod review_decision;
pub use operator_evidence::{EVIDENCE, OperatorEvidence};
pub use review_decision::{ReviewDecision, ReviewError, Verdict};

#[derive(Clone, Deserialize, Serialize)]
pub struct Artifact {
    pub bytes: Vec<u8>,
    pub digest: [u8; 32],
    pub builder: SignedRequest,
}

impl Artifact {
    fn request(binding: &Binding, bytes: &[u8]) -> Request {
        Request {
            actor: actor(BUILDER),
            permission: Permission::Execute,
            grant_digest: digest(
                &serde_json::to_vec(&("ms05-artifact-v1", &binding.exact)).unwrap(),
            ),
            envelope_digest: digest(bytes),
        }
    }

    pub fn build(binding: &Binding, bytes: Vec<u8>) -> Self {
        let request = Self::request(binding, &bytes);
        Self {
            digest: request.envelope_digest,
            builder: sign(BUILDER, request),
            bytes,
        }
    }

    pub fn verify(&self, binding: &Binding) {
        assert_eq!(binding.exact.signer, actor(BUILDER));
        let request = Self::request(binding, &self.bytes);
        assert_eq!(self.digest, request.envelope_digest);
        assert_eq!(self.builder.request, request);
        self.builder.verify().unwrap();
    }
}

#[derive(Deserialize, Serialize)]
struct SignedCommand {
    envelope: Envelope,
    bytes: Vec<u8>,
    grant: SignedGrant,
    request: SignedRequest,
}

impl SignedCommand {
    fn admission(&self, permission: Permission) -> Admission<'_> {
        Admission {
            permission,
            envelope: &self.envelope,
            payload: &self.bytes,
            request: &self.request,
            chain: std::slice::from_ref(&self.grant),
        }
    }
}

pub struct Service {
    id: &'static str,
    intent: Intent,
    registry: Registry,
    requestor: u8,
    callback: u8,
    stream: Stream,
    permission: Permission,
}

impl Service {
    pub fn review(artifact: &Artifact, review: &Binding) -> Self {
        assert_eq!(review.exact.signer, actor(REVIEWER));
        let effect = digest(
            &serde_json::to_vec(&("ms05-review-v1", artifact.digest, &review.exact)).unwrap(),
        );
        Self::new(
            "artifact-review",
            Action::LocalProcess {
                id: "artifact-review".into(),
            },
            REVIEWER,
            REVIEWER,
            effect,
        )
    }

    pub fn intervention(operation: &tixology_agent_supervisor::Dispatch) -> Self {
        assert_eq!(operation.target, actor(OPERATOR));
        Self::new(
            "operator-intervention",
            Action::HumanApproval {
                id: "operator-intervention".into(),
            },
            SUPERVISOR,
            OPERATOR,
            digest(&serde_json::to_vec(operation).unwrap()),
        )
    }

    fn new(
        id: &'static str,
        action: Action,
        requestor: u8,
        callback: u8,
        definition_digest: [u8; 32],
    ) -> Self {
        let registry = Registry::new(vec![Registration {
            id: id.into(),
            kind: action.kind(),
            definition_digest,
            callback_key: Some(actor(callback)),
        }])
        .unwrap();
        Self {
            id,
            requestor,
            callback,
            stream: stream("service", id),
            registry,
            permission: action.kind().permission(),
            intent: Intent {
                action,
                not_before: NOW + 200,
            },
        }
    }

    fn authority(&self) -> AuthorityPolicy {
        let permissions = [self.permission].into();
        AuthorityPolicy::new(
            self.stream.clone(),
            actor(AUTHORITY),
            vec![
                Principal {
                    key: actor(AUTHORITY),
                    role: Role::Supervisor,
                    permissions,
                },
                Principal {
                    key: actor(self.requestor),
                    role: Role::Worker,
                    permissions: [self.permission].into(),
                },
                Principal {
                    key: actor(REVOKED),
                    role: Role::Worker,
                    permissions: [self.permission].into(),
                },
                Principal {
                    key: actor(BUILDER),
                    role: Role::Worker,
                    permissions: [self.permission].into(),
                },
            ],
        )
        .unwrap()
    }

    pub fn claim(&self, root: &Path, now: u64) -> CallbackClaim {
        let mut journal = Journal::create(&root.join(self.id), self.id, 1).unwrap();
        let bytes = self.registry.payload(&self.intent).unwrap();
        if self.intent.action.kind() == ActionKind::LocalProcess {
            let revoked_grant = grant(&self.stream, REVOKED, self.permission);
            journal
                .revoke_grant(self.authority(), revoked_grant.grant.digest().unwrap())
                .unwrap();
            let envelope = command(&self.stream, REVOKED, self.id, &bytes);
            let request = proof(&envelope, REVOKED, self.permission, &revoked_grant);
            let admission = Admission {
                permission: self.permission,
                envelope: &envelope,
                payload: &bytes,
                request: &request,
                chain: &[revoked_grant],
            };
            let denied = Executor::new(&mut journal, &self.registry).admit(
                &self.intent,
                self.authority(),
                admission,
                now,
            );
            assert!(matches!(
                denied,
                Err(Error::Journal(OpsError::Authority(AuthorityError::Revoked)))
            ));
        }
        let envelope = command(&self.stream, self.requestor, self.id, &bytes);
        let grant = grant(&self.stream, self.requestor, self.permission);
        let request = proof(&envelope, self.requestor, self.permission, &grant);
        let signed = SignedCommand {
            envelope,
            bytes,
            grant,
            request,
        };
        let admission = || signed.admission(self.permission);
        let mut executor = Executor::new(&mut journal, &self.registry);
        executor
            .admit(&self.intent, self.authority(), admission(), now)
            .unwrap();
        let fence = executor
            .claim(&self.intent, self.authority(), admission(), now)
            .unwrap();
        assert!(matches!(
            executor.claim(&self.intent, self.authority(), admission(), now),
            Err(Error::Journal(OpsError::Held))
        ));
        once(&root.join(format!("{}.command", self.id)), &signed);
        let envelope = signed.envelope;
        let result = CommandResult::Succeeded;
        CallbackClaim {
            attempt: fence.attempt(),
            result,
            command: envelope.clone(),
            receipt: Envelope {
                actor: actor(self.callback),
                kind: EnvelopeKind::Receipt,
                sequence: 2,
                cursor: Cursor {
                    stream: self.stream.clone(),
                    sequence: 2,
                },
                payload_digest: digest(result.as_bytes()),
                ..envelope
            },
        }
    }

    pub fn accept(
        &self,
        root: &Path,
        claim: &CallbackClaim,
        accepted: &Callback,
        now: u64,
    ) -> MessageId {
        let mut journal = Journal::open(&root.join(self.id), self.id, 1, 2).unwrap();
        let mut executor = Executor::new(&mut journal, &self.registry);
        let signed: SignedCommand = load(&root.join(format!("{}.command", self.id)));
        assert_eq!(claim.command, signed.envelope);
        assert!(matches!(
            executor.claim(
                &self.intent,
                self.authority(),
                signed.admission(self.permission),
                now
            ),
            Err(Error::Journal(OpsError::Held))
        ));
        let fence = executor.held(1, &self.intent).unwrap();
        let reply = Receipt {
            envelope: &claim.receipt,
            result: claim.result,
            now,
        };
        assert_eq!(
            claim.command.payload_digest,
            digest(&self.registry.payload(&self.intent).unwrap())
        );
        for who in [BUILDER, REVOKED, SUPERVISOR, REVIEWER, INFRASTRUCTURE]
            .into_iter()
            .filter(|who| *who != self.callback)
        {
            let forged = callback(claim, who);
            assert!(matches!(
                executor.confirm_callback(&self.intent, &fence, reply, &forged),
                Err(Error::Callback)
            ));
        }
        let message = executor
            .confirm_callback(&self.intent, &fence, reply, accepted)
            .unwrap();
        assert_eq!(
            executor
                .confirm_callback(&self.intent, &fence, reply, accepted)
                .unwrap(),
            message
        );
        assert_eq!(journal.next_pending_delivery().unwrap(), Some(message));
        let delivery = journal.claim_delivery(message).unwrap();
        let proof = serde_json::to_vec(&accepted.authorization).unwrap();
        journal
            .reconcile_delivery(
                &delivery,
                DeliveryVerdict::Acknowledged,
                &proof,
                |current, verdict, evidence| {
                    current.message_id() == message
                        && verdict == DeliveryVerdict::Acknowledged
                        && evidence == proof
                },
            )
            .unwrap();
        assert!(matches!(
            journal.claim_delivery(message),
            Err(OpsError::Terminal)
        ));
        assert_eq!(journal.next_pending_delivery().unwrap(), None);
        message
    }

    pub fn drained(&self, root: &Path, message: MessageId) -> u64 {
        let path = root.join(self.id);
        let report = inspect_journal(&path, self.id, 1, 4).unwrap();
        assert_eq!(
            (
                report.pending_effects,
                report.held_effects,
                report.pending_deliveries,
                report.held_deliveries
            ),
            (0, 0, 0, 0)
        );
        let mut journal = Journal::open(&path, self.id, 1, report.watermark).unwrap();
        assert!(matches!(
            journal.claim_delivery(message),
            Err(OpsError::Terminal)
        ));
        report.watermark
    }
}

pub fn callback(claim: &CallbackClaim, who: u8) -> Callback {
    Callback {
        claim: claim.clone(),
        authorization: sign(who, claim.request(&actor(who)).unwrap()),
    }
}
