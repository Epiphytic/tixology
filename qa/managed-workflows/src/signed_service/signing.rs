use tixology_identity::{
    managed_authority::{Grant, SignedGrant, sign_grant, sign_request},
    public_key,
};
use tixology_workflow::{
    managed_authority::{Scope, request_claim},
    managed_events::{EnvelopeKind, digest},
};
use zeroize::Zeroizing;

use super::*;

fn secret() -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0; 32]);
    checked(getrandom::fill(raw.as_mut()))?;
    Ok(Zeroizing::new(hex::encode(raw.as_ref())))
}

pub fn corpus() -> Result<String> {
    let supervisor_secret = secret()?;
    let worker_secret = secret()?;
    let supervisor = checked(public_key(&supervisor_secret))?;
    let worker = checked(public_key(&worker_secret))?;
    let stream = stream();
    let grant = |issued_at| {
        checked(sign_grant(
            &supervisor_secret,
            Grant {
                issuer: supervisor.clone(),
                recipient: worker.clone(),
                scope: Scope {
                    project: stream.scope.clone(),
                    resource: stream.subject.clone(),
                    generation: stream.generation,
                },
                permissions: [Permission::Execute].into(),
                issued_at,
                expires_at: 200,
                parent: None,
            },
        ))
    };
    let command = |sequence, operation_key: &str, role, grant: SignedGrant| {
        let payload = serde_json::to_vec(&Input {
            at: ACCEPTED_AT + sequence - 1,
            event: InputEvent::Signal {
                topic: Topic::Failed,
                actor: worker.clone(),
                role,
            },
            evidence: Default::default(),
        })?;
        let envelope = Envelope {
            version: 1,
            kind: EnvelopeKind::Command,
            stream: stream.clone(),
            actor: worker.clone(),
            correlation: "signed-service".into(),
            operation_key: operation_key.into(),
            sequence,
            payload_digest: digest(&payload),
            expires_at: 170,
            cursor: Cursor {
                stream: stream.clone(),
                sequence,
            },
        };
        let claim = checked(request_claim(
            &envelope,
            Permission::Execute,
            checked(grant.grant.digest())?,
        ))?;
        let request = checked(sign_request(&worker_secret, claim))?;
        Ok::<_, Box<dyn std::error::Error>>(Command {
            envelope,
            payload,
            request,
            grant,
        })
    };
    let first = command(1, "fail-service", WorkflowRole::Worker, grant(90)?)?;
    let revoked = command(2, "fresh-failure", WorkflowRole::Worker, grant(91)?)?;
    let wrong_role = command(
        1,
        "wrong-role",
        WorkflowRole::Supervisor,
        first.grant.clone(),
    )?;
    Ok(serde_json::to_string(&Corpus {
        supervisor,
        worker,
        first,
        revoked,
        wrong_role,
    })?)
}
