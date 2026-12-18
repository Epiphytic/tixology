use tixology_agent_supervisor::{Broker, CommandState, Dispatch};
use tixology_workflow::managed_events::{CommandResult, digest};

use crate::local::*;
use crate::{
    services::{EVIDENCE, OperatorEvidence, Service, callback},
    supervision::Ports,
};

fn dispatch() -> Dispatch {
    let payload = r#"{"choice":"artifact-review","event":"review-feedback","agent":"operator-desk","agent_generation":1,"desired_revision":1}"#.to_string();
    Dispatch {
        project: PROJECT.into(),
        task: "review".into(),
        grant: "notify-operator".into(),
        issuer: actor(SUPERVISOR),
        target: actor(OPERATOR),
        audience: "build-host".into(),
        command: "operator-review-notification".into(),
        generation: "a".repeat(64),
        operation: "b".repeat(64),
        expires_at: DEADLINE,
        digest: hex::encode(tixology_workflow::managed_events::digest(
            payload.as_bytes(),
        )),
        payload,
    }
}

#[test]
fn the_broker_checks_the_exact_durable_intervention_before_reporting_success() {
    let dir = crate::fixture();
    let root = dir.path().canonicalize().unwrap();
    let root = root.as_path();
    let command = dispatch();
    once(&root.join("escalation.json"), &command);
    let intervention = Service::intervention(&command);
    let claim = intervention.claim(root, NOW + 200);
    let signed = callback(&claim, OPERATOR);
    let evidence = OperatorEvidence {
        message: intervention.accept(root, &claim, &signed, NOW + 500),
        callback: signed,
    };
    let evidence_path = root.join(EVIDENCE);
    let mut ports = Ports::new(root, NOW + 750);

    let mut wrong_id = evidence.clone();
    wrong_id.message[0] ^= 1;
    let mut wrong_signer = evidence.clone();
    wrong_signer.callback = callback(&claim, SUPERVISOR);
    let mut wrong_verdict = evidence.clone();
    let mut rejected = claim.clone();
    rejected.result = CommandResult::Rejected;
    rejected.receipt.payload_digest = digest(rejected.result.as_bytes());
    wrong_verdict.callback = callback(&rejected, OPERATOR);
    let mut wrong_receipt = evidence.clone();
    let mut altered = claim.clone();
    altered.receipt.expires_at += 1;
    wrong_receipt.callback = callback(&altered, OPERATOR);
    let mut resigned = evidence.clone();
    resigned.callback = callback(&claim, OPERATOR);
    assert_ne!(
        resigned.callback.authorization,
        evidence.callback.authorization
    );
    for forged in [
        wrong_id,
        wrong_signer,
        wrong_verdict,
        wrong_receipt,
        resigned,
    ] {
        replace(&evidence_path, &forged);
        assert!(ports.result(&command).is_err());
        assert!(!root.join("escalation-read.json").exists());
    }

    replace(&evidence_path, &evidence);
    let mut other_operation = command.clone();
    other_operation.operation = "c".repeat(64);
    replace(&root.join("escalation.json"), &other_operation);
    assert!(ports.result(&other_operation).is_err());
    replace(&root.join("escalation.json"), &command);

    let result = ports.result(&command).unwrap();
    assert_eq!(
        (result.state, result.updated_at),
        (CommandState::Succeeded, NOW + 500)
    );
    assert_eq!(result.operation, command.operation);
}

#[test]
fn the_broker_refuses_an_unsigned_terminal_receipt_without_durable_callback() {
    let dir = crate::fixture();
    let command = dispatch();
    once(&dir.path().join("escalation.json"), &command);
    once(
        &dir.path().join("operator-confirmed.json"),
        &crate::supervision::receipt(&command, CommandState::Succeeded, NOW + 500),
    );
    let mut ports = crate::supervision::Ports::new(dir.path(), NOW + 500);
    assert!(ports.result(&command).is_err());
    assert!(!dir.path().join("escalation-read.json").exists());
}
