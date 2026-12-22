use super::*;
use serde_json::Value;

#[test]
fn signs_both_independent_v1_vectors() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../docs/checks/examples.json")).unwrap();
    let request: Request = serde_json::from_value(fixture["request"].clone()).unwrap();
    use base64::{Engine, engine::general_purpose::STANDARD};
    for envelope in fixture["envelopes"].as_array().unwrap() {
        let raw = STANDARD
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap();
        let statement: Statement = serde_json::from_slice(&raw).unwrap();
        let signed = sign_with_aux(&format!("{:064x}", 1), &request, &statement, &[0; 32]).unwrap();
        let signed: Value = serde_json::from_slice(&signed).unwrap();
        assert_eq!(&signed, envelope);
    }
}

#[test]
fn requires_trusted_assignment_and_rejects_malformed_receipts() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../docs/checks/examples.json")).unwrap();
    let request: Request = serde_json::from_value(fixture["request"].clone()).unwrap();
    for envelope in fixture["envelopes"].as_array().unwrap() {
        let raw = STANDARD
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap();
        let stmt: Statement = serde_json::from_slice(&raw).unwrap();
        let run = &stmt.predicate;
        let bytes = serde_json::to_vec(envelope).unwrap();
        let mut assignment = Assignment {
            request: &request,
            check_id: run.check.id(),
            request_sha256: &run.request_sha256,
            run_id: &run.run_id,
            attempt: run.attempt,
            listener_key: envelope["signatures"][0]["keyid"].as_str().unwrap(),
            generation: run.generation,
            image: &run.image,
            devcontainer: &run.devcontainer,
            issued_at_ms: timestamp(&run.started_at).unwrap(),
            expires_at_ms: timestamp(&run.stopped_at).unwrap() + 10_000,
            independent_reviewer: true,
            error_tail_limit: 10,
        };
        let now = timestamp(&run.stopped_at).unwrap();
        let verified = verify_run(&bytes, &assignment, now, &run.archive).unwrap();
        assert_eq!(verified.run(), run);
        assert_eq!(verified.payload_bytes(), raw);
        assert_eq!(verified.envelope_bytes(), bytes);
        assert!(verify_run(&bytes, &assignment, now - 1, &run.archive).is_err());
        assert!(verify_run(&bytes, &assignment, assignment.expires_at_ms, &run.archive).is_err());
        assignment.generation += 1;
        assert!(verify_run(&bytes, &assignment, now, &run.archive).is_err());
        assignment.generation -= 1;

        let mut altered_archive = run.archive.clone();
        altered_archive.complete = false;
        assert!(verify_run(&bytes, &assignment, now, &altered_archive).is_err());
        if run.review.is_some() {
            assignment.independent_reviewer = false;
            assert!(verify_run(&bytes, &assignment, now, &run.archive).is_err());
            assignment.independent_reviewer = true;
        }

        let mut envelope = envelope.clone();
        envelope["signatures"][0]["keyid"] = Value::String("0".repeat(64));
        assert!(
            verify_run(
                &serde_json::to_vec(&envelope).unwrap(),
                &assignment,
                now,
                &run.archive
            )
            .is_err()
        );
        envelope["signatures"][0]["keyid"] = Value::String(assignment.listener_key.into());
        envelope["signatures"][0]["sig"] = Value::String(
            envelope["signatures"][0]["sig"]
                .as_str()
                .unwrap()
                .trim_end_matches('=')
                .into(),
        );
        assert!(
            verify_run(
                &serde_json::to_vec(&envelope).unwrap(),
                &assignment,
                now,
                &run.archive
            )
            .is_err()
        );

        // A correct signature cannot authorize a modified predicate or noncanonical JSON.
        let key = crate::signing_key(&format!("{:064x}", 1)).unwrap();
        let sign_raw = |payload: &[u8]| {
            super::super::seal_payload(
                payload,
                &key,
                Some(assignment.listener_key.into()),
                &[0; 32],
            )
            .unwrap()
        };
        let mut modified = stmt.clone();
        modified.predicate.revision += 1;
        assert!(
            verify_run(
                &sign_raw(&canonical(&modified).unwrap()),
                &assignment,
                now,
                &run.archive
            )
            .is_err()
        );
        let invalid: Vec<Value> =
            serde_json::from_str(include_str!("../../../../../docs/checks/invalid.json")).unwrap();
        for changes in invalid {
            let mut invalid_statement: Value = serde_json::from_slice(&raw).unwrap();
            invalid_statement["predicate"]
                .as_object_mut()
                .unwrap()
                .extend(changes.as_object().unwrap().clone());
            let signed = sign_raw(&canonical(&invalid_statement).unwrap());
            assert!(
                verify_run(&signed, &assignment, now, &run.archive).is_err(),
                "accepted independently signed invalid metadata {changes}",
            );
        }
        let duplicate = format!(
            "{{\"_type\":\"duplicate\",{}",
            std::str::from_utf8(&raw[1..]).unwrap()
        );
        assert!(
            verify_run(
                &sign_raw(duplicate.as_bytes()),
                &assignment,
                now,
                &run.archive
            )
            .is_err()
        );
        let padded = [b" ".as_slice(), &raw].concat();
        assert!(verify_run(&sign_raw(&padded), &assignment, now, &run.archive).is_err());
    }
}
