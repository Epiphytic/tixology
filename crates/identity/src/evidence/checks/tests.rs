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

fn sample_review_record() -> ReviewRecord {
    let mut record = ReviewRecord {
        schema_version: 1,
        project: "tixology".into(),
        ticket: "task-13".into(),
        revision: 1,
        request_id: "req-13".into(),
        request_sha256: "a".repeat(64),
        check_id: "review".into(),
        run_id: "b".repeat(64),
        attempt: 1,
        repository: "Epiphytic/tixology".into(),
        pr: 13,
        base: "c".repeat(40),
        head: "d".repeat(40),
        diff_sha256: "e".repeat(64),
        prompt_sha256: "f".repeat(64),
        verdict: Verdict::ChangesRequested,
        summary: "Found one blocking issue and one advisory note".into(),
        blocking: 1,
        advisory: 1,
        findings: vec![
            ReviewFinding {
                severity: ReviewFindingSeverity::Advisory,
                file: "crates/ci-ops/src/lib.rs".into(),
                line: 12,
                end_line: None,
                code: Some("style_note".into()),
                message: "Consider a concise doc comment".into(),
            },
            ReviewFinding {
                severity: ReviewFindingSeverity::Blocking,
                file: "crates/ci-ops/src/review.rs".into(),
                line: 42,
                end_line: Some(45),
                code: Some("missing_guard".into()),
                message: "Validate placement before launch".into(),
            },
        ],
        invocation: ReviewInvocationMetadata {
            plugin_id: "claude".into(),
            plugin_kind: "harness".into(),
            plugin_version: "0.1.0".into(),
            config_digest: "1".repeat(64),
            harness: "claude".into(),
            harness_version: "0.1.0".into(),
            model: "opus".into(),
            reported_model: None,
            mode: "auto".into(),
            placement: "local".into(),
            executable: "claude".into(),
            args: vec!["--permission-mode".into(), "auto".into()],
            launch_plan_digest: "2".repeat(64),
            source_commit: "d".repeat(40),
            placement_plugin_id: None,
            placement_plugin_version: None,
            placement_config_digest: None,
            placement_endpoint: None,
        },
    };
    record.canonicalize();
    record
}

#[test]
fn deterministic_signing_for_runs_and_review_records_is_repeatable_and_tamper_evident() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../docs/checks/examples.json")).unwrap();
    let request: Request = serde_json::from_value(fixture["request"].clone()).unwrap();
    let envelope = &fixture["envelopes"][1];
    let raw = STANDARD
        .decode(envelope["payload"].as_str().unwrap())
        .unwrap();
    let stmt: Statement = serde_json::from_slice(&raw).unwrap();
    let secret = format!("{:064x}", 1);
    let signer_key = crate::public_key(&secret).unwrap();

    let s1 = sign_run_deterministic(&secret, &request, &stmt).unwrap();
    let s2 = sign_run_deterministic(&secret, &request, &stmt).unwrap();
    assert_eq!(s1, s2);
    let assignment = Assignment {
        request: &request,
        check_id: stmt.predicate.check.id(),
        request_sha256: &stmt.predicate.request_sha256,
        run_id: &stmt.predicate.run_id,
        attempt: stmt.predicate.attempt,
        listener_key: &signer_key,
        generation: stmt.predicate.generation,
        image: &stmt.predicate.image,
        devcontainer: &stmt.predicate.devcontainer,
        issued_at_ms: timestamp(&stmt.predicate.started_at).unwrap(),
        expires_at_ms: timestamp(&stmt.predicate.stopped_at).unwrap() + 10_000,
        independent_reviewer: true,
        error_tail_limit: 10,
    };
    assert!(
        verify_run(
            &s1,
            &assignment,
            timestamp(&stmt.predicate.stopped_at).unwrap(),
            &stmt.predicate.archive
        )
        .is_ok()
    );

    let record = sample_review_record();
    let r1 = sign_review_record_deterministic(&secret, &record).unwrap();
    let r2 = sign_review_record_deterministic(&secret, &record).unwrap();
    assert_eq!(r1, r2);
    let verified = verify_review_record(&r1, &signer_key).unwrap();
    assert_eq!(verified.record(), &record);
    assert_eq!(verified.record_sha256(), record.digest().unwrap());
    assert_eq!(verified.signer_key(), signer_key);

    // Wrong key fails.
    let other_key = crate::public_key(&format!("{:064x}", 2)).unwrap();
    assert!(verify_review_record(&r1, &other_key).is_err());

    // Tampered envelope fails.
    let mut env_json: Value = serde_json::from_slice(&r1).unwrap();
    let mut payload_val: Value = serde_json::from_slice(
        &STANDARD
            .decode(env_json["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    payload_val["predicate"]["summary"] = Value::String("tampered".into());
    env_json["payload"] = Value::String(STANDARD.encode(canonical(&payload_val).unwrap()));
    assert!(verify_review_record(&serde_json::to_vec(&env_json).unwrap(), &signer_key).is_err());

    // Unsorted findings rejected.
    let mut unsorted = record.clone();
    unsorted.findings.reverse();
    assert!(sign_review_record_deterministic(&secret, &unsorted).is_err());

    // Approved with blocking > 0 rejected.
    let mut bad_approved = record.clone();
    bad_approved.verdict = Verdict::Approved;
    assert!(sign_review_record_deterministic(&secret, &bad_approved).is_err());

    // Count mismatch rejected.
    let mut bad_count = record.clone();
    bad_count.blocking = 0;
    assert!(sign_review_record_deterministic(&secret, &bad_count).is_err());

    // Path traversal finding file rejected.
    let mut traversal = record.clone();
    traversal.findings[0].file = "../etc/passwd".into();
    traversal.canonicalize();
    assert!(sign_review_record_deterministic(&secret, &traversal).is_err());

    // Non-canonical JSON rejected even when signed with the right key.
    let key = crate::signing_key(&secret).unwrap();
    let stmt_obj = ReviewRecordStatement {
        statement_type: STATEMENT_TYPE.into(),
        predicate_type: REVIEW_RECORD_PREDICATE_TYPE.into(),
        subject: [Subject {
            name: record.subject_name(),
            digest: super::super::SubjectDigest {
                sha256: record.digest().unwrap(),
            },
        }],
        predicate: record,
    };
    let padded = [b" ".as_slice(), &canonical(&stmt_obj).unwrap()].concat();
    let bad_env =
        super::super::seal_payload(&padded, &key, Some(signer_key.clone()), &[0; 32]).unwrap();
    assert!(verify_review_record(&bad_env, &signer_key).is_err());
}

#[test]
fn review_record_size_and_summary_byte_limits_are_enforced() {
    let secret = format!("{:064x}", 1);
    let signer_key = crate::public_key(&secret).unwrap();

    // 20 blocking findings x 300 chars exceeds generic 8 KiB MAX_PAYLOAD_BYTES,
    // but signs and verifies cleanly under ReviewRecord's dedicated limits.
    let mut many = sample_review_record();
    many.findings = (0..20)
        .map(|i| ReviewFinding {
            severity: ReviewFindingSeverity::Blocking,
            file: format!("crates/ci-ops/src/file_{i}.rs"),
            line: i + 1,
            end_line: Some(i + 2),
            code: Some(format!("issue_{i}")),
            message: "x".repeat(300),
        })
        .collect();
    many.canonicalize();
    many.blocking = 20;
    many.advisory = 0;
    let signed_many = sign_review_record_deterministic(&secret, &many).unwrap();
    let verified_many = verify_review_record(&signed_many, &signer_key).unwrap();
    assert!(verified_many.payload_bytes().len() > MAX_PAYLOAD_BYTES);
    assert_eq!(verified_many.record().blocking, 20);
    assert_eq!(verified_many.record().findings.len(), 20);

    // 40 blocking findings x 300 chars exceeds both MAX_PAYLOAD_BYTES and MAX_ENVELOPE_BYTES.
    let mut forty = sample_review_record();
    forty.findings = (0..40)
        .map(|i| ReviewFinding {
            severity: ReviewFindingSeverity::Blocking,
            file: format!("crates/ci-ops/src/file_{i}.rs"),
            line: i + 1,
            end_line: Some(i + 2),
            code: Some(format!("issue_{i}")),
            message: "x".repeat(300),
        })
        .collect();
    forty.canonicalize();
    forty.blocking = 40;
    forty.advisory = 0;
    let signed_forty = sign_review_record_deterministic(&secret, &forty).unwrap();
    assert!(signed_forty.len() > MAX_ENVELOPE_BYTES);
    let verified_forty = verify_review_record(&signed_forty, &signer_key).unwrap();
    assert_eq!(verified_forty.record().blocking, 40);

    // Non-review check payloads remain strictly limited to MAX_PAYLOAD_BYTES (8 KiB).
    let oversized_generic = vec![b'a'; MAX_PAYLOAD_BYTES + 1];
    let key = crate::signing_key(&secret).unwrap();
    assert!(super::super::seal_payload(&oversized_generic, &key, None, &[0; 32]).is_err());

    // Exceeding MAX_REVIEW_FINDINGS or MAX_REVIEW_RECORD_FINDINGS_BYTES is rejected.
    let mut too_many = sample_review_record();
    too_many.findings = (0..=MAX_REVIEW_FINDINGS)
        .map(|i| ReviewFinding {
            severity: ReviewFindingSeverity::Advisory,
            file: format!("f{i}.rs"),
            line: 1,
            end_line: None,
            code: None,
            message: "note".into(),
        })
        .collect();
    too_many.canonicalize();
    too_many.blocking = 0;
    too_many.advisory = too_many.findings.len() as u64;
    assert!(sign_review_record_deterministic(&secret, &too_many).is_err());

    let mut too_large_findings = sample_review_record();
    too_large_findings.findings = (0..64)
        .map(|i| ReviewFinding {
            severity: ReviewFindingSeverity::Blocking,
            file: format!("crates/ci-ops/src/very_long_filename_{i}.rs"),
            line: 1,
            end_line: None,
            code: Some("overflow_code".into()),
            message: "m".repeat(512),
        })
        .collect();
    too_large_findings.canonicalize();
    too_large_findings.blocking = 64;
    too_large_findings.advisory = 0;
    assert!(
        canonical(&too_large_findings.findings).unwrap().len() > MAX_REVIEW_RECORD_FINDINGS_BYTES
    );
    assert!(sign_review_record_deterministic(&secret, &too_large_findings).is_err());

    // Summary limit is enforced in UTF-8 bytes (600 CJK chars = 1800 bytes > 1024 bytes).
    let mut cjk = sample_review_record();
    cjk.summary = "審".repeat(600);
    assert!(cjk.summary.chars().count() == 600);
    assert!(cjk.summary.len() == 1800);
    assert!(sign_review_record_deterministic(&secret, &cjk).is_err());
}
