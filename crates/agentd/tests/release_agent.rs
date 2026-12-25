//! Tests for `tixology_agentd::release_agent` enrollment, grant ceiling, and
//! crash-safe immutable-commitment ledger (`AAF-04`).

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt};

use bech32::{Bech32, Hrp};
use tixology_agentd::{
    release_agent::{
        OFFICIAL_PRODUCTION_REPOSITORY, OFFICIAL_PRODUCTION_REPOSITORY_ID, RecordedReleaseOutcome,
        ReleaseAgentEnrollment, ReleaseAttemptKey, ReleaseLedger, ReleaseReservation,
        ReleaseStepCheckpoints, validate_release_agent_grants, verify_immutable_release_commitment,
    },
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

fn decode_hex_32(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn test_npub(seed: u8) -> String {
    let secret = format!("{:064x}", u64::from(seed));
    let hex_pk = tixology_identity::public_key(&secret).unwrap();
    let raw = decode_hex_32(&hex_pk);
    bech32::encode::<Bech32>(Hrp::parse("npub").unwrap(), &raw).unwrap()
}

fn valid_enrollment() -> ReleaseAgentEnrollment {
    let mut others = BTreeMap::new();
    others.insert("builder".into(), test_npub(2));
    others.insert("reviewer".into(), test_npub(3));
    others.insert("review_fixer".into(), test_npub(4));
    others.insert("detached_integrator".into(), test_npub(5));
    ReleaseAgentEnrollment {
        id: "release-agent-1".into(),
        project: "tixology".into(),
        audience: "tixology-release".into(),
        release_agent_npub: test_npub(1),
        provisioner_npub: None,
        other_role_npubs: others,
        placement: "localvm".into(),
        network_isolation_mode: "localvm-isolated".into(),
        signer_ref: "secret://roles/release-agent".into(),
        tag_key_ref: "secret://roles/release-agent/tag-signing".into(),
        release_mode: "production".into(),
        repository: OFFICIAL_PRODUCTION_REPOSITORY.into(),
        repository_id: OFFICIAL_PRODUCTION_REPOSITORY_ID,
        egress_allowlist: vec![
            "https://api.github.com".into(),
            "https://uploads.github.com".into(),
        ],
        capacity: 1,
        max_retries: 3,
        allow_production_deploy: false,
    }
}

#[test]
fn enrollment_validates_separation_isolation_and_allowlist() {
    let enr = valid_enrollment();
    assert!(enr.validate().is_ok());

    let mut collide = enr.clone();
    collide.release_agent_npub = test_npub(5);
    assert!(collide.validate().is_err());

    let mut bad_prod = enr.clone();
    bad_prod.repository = "evil/tixology".into();
    assert!(bad_prod.validate().is_err());

    let mut bad_shadow = enr.clone();
    bad_shadow.release_mode = "shadow".into();
    assert!(bad_shadow.validate().is_err());

    let mut bad_iso = enr.clone();
    bad_iso.network_isolation_mode = "dedicated-host".into();
    assert!(bad_iso.validate().is_err());

    let mut bad_deploy = enr.clone();
    bad_deploy.allow_production_deploy = true;
    assert!(bad_deploy.validate().is_err());

    let mut missing_role = enr.clone();
    missing_role.other_role_npubs.remove("reviewer");
    assert!(missing_role.validate().is_err());
}

#[test]
fn grant_validation_enforces_release_tracking_write_only() {
    let valid = [
        TreeGrant {
            tree: TreeKind::Task,
            branch: "/task/".into(),
            actions: vec![GrantAction::Read],
        },
        TreeGrant {
            tree: TreeKind::Task,
            branch: "/task/release/".into(),
            actions: vec![GrantAction::Read, GrantAction::Write],
        },
        TreeGrant {
            tree: TreeKind::Spec,
            branch: "/spec/repository/".into(),
            actions: vec![GrantAction::Read],
        },
        TreeGrant {
            tree: TreeKind::History,
            branch: "/history/repository/".into(),
            actions: vec![GrantAction::Read],
        },
    ];
    assert!(validate_release_agent_grants(&valid).is_ok());

    let delivery_write = [TreeGrant {
        tree: TreeKind::Task,
        branch: "/task/delivery/".into(),
        actions: vec![GrantAction::Read, GrantAction::Write],
    }];
    assert!(validate_release_agent_grants(&delivery_write).is_err());

    let with_claim = [TreeGrant {
        tree: TreeKind::Task,
        branch: "/task/release/".into(),
        actions: vec![GrantAction::Read, GrantAction::Write, GrantAction::Claim],
    }];
    assert!(validate_release_agent_grants(&with_claim).is_err());
}

#[test]
fn ledger_checkpoints_enforce_immutable_tag_and_asset_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = ReleaseLedger::open(tmp.path(), 4).unwrap();
    let key = ReleaseAttemptKey {
        tag: "v1.52.0".into(),
        commit: "a".repeat(40),
        release_ticket_id: "rel-v1-52-0".into(),
        revision: 1,
    };

    let ReleaseReservation::Reserved { attempt, .. } = ledger.reserve(&key, 100).unwrap() else {
        panic!("expected Reserved");
    };
    assert_eq!(attempt, 1);

    let mut cp = ReleaseStepCheckpoints {
        tag_sha: Some("b".repeat(40)),
        statement_sha256: Some("c".repeat(64)),
        ..Default::default()
    };
    cp.asset_digests.insert(
        "tix-aarch64-apple-darwin".into(),
        format!("sha256:{}", "1".repeat(64)),
    );
    ledger.update_checkpoints(&key, cp.clone(), 101).unwrap();

    // Mutating tag_sha must fail.
    let mut bad_tag = cp.clone();
    bad_tag.tag_sha = Some("d".repeat(40));
    assert!(verify_immutable_release_commitment(&cp, &bad_tag).is_err());
    assert!(ledger.update_checkpoints(&key, bad_tag, 102).is_err());

    // Mutating statement_sha256 must fail.
    let mut bad_stmt = cp.clone();
    bad_stmt.statement_sha256 = Some("e".repeat(64));
    assert!(ledger.update_checkpoints(&key, bad_stmt, 102).is_err());

    // Mutating an asset digest must fail.
    let mut bad_asset = cp.clone();
    bad_asset.asset_digests.insert(
        "tix-aarch64-apple-darwin".into(),
        format!("sha256:{}", "9".repeat(64)),
    );
    assert!(ledger.update_checkpoints(&key, bad_asset, 102).is_err());

    // Fail, retry preserves checkpoints, complete succeeds, cap respected.
    ledger.record_failure(&key, "network_blip", 103).unwrap();
    let ReleaseReservation::Reserved {
        attempt: attempt2,
        checkpoints: restored,
    } = ledger.reserve(&key, 104).unwrap()
    else {
        panic!("expected retry Reserved");
    };
    assert_eq!(attempt2, 2);
    assert_eq!(restored.tag_sha.as_deref(), Some(&*"b".repeat(40)));
    ledger
        .complete(
            &key,
            RecordedReleaseOutcome {
                action: "published_and_verified".into(),
                tag: "v1.52.0".into(),
                tag_sha: Some("b".repeat(40)),
                release_id: Some(7),
                statement_sha256: Some("c".repeat(64)),
                summary: "ok".into(),
            },
            105,
        )
        .unwrap();

    // B3: Revision 2 for the same tag must inherit the tag-level commitment and
    // reject any mutated tag_sha or asset digest or different commit.
    let key_rev2 = ReleaseAttemptKey {
        tag: "v1.52.0".into(),
        commit: "a".repeat(40),
        release_ticket_id: "REL-1".into(),
        revision: 2,
    };
    let ReleaseReservation::Reserved {
        checkpoints: rev2_cp,
        ..
    } = ledger.reserve(&key_rev2, 106).unwrap()
    else {
        panic!("expected rev2 Reserved with inherited commitment");
    };
    assert_eq!(rev2_cp.tag_sha.as_deref(), Some(&*"b".repeat(40)));
    assert_eq!(rev2_cp.statement_sha256.as_deref(), Some(&*"c".repeat(64)));
    assert_eq!(
        rev2_cp
            .asset_digests
            .get("tix-aarch64-apple-darwin")
            .map(String::as_str),
        Some(&*format!("sha256:{}", "1".repeat(64)))
    );

    let mut rev2_bad_tag = rev2_cp.clone();
    rev2_bad_tag.tag_sha = Some("f".repeat(40));
    assert!(
        ledger
            .update_checkpoints(&key_rev2, rev2_bad_tag, 107)
            .is_err()
    );

    let mut rev2_bad_asset = rev2_cp.clone();
    rev2_bad_asset.asset_digests.insert(
        "tix-aarch64-apple-darwin".into(),
        format!("sha256:{}", "8".repeat(64)),
    );
    assert!(
        ledger
            .update_checkpoints(&key_rev2, rev2_bad_asset, 107)
            .is_err()
    );

    let mut rev2_cleared = rev2_cp.clone();
    rev2_cleared.tag_sha = None;
    assert!(
        ledger
            .update_checkpoints(&key_rev2, rev2_cleared, 107)
            .is_err()
    );

    // Identical commitment update succeeds.
    assert!(ledger.update_checkpoints(&key_rev2, rev2_cp, 107).is_ok());

    // Different ticket with a different commit targeting the same tag must be rejected.
    let key_other_commit = ReleaseAttemptKey {
        tag: "v1.52.0".into(),
        commit: "9".repeat(40),
        release_ticket_id: "REL-2".into(),
        revision: 1,
    };
    assert!(ledger.reserve(&key_other_commit, 108).is_err());

    // S3: Leading '-' in ticket ID must be rejected.
    let key_flag_id = ReleaseAttemptKey {
        tag: "v1.52.1".into(),
        commit: "a".repeat(40),
        release_ticket_id: "--help".into(),
        revision: 1,
    };
    assert!(key_flag_id.validate().is_err());
    assert!(matches!(
        ledger.reserve(&key, 106).unwrap(),
        ReleaseReservation::AlreadyCompleted { .. }
    ));
    let sum = ledger.summary().unwrap();
    assert_eq!(sum.completed, 1);
    assert_eq!(sum.total_records, 2);

    // NN2: Legacy v1 ledger JSON containing `pr_review_accepted` must still deserialize cleanly.
    let ledger_path = tmp.path().join("release-agent-ledger.json");
    let mut raw: serde_json::Value =
        serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    for rec in raw["records"].as_object_mut().unwrap().values_mut() {
        rec["checkpoints"]["pr_review_accepted"] = serde_json::json!(true);
    }
    fs::write(&ledger_path, serde_json::to_vec(&raw).unwrap()).unwrap();
    fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600)).unwrap();
    let reopened = ReleaseLedger::open(tmp.path(), 4).unwrap();
    assert_eq!(reopened.summary().unwrap().total_records, 2);

    // V4-1: A TagCommitment holding only work_kind (no artifact/tag/statement) enforces
    // work_kind_mismatch without locking the commit; PrepareReleaseNotesPr never locks either.
    let v4_tag = "v1.53.0";
    let k_prep = ReleaseAttemptKey {
        tag: v4_tag.into(),
        commit: "1".repeat(40),
        release_ticket_id: "REL-V4".into(),
        revision: 1,
    };
    ledger.reserve(&k_prep, 200).unwrap();
    ledger
        .update_checkpoints(
            &k_prep,
            ReleaseStepCheckpoints {
                work_kind: Some("prepare_release_notes_pr".into()),
                ..Default::default()
            },
            201,
        )
        .unwrap();
    let k_pub = ReleaseAttemptKey {
        tag: v4_tag.into(),
        commit: "2".repeat(40),
        release_ticket_id: "REL-V4".into(),
        revision: 2,
    };
    assert!(ledger.reserve(&k_pub, 202).is_ok());
    ledger
        .update_checkpoints(
            &k_pub,
            ReleaseStepCheckpoints {
                work_kind: Some("publish_and_verify".into()),
                ..Default::default()
            },
            203,
        )
        .unwrap();
    // Different commit with same publish_and_verify mode is still allowed before artifact commit.
    let k_pub_new_commit = ReleaseAttemptKey {
        tag: v4_tag.into(),
        commit: "3".repeat(40),
        release_ticket_id: "REL-V4".into(),
        revision: 3,
    };
    assert!(ledger.reserve(&k_pub_new_commit, 204).is_ok());
    // Switching to verify_workflow_release is refused via work_kind_mismatch.
    assert!(
        ledger
            .update_checkpoints(
                &k_pub_new_commit,
                ReleaseStepCheckpoints {
                    work_kind: Some("verify_workflow_release".into()),
                    ..Default::default()
                },
                205,
            )
            .unwrap_err()
            .to_string()
            .contains("work_kind_mismatch")
    );
}
