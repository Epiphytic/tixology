//! Live-server AAF-05 Fleet Orchestrator boundary integration test verifying:
//! - Pairwise disjoint signers across operator (1), fleet-orchestrator (2),
//!   builder-slot-1 (3), builder-slot-2 (4), reviewer (5), review-fixer (6),
//!   detached-integrator (7), release-agent (8).
//! - Fleet Orchestrator delegates non-delegable `/task/delivery/` `read`+`claim`
//!   grants to builder-slot-1; builder-slot-1 claims & submits; reviewer requests
//!   changes (`requeue_reason == "changes_requested"`).
//! - Revoking builder-slot-1's grant yields HTTP 404 (zero-leak) on subsequent claim.
//! - Fleet Orchestrator receives HTTP 403 on detached-review `acquire`/`decision`,
//!   `secrets` management, `/spec/` `suggest`, and `/history/` `append`.
//! - Scoped delegated CI plan approval (`POST /ci/plans/delegations`,
//!   `allowed_check_kind = "pr_review"`, `repository = "epiphytic/tixology"`):
//!   - Fleet Orchestrator `POST /ci/plans` with `Check::PrReview` (`execution = None`) -> 200 OK
//!   - Execution profile, non-`PrReview` check, or wrong repository -> 403
//!   - Non-delegated roles -> 403
//!   - After `POST /ci/plans/delegations/revoke`, Fleet Orchestrator -> 403

mod common;

use std::collections::BTreeSet;

use common::{Project, pubkey};
use serde_json::json;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn to_npub(hex_key: &str) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let polymod = |values: &[u8]| -> u32 {
        const GEN: [u32; 5] = [
            0x3b6a_57b2,
            0x2650_8e6d,
            0x1ea1_19fa,
            0x3d42_33dd,
            0x2a14_62b3,
        ];
        let mut chk: u32 = 1;
        for &v in values {
            let b = chk >> 25;
            chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
            for (i, g) in GEN.iter().enumerate() {
                if (b >> i) & 1 != 0 {
                    chk ^= g;
                }
            }
        }
        chk
    };
    let mut data = Vec::with_capacity(52);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for i in 0..32 {
        let byte = u8::from_str_radix(&hex_key[i * 2..i * 2 + 2], 16).unwrap();
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut expanded = vec![3, 3, 3, 3, 0, 14, 16, 21, 2]; // "npub" hrp expanded
    expanded.extend_from_slice(&data);
    expanded.extend_from_slice(&[0; 6]);
    let modv = polymod(&expanded) ^ 1;
    let mut out = String::from("npub1");
    for v in data {
        out.push(CHARSET[v as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((modv >> (5 * (5 - i))) & 31) as usize] as char);
    }
    out
}

fn pr_review_plan(repo: &str) -> serde_json::Value {
    json!({
        "repository": repo,
        "head": HEAD,
        "tree": TREE,
        "policy_sha256": "0".repeat(64),
        "execution_sha256": "1".repeat(64),
        "checks": [{
            "kind": "pr_review",
            "check_id": "release-notes-review",
            "version": "1",
            "pr": 812,
            "base": "c".repeat(40),
            "diff_sha256": "2".repeat(64),
            "author": to_npub(&pubkey(8)),
            "reviewer": to_npub(&pubkey(5)),
            "harness": "claude",
            "model": "opus",
            "harness_version": "2.1.0",
            "prompt_sha256": "3".repeat(64),
        }],
    })
}

#[test]
fn aaf05_fleet_orchestrator_delegation_revocation_and_ci_plan_boundaries() {
    let p = Project::new();
    p.bootstrap();

    // 8 pairwise disjoint identities.
    let ids: BTreeSet<String> = (1u8..=8).map(pubkey).collect();
    assert_eq!(ids.len(), 8);

    // Create delivery tasks.
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "delivery-t1",
            "path": "/task/delivery/t1/",
            "title": "Delivery task 1"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "delivery-t2",
            "path": "/task/delivery/t2/",
            "title": "Delivery task 2"
        })),
        201,
    );

    // Operator grants Fleet Orchestrator (2): delegable read+claim on /task/, write on /task/,
    // delegable read on /spec/repository/ and /history/repository/.
    let orch_rc = p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "orch-task-rc", "recipient": pubkey(2), "parent_id": "root-task",
            "branch": "/task/", "actions": ["read", "claim"], "delegable": true,
        })),
        201,
    );
    let _ = orch_rc;
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "orch-task-w", "recipient": pubkey(2), "parent_id": "root-task",
            "branch": "/task/", "actions": ["write"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "orch-spec-r", "recipient": pubkey(2), "parent_id": "root-spec",
            "branch": "/spec/repository/", "actions": ["read"], "delegable": true,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "orch-hist-r", "recipient": pubkey(2), "parent_id": "root-history",
            "branch": "/history/repository/", "actions": ["read"], "delegable": true,
        })),
        201,
    );
    // Reviewer (5) gets read + approve on /task/delivery/.
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "reviewer", "recipient": pubkey(5), "parent_id": "root-task",
            "branch": "/task/delivery/", "actions": ["read", "approve"], "delegable": false,
        })),
        201,
    );

    // Fleet Orchestrator delegates non-delegable /task/delivery/ read+claim to builder-slot-1 (3).
    p.check(
        2,
        "POST",
        "/grants",
        Some(json!({
            "id": "slot-1-rc", "recipient": pubkey(3), "parent_id": "orch-task-rc",
            "branch": "/task/delivery/", "actions": ["read", "claim"], "delegable": false,
        })),
        201,
    );

    // builder-slot-1 claims delivery-t1 and submits for detached review.
    let lease = p.check(
        3,
        "POST",
        "/tasks/delivery-t1/claim",
        Some(json!({ "lease_seconds": 900 })),
        200,
    );
    p.check(
        3,
        "POST",
        "/tasks/delivery-t1/detached-review/submit",
        Some(json!({
            "token": lease["token"], "claim_id": lease["claim_id"],
            "generation": lease["generation"], "revision": lease["revision"],
            "operation_id": "sub-aaf05-1", "artifact_head": HEAD, "evidence": "ready",
        })),
        200,
    );

    // Fleet Orchestrator has no APPROVE: denied detached-review acquire.
    p.check(
        2,
        "POST",
        "/tasks/delivery-t1/detached-review/acquire",
        Some(json!({
            "handoff_operation_id": "sub-aaf05-1", "operation_id": "acq-orch", "lease_seconds": 900,
        })),
        403,
    );

    // Reviewer acquires and requests changes -> requeue_reason == "changes_requested".
    let acq = p.check(
        5,
        "POST",
        "/tasks/delivery-t1/detached-review/acquire",
        Some(json!({
            "handoff_operation_id": "sub-aaf05-1", "operation_id": "acq-rev-1", "lease_seconds": 900,
        })),
        200,
    );
    let dec = p.check(
        5,
        "POST",
        "/tasks/delivery-t1/detached-review/decision",
        Some(json!({
            "handoff_operation_id": "sub-aaf05-1",
            "operation_id": "dec-rev-1",
            "review_generation": acq["review_generation"],
            "decision": "changes_requested",
            "evidence": "fix please",
        })),
        200,
    );
    assert_eq!(dec["requeue_reason"], "changes_requested");

    // Fleet Orchestrator revokes builder-slot-1's delegated grant -> subsequent claim fails closed (404 zero-leak).
    p.check(2, "POST", "/grants/slot-1-rc/revoke", Some(json!({})), 200);
    p.check(
        3,
        "POST",
        "/tasks/delivery-t2/claim",
        Some(json!({ "lease_seconds": 900 })),
        404,
    );

    // Fleet Orchestrator denied /spec/ suggest, /history/ append, and secret designation.
    p.check(
        2,
        "POST",
        "/imports/rdf-stage",
        Some(json!({
            "destination": "/spec/repository/",
            "source": "aaf05-unauth-spec-prop",
            "expected_version": 0,
            "manifest": "54495852444631310000000000000000",
            "mode": "proposal",
        })),
        403,
    );
    p.check(
        2,
        "POST",
        "/nodes",
        Some(json!({ "id": "bad-hist", "path": "/history/repository/bad/", "title": "Bad" })),
        403,
    );
    p.check(
        2,
        "POST",
        "/secrets/designate",
        Some(json!({
            "scope_kind": "task",
            "scope_path": "delivery-t1",
            "reference": "builder-slot-1",
            "manager": pubkey(2),
            "purpose": "Unauthorized designation",
            "max_ttl": 30,
            "recipients": [pubkey(3)],
        })),
        403,
    );

    // Scoped delegated CI plan approval.
    let plan_ok = pr_review_plan("epiphytic/tixology");
    // Before delegation: forbidden for Fleet Orchestrator and other roles.
    p.check(2, "POST", "/ci/plans", Some(plan_ok.clone()), 403);
    p.check(3, "POST", "/ci/plans", Some(plan_ok.clone()), 403);
    p.check(5, "POST", "/ci/plans", Some(plan_ok.clone()), 403);
    p.check(8, "POST", "/ci/plans", Some(plan_ok.clone()), 403);

    // Non-operator cannot create delegation.
    p.check(
        2,
        "POST",
        "/ci/plans/delegations",
        Some(json!({
            "principal": pubkey(2),
            "repository": "epiphytic/tixology",
            "allowed_check_kind": "pr_review",
        })),
        403,
    );

    // Operator grants scoped delegation to Fleet Orchestrator.
    p.check(
        1,
        "POST",
        "/ci/plans/delegations",
        Some(json!({
            "principal": pubkey(2),
            "repository": "epiphytic/tixology",
            "allowed_check_kind": "pr_review",
        })),
        200,
    );
    let listed = p.check(2, "GET", "/ci/plans/delegations", None, 200);
    assert_eq!(listed["delegations"].as_array().unwrap().len(), 1);

    // Allowed: pr_review plan on epiphytic/tixology without execution profile.
    let approved = p.check(2, "POST", "/ci/plans", Some(plan_ok.clone()), 200);
    assert!(approved["plan_sha256"].as_str().unwrap().len() == 64);
    assert_eq!(approved["approved_by"], pubkey(2));

    // S8: Denied when delegate names itself as reviewer in Check::PrReview or review_accounts.
    let mut plan_self_reviewer = pr_review_plan("epiphytic/tixology");
    plan_self_reviewer["checks"][0]["reviewer"] = json!(to_npub(&pubkey(2)));
    p.check(2, "POST", "/ci/plans", Some(plan_self_reviewer), 403);

    let mut plan_self_accounts = pr_review_plan("epiphytic/tixology");
    plan_self_accounts["review_accounts"] = json!({
        "release-notes-review": {
            "author": pubkey(8),
            "reviewer": pubkey(2),
        }
    });
    p.check(2, "POST", "/ci/plans", Some(plan_self_accounts), 403);

    // S8: Denied when check_id is outside release-notes scope for delegate.
    let mut plan_non_release_notes = pr_review_plan("epiphytic/tixology");
    plan_non_release_notes["checks"][0]["check_id"] = json!("general-pr-review");
    p.check(2, "POST", "/ci/plans", Some(plan_non_release_notes), 403);

    // Denied: wrong repository.
    let plan_wrong_repo = pr_review_plan("other/repo");
    p.check(2, "POST", "/ci/plans", Some(plan_wrong_repo.clone()), 403);

    // N3: Granting a second repository preserves the first delegation.
    p.check(
        1,
        "POST",
        "/ci/plans/delegations",
        Some(json!({
            "principal": pubkey(2),
            "repository": "other/repo",
            "allowed_check_kind": "pr_review",
        })),
        200,
    );
    let listed2 = p.check(2, "GET", "/ci/plans/delegations", None, 200);
    assert_eq!(listed2["delegations"].as_array().unwrap().len(), 2);
    p.check(2, "POST", "/ci/plans", Some(plan_wrong_repo.clone()), 200);
    p.check(2, "POST", "/ci/plans", Some(plan_ok.clone()), 200);

    // Revoking only other/repo keeps epiphytic/tixology active.
    p.check(
        1,
        "POST",
        "/ci/plans/delegations/revoke",
        Some(json!({ "principal": pubkey(2), "repository": "other/repo" })),
        200,
    );
    p.check(2, "POST", "/ci/plans", Some(plan_wrong_repo), 403);
    p.check(2, "POST", "/ci/plans", Some(plan_ok.clone()), 200);

    // Denied: plan carrying a novel execution profile (no operator-approved seed yet).
    let novel_exec = json!({
        "approval": "a".repeat(64),
        "devcontainer": {
            "repository": "epiphytic/tixology",
            "commit": HEAD,
            "version": "1",
            "platform": "linux-amd64",
        },
        "image": format!("sha256:{}", "b".repeat(64)),
        "error_tail_limit": 5,
    });
    let mut plan_exec = pr_review_plan("epiphytic/tixology");
    plan_exec["execution"] = novel_exec.clone();
    p.check(2, "POST", "/ci/plans", Some(plan_exec), 403);

    // Denied: non-delegated roles still cannot approve.
    p.check(8, "POST", "/ci/plans", Some(plan_ok.clone()), 403);

    // B2: Exact reuse of an operator-approved execution profile on the same repository
    // succeeds for the delegate and dispatches cleanly, while novel, modified, and
    // cross-repository profiles remain HTTP 403.
    let seed_img = format!("sha256:{}", "4".repeat(64));
    let seed_exec = json!({
        "approval": "5".repeat(64),
        "devcontainer": {
            "repository": "epiphytic/tixology",
            "commit": HEAD,
            "version": "1",
            "platform": "local",
        },
        "image": seed_img,
        "error_tail_limit": 5,
    });
    let mut operator_seed = pr_review_plan("epiphytic/tixology");
    operator_seed["execution"] = seed_exec.clone();
    operator_seed["review_accounts"] = json!({
        "release-notes-review": {
            "author": pubkey(8),
            "reviewer": pubkey(5),
        }
    });
    p.check(1, "POST", "/ci/plans", Some(operator_seed), 200);

    // Modified field on operator-approved execution -> 403 (even with identical execution_sha256).
    let mut modified_exec = seed_exec.clone();
    modified_exec["error_tail_limit"] = json!(6);
    let mut plan_modified = pr_review_plan("epiphytic/tixology");
    plan_modified["execution"] = modified_exec;
    p.check(2, "POST", "/ci/plans", Some(plan_modified), 403);

    // Mismatched execution_sha256 -> 403.
    let mut plan_bad_sha = pr_review_plan("epiphytic/tixology");
    plan_bad_sha["execution_sha256"] = json!("9".repeat(64));
    plan_bad_sha["execution"] = seed_exec.clone();
    p.check(2, "POST", "/ci/plans", Some(plan_bad_sha), 403);

    // Cross-repo reuse -> 403 even when the delegate holds a delegation for other/repo.
    p.check(
        1,
        "POST",
        "/ci/plans/delegations",
        Some(json!({
            "principal": pubkey(2),
            "repository": "other/repo",
            "allowed_check_kind": "pr_review",
        })),
        200,
    );
    let mut plan_cross_repo = pr_review_plan("other/repo");
    plan_cross_repo["execution"] = seed_exec.clone();
    p.check(2, "POST", "/ci/plans", Some(plan_cross_repo), 403);
    p.check(
        1,
        "POST",
        "/ci/plans/delegations/revoke",
        Some(json!({ "principal": pubkey(2), "repository": "other/repo" })),
        200,
    );

    // Exact reuse on same repo (case-insensitive) for a new commit head -> 200.
    let mut delegated_reused = pr_review_plan("Epiphytic/Tixology");
    delegated_reused["head"] = json!("d".repeat(40));
    delegated_reused["tree"] = json!("e".repeat(40));
    delegated_reused["execution"] = seed_exec.clone();
    delegated_reused["review_accounts"] = json!({
        "release-notes-review": {
            "author": pubkey(8),
            "reviewer": pubkey(5),
        }
    });
    let reused_resp = p.check(2, "POST", "/ci/plans", Some(delegated_reused), 200);
    assert_eq!(reused_resp["approved_by"], pubkey(2));
    let reused_plan_sha = reused_resp["plan_sha256"].as_str().unwrap().to_owned();

    // Revoke delegation -> Fleet Orchestrator can no longer approve.
    p.check(
        1,
        "POST",
        "/ci/plans/delegations/revoke",
        Some(json!({ "principal": pubkey(2) })),
        200,
    );
    p.check(2, "POST", "/ci/plans", Some(plan_ok), 403);

    // V2-2: GET /ci/listeners/{pk}/assignments/pending on both SQLite & workerd,
    // including full non-null end-to-end flow using the DELEGATE-approved plan
    // reusing the operator-pinned execution profile!
    //   delegate approves plan (check_id = "release-notes-review", kind = "pr_review")
    //   -> create CI request -> issuer lookup -> dual-sign -> POST /ci/claim 200!
    let reviewer_pk = pubkey(5);
    let issuer_pk = pubkey(7);
    let project_id = p.0.rsplit('/').next().unwrap();
    let img_digest = seed_img;
    let policy_hex = "0".repeat(64);
    let enroll = json!({
        "id": "rev-listener-v2",
        "npub": to_npub(&reviewer_pk),
        "principal": reviewer_pk,
        "issuer_npub": to_npub(&issuer_pk),
        "issuer_principal": issuer_pk,
        "audience": "dev",
        "generation": 1,
        "capacity": 1,
        "lease_seconds": 60,
        "archive_retention_seconds": 3600,
        "bindings": [{
            "project": project_id,
            "policy_sha256": policy_hex,
            "check": "release-notes-review",
            "platform": "local",
            "image": img_digest,
        }],
    });
    // Unenrolled listener returns 403 fail-closed.
    p.check(
        7,
        "GET",
        &format!("/ci/listeners/{}/assignments/pending", pubkey(5)),
        None,
        403,
    );
    p.check(1, "POST", "/ci/listeners", Some(enroll), 200);
    // Authorized callers (split issuer key 7 and listener key 5) get 200.
    let issuer_pending = p.check(
        7,
        "GET",
        &format!("/ci/listeners/{}/assignments/pending", pubkey(5)),
        None,
        200,
    );
    assert!(issuer_pending["assignment"].is_null());
    let rev_pending = p.check(
        5,
        "GET",
        &format!("/ci/listeners/{}/assignments/pending", pubkey(5)),
        None,
        200,
    );
    assert!(rev_pending["assignment"].is_null());
    // Unauthorized peer role (builder-slot-1) returns 403.
    p.check(
        3,
        "GET",
        &format!("/ci/listeners/{}/assignments/pending", pubkey(5)),
        None,
        403,
    );
    // Invalid query param fails closed with 400.
    p.check(
        7,
        "GET",
        &format!("/ci/listeners/{}/assignments/pending?run=bad", pubkey(5)),
        None,
        400,
    );

    // Non-null pending assignment end-to-end (SQLite + workerd) using the delegate-approved plan.
    let ci_req = p.check(
        1,
        "POST",
        "/tasks/delivery-t2/ci/requests",
        Some(json!({
            "revision": 1,
            "plan_sha256": reused_plan_sha,
            "check_ids": ["release-notes-review"],
        })),
        200,
    );
    let _ = ci_req;

    // Split issuer (key 7 — NOT operator!) fetches the non-null pending assignment.
    let pending = p.check(
        7,
        "GET",
        &format!("/ci/listeners/{}/assignments/pending", pubkey(5)),
        None,
        200,
    );
    assert_eq!(pending["check_kind"], "pr_review");
    let assignment = &pending["assignment"];
    assert!(
        !assignment.is_null(),
        "expected non-null pending assignment"
    );
    assert_eq!(assignment["binding"]["check"], "release-notes-review");
    assert!(assignment["issued_at"].as_i64().unwrap() > 1_000_000_000_000);
    assert!(assignment["expires_at"].as_i64().unwrap() > assignment["issued_at"].as_i64().unwrap());

    // Sign canonical wire assignment (struct field order!) with BOTH issuer (7) and listener (5).
    use sha2::Digest as _;
    use tixology_identity::managed_authority::{
        Permission, Request as SignedAuthRequest, sign_request,
    };
    let binding = &assignment["binding"];
    let canonical_assignment = format!(
        "{{\"listener\":{},\"actor\":{},\"audience\":{},\"generation\":{},\"sequence\":{},\"run\":{},\"binding\":{{\"project\":{},\"policy_sha256\":{},\"check\":{},\"platform\":{},\"image\":{}}},\"request_sha256\":{},\"issued_at\":{},\"expires_at\":{}}}",
        assignment["listener"],
        assignment["actor"],
        assignment["audience"],
        assignment["generation"],
        assignment["sequence"],
        assignment["run"],
        binding["project"],
        binding["policy_sha256"],
        binding["check"],
        binding["platform"],
        binding["image"],
        assignment["request_sha256"],
        assignment["issued_at"],
        assignment["expires_at"],
    );
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tixology/agentd/ci-assignment/v1\0");
    hasher.update(canonical_assignment.as_bytes());
    let envelope_digest: [u8; 32] = hasher.finalize().into();
    let grant_digest: [u8; 32] = sha2::Sha256::digest(project_id.as_bytes()).into();
    let issuer_sig = sign_request(
        &common::key(7),
        SignedAuthRequest {
            actor: issuer_pk,
            permission: Permission::Execute,
            grant_digest,
            envelope_digest,
        },
    )
    .unwrap();
    let listener_sig = sign_request(
        &common::key(5),
        SignedAuthRequest {
            actor: reviewer_pk,
            permission: Permission::Execute,
            grant_digest,
            envelope_digest,
        },
    )
    .unwrap();

    // Claim returns HTTP 200 on BOTH SQLite and local workerd!
    let claimed = p.check(
        5,
        "POST",
        "/ci/claim",
        Some(json!({
            "assignment": assignment,
            "issuer": issuer_sig,
            "listener": listener_sig,
        })),
        200,
    );
    assert_eq!(claimed["assignment"]["run"], assignment["run"]);
    assert_eq!(
        claimed["assignment"]["binding"]["check"],
        "release-notes-review"
    );
}
