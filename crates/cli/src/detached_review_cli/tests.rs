use clap::{Parser, error::ErrorKind};

#[test]
fn retirement_help_documents_both_exact_binding_modes() {
    let help = |args: &[&str]| {
        let error = crate::Options::try_parse_from(
            ["tix", "review"]
                .into_iter()
                .chain(args.iter().copied())
                .chain(["--help"]),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
        error.to_string()
    };
    let group = help(&[]);
    assert!(group.contains("Manage detached reviews"), "{group}");
    for command in ["retire-authorize", "retire"] {
        let output = help(&[command]);
        for label in [
            "--binding",
            "Choose exactly one replacement",
            "handoff_operation_id",
            "generation",
            "review_generation",
            "artifact_head",
            "reason",
            "evidence",
            "replacement_id",
            "replacement_revision",
            "replacement_generation",
            "replacement_commit",
            "replacement_tree",
            "repository containing the",
            "ordinary task prerequisites",
            "leaves task dependencies unsatisfied",
        ] {
            assert!(
                output.contains(label),
                "{command}: help is missing {label}: {output}"
            );
        }
    }
}

use super::*;
use std::collections::VecDeque;

fn args() -> Closeout {
    Closeout {
        id: "task".into(),
        handoff_operation_id: "handoff".into(),
        operation_id: "finish".into(),
        revision: 3,
        artifact_head: "a".repeat(40),
        merge_commit: "b".repeat(40),
        evidence: "verified landed tree".into(),
    }
}

fn principal(n: u64) -> String {
    tixology_identity::public_key(&format!("{n:064x}")).unwrap()
}

fn current(args: &Closeout) -> Value {
    json!({"task_id":args.id,"handoff_operation_id":args.handoff_operation_id,"revision":args.revision,
        "artifact_head":args.artifact_head,"state":"accepted","owner":principal(1),"reviewer":principal(2),
        "generation":"c".repeat(64),"review_generation":"d".repeat(64),
        "protocol":"detached-review-v1","supported":true})
}

fn receipt(args: &Closeout, mut value: Value) -> Value {
    value["state"] = json!("completed");
    value["merge_commit"] = json!(args.merge_commit);
    value["closeout_evidence"] = json!(args.evidence);
    value
}

fn success(value: Value) -> Result<Reply, CliError> {
    Ok(Reply {
        status: 200,
        body: Some(value),
    })
}

#[test]
fn ux_stage_two_closeout_recovers_lost_reply_through_one_signed_read() {
    for lost in [false, true] {
        let args = args();
        let base = current(&args);
        let confirmed = receipt(&args, base.clone());
        let mut responses = VecDeque::from([
            ("GET", "/tasks/task/detached-review", success(base)),
            (
                "GET",
                "/tasks/task/revision/effective",
                success(json!({"task":{"id":"task"},"revision":3,"completion":null})),
            ),
            (
                "POST",
                "/tasks/task/detached-review/closeout",
                if lost {
                    Err(unknown_outcome("disconnect"))
                } else {
                    success(confirmed.clone())
                },
            ),
            (
                "GET",
                "/tasks/task/detached-review/receipts/finish",
                success(confirmed.clone()),
            ),
        ]);
        let result=args.close(&principal(3),|request| {
            let (method,path,reply)=responses.pop_front().expect("unexpected request or mutation replay");
            assert_eq!(request.method.as_str(),method);
            assert_eq!(request.route,path);
            if method=="POST" {
                let body:Value=serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                assert_eq!(body,json!({"operation_id":"finish","handoff_operation_id":"handoff","artifact_head":args.artifact_head,"merge_commit":args.merge_commit,"evidence":args.evidence}));
            }
            reply
        }).unwrap();
        assert_eq!(result, confirmed);
        assert!(responses.is_empty());
    }
}

#[test]
fn ux_stage_two_closeout_refuses_owner_reviewer_and_stale_revision_before_mutation() {
    let args = args();
    for actor in [principal(1), principal(2)] {
        assert_eq!(
            args.close(&actor, |request| {
                assert_eq!(request.route, "/tasks/task/detached-review");
                success(current(&args))
            })
            .unwrap_err()
            .0,
            2
        );
    }
    let mut changed = current(&args);
    changed["artifact_head"] = json!("c".repeat(40));
    assert_eq!(
        args.close(&principal(3), |request| {
            assert_eq!(request.route, "/tasks/task/detached-review");
            success(changed.clone())
        })
        .unwrap_err()
        .0,
        2
    );
    let result = args.close(&principal(3), |request| match request.route.as_str() {
        "/tasks/task/detached-review" => success(current(&args)),
        "/tasks/task/revision/effective" => {
            success(json!({"task":{"id":"task"},"revision":4,"completion":null}))
        }
        _ => panic!("mutation attempted despite stale revision"),
    });
    assert_eq!(result.unwrap_err().0, 2);
}

#[test]
fn ux_stage_two_completed_state_requires_exact_receipt_and_never_replays() {
    let args = args();
    let original = receipt(&args, current(&args));
    for tamper in [false, true] {
        let mut recorded = original.clone();
        if tamper {
            recorded["closeout_evidence"] = json!("unrelated");
        }
        let result = args.close(&principal(3), |request| match request.route.as_str() {
            "/tasks/task/detached-review" => success(original.clone()),
            "/tasks/task/detached-review/receipts/finish" => success(recorded.clone()),
            _ => panic!("request replayed despite completed state"),
        });
        if tamper {
            let (code, error) = result.unwrap_err();
            assert_eq!(code, 3);
            assert!(
                error
                    .to_string()
                    .contains("tix review inspect task --operation-id finish")
            );
        } else {
            assert_eq!(result.unwrap(), original);
        }
    }
}

#[test]
fn resume_recovers_exact_receipt_after_a_disconnect_without_resubmitting() {
    let args = ResumeArgs {
        id: "task".into(),
        handoff_operation_id: "held".into(),
        operation_id: "resume-once".into(),
        evidence: "The blocker is cleared.".into(),
    };
    let actor = principal(3);
    let receipt = json!({
        "task_id":"task","handoff_operation_id":"held","state":"requeued",
        "resume_actor":actor,"resume_evidence":args.evidence,
    });
    let mut calls = 0;
    assert_eq!(
        args.resume(&actor, |request| {
            calls += 1;
            match calls {
                1 => {
                    assert_eq!(request.method.as_str(), "POST");
                    assert_eq!(request.route, "/tasks/task/detached-review/resume");
                    Err(unknown_outcome("disconnect"))
                }
                2 => {
                    assert_eq!(request.method.as_str(), "GET");
                    assert_eq!(
                        request.route,
                        "/tasks/task/detached-review/receipts/resume-once"
                    );
                    success(receipt.clone())
                }
                _ => panic!("unexpected request"),
            }
        })
        .unwrap(),
        receipt
    );
    assert_eq!(calls, 2);
}

#[test]
fn retirement_rejects_mismatched_receipt_without_git_or_resubmit() {
    let actor = principal(3);
    let mut calls = 0;
    let body = json!({
        "handoff_operation_id":"handoff","revision":3,"generation":"a".repeat(64),
        "review_generation":"b".repeat(64),"artifact_head":"c".repeat(40),
        "replacement_id":"fixed","replacement_revision":5,"replacement_generation":"d".repeat(64),
        "reason":"Superseded with evidence.","evidence":["Signed review and tests."],
    });
    let args = DispositionArgs {
        id: "task".into(),
        binding: "unused.json".into(),
        trusted_main: "origin/main".into(),
        operation_id: "retire".into(),
    };
    let error = args
        .disposition(
            &actor,
            body.clone(),
            DispositionTarget::Retire("approval".into()),
            |request| {
                calls += 1;
                if calls == 1 {
                    assert_eq!(request.route, "/tasks/task/detached-review/retire");
                    return Err(unknown_outcome("disconnect"));
                }
                assert_eq!(calls, 2);
                assert_eq!(request.route, "/tasks/task/detached-review/receipts/retire");
                success(json!({
                    "task_id":"task","operation_id":"retire","coordinator":actor,"state":"retired",
                    "merge_commit":null,"retirement_binding":body,
                    "authorization":{"operation_id":"different-approval"},
                }))
            },
        )
        .unwrap_err();
    assert!(
        error
            .1
            .to_string()
            .contains("inspect the exact retire receipt")
    );
}

#[test]
fn git_replacement_requires_exact_tree_and_ancestry_to_the_trusted_ref() {
    let repo = tempfile::tempdir().unwrap();
    let repo = repo.path();
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .current_dir(repo)
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["commit", "-q", "--allow-empty", "-m", "replacement"]);
    let landed = git(&["rev-parse", "HEAD"]);
    let tree = git(&["rev-parse", "HEAD^{tree}"]);
    git(&["switch", "-q", "-c", "unlanded"]);
    git(&["commit", "-q", "--allow-empty", "-m", "unlanded same tree"]);
    let unlanded = git(&["rev-parse", "HEAD"]);
    assert!(verify_git_replacement(repo, "main", &landed, &tree).is_ok());
    assert!(verify_git_replacement(repo, "main", &landed, &"c".repeat(40)).is_err());
    assert!(verify_git_replacement(repo, "main", &unlanded, &tree).is_err());
}

#[test]
fn invalidate_acceptance_enforces_three_party_separation_and_verifies_receipt() {
    let builder = principal(1);
    let reviewer = principal(2);
    let integrator = principal(3);
    let head = "a".repeat(40);
    let observed = "b".repeat(40);
    let args = InvalidateAcceptanceArgs {
        id: "task".into(),
        handoff_operation_id: "handoff".into(),
        operation_id: "invalidate-1".into(),
        artifact_head: head.clone(),
        evidence: "PR head moved after rebase".into(),
        observed_head: Some(observed.clone()),
    };
    let current = json!({
        "task_id": "task",
        "handoff_operation_id": "handoff",
        "state": "accepted",
        "requeue_reason": null,
        "owner": builder,
        "reviewer": reviewer,
        "artifact_head": head,
        "revision": 1,
    });
    // Builder and reviewer must be rejected before POST.
    for actor in [&builder, &reviewer] {
        let err = args
            .invalidate(actor, |_| success(current.clone()))
            .unwrap_err();
        assert!(err.1.to_string().contains("independent"), "{}", err.1);
    }
    // Independent integrator succeeds and verifies receipt fields.
    let expected_receipt = json!({
        "task_id": "task",
        "handoff_operation_id": "handoff",
        "operation_id": "invalidate-1",
        "state": "requeued",
        "requeue_reason": "acceptance_invalidated",
        "owner": builder,
        "reviewer": reviewer,
        "artifact_head": head,
        "invalidation_actor": integrator,
        "invalidation_evidence": "PR head moved after rebase",
        "observed_head": observed,
    });
    let mut responses = VecDeque::from([
        ("GET", "/tasks/task/detached-review", success(current)),
        (
            "POST",
            "/tasks/task/detached-review/invalidate-acceptance",
            success(expected_receipt.clone()),
        ),
        (
            "GET",
            "/tasks/task/detached-review/receipts/invalidate-1",
            success(expected_receipt.clone()),
        ),
    ]);
    let got = args
        .invalidate(&integrator, |req| {
            let (method, route, reply) = responses.pop_front().unwrap();
            assert_eq!(req.method.as_str(), method);
            assert_eq!(req.route, route);
            reply
        })
        .unwrap();
    assert_eq!(got, expected_receipt);
}
