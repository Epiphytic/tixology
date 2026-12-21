use super::*;
use clap::Parser;

#[derive(Parser)]
struct Review {
    #[command(subcommand)]
    command: Command,
}

#[test]
fn accepts_landed_without_manual_hashes_and_rejects_mixed_forms() {
    assert!(
        Review::try_parse_from(["review", "closeout", "task", "--landed", "origin/main"]).is_ok()
    );
    assert!(
        Review::try_parse_from([
            "review",
            "closeout",
            "task",
            "--landed",
            "main",
            "--revision",
            "5"
        ])
        .is_err()
    );
    assert!(Review::try_parse_from(["review", "closeout", "task"]).is_err());
}

#[test]
fn verifies_the_reviewed_commit_or_tree_and_recovers_exact_receipt() {
    let repo = tempfile::tempdir().unwrap();
    let path = repo.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(path)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    let tree = git(&["mktree"]);
    let artifact = git(&["commit-tree", &tree, "-m", "reviewed"]);
    let squash = git(&["commit-tree", &tree, "-m", "squash"]);
    std::fs::write(path.join("file"), "different").unwrap();
    git(&["add", "file"]);
    let other_tree = git(&["write-tree"]);
    let wrong = git(&["commit-tree", &other_tree, "-m", "unrelated"]);
    let child = git(&["commit-tree", &other_tree, "-p", &artifact, "-m", "child"]);
    let principal = |n: u64| tixology_identity::public_key(&format!("{n:064x}")).unwrap();
    let mut state = json!({"task_id":"task","handoff_operation_id":"handoff","revision":3,
        "artifact_head":artifact,"state":"accepted","owner":principal(1),"reviewer":principal(2),
        "generation":"c".repeat(64),"review_generation":"d".repeat(64),
        "protocol":"detached-review-v1","supported":true});
    git(&["replace", &wrong, &child]);
    git(&["branch", "integrated", &child]);
    assert_eq!(
        Closeout::landed("task", "integrated", &state, path)
            .unwrap()
            .merge_commit,
        child
    );
    for invalid in [&wrong, "missing", "--help"] {
        assert!(Closeout::landed("task", invalid, &state, path).is_err());
    }
    for valid in [&child, &squash] {
        let args = Closeout::landed("task", valid, &state, path).unwrap();
        assert_eq!(&args.merge_commit, valid);
        assert_eq!(args.artifact_head, artifact);
        let operation = args.operation_id;
        state["state"] = json!("completed");
        state["merge_commit"] = json!(valid);
        let again = Closeout::landed("task", valid, &state, path).unwrap();
        assert_eq!(again.operation_id, operation);
        let receipt = again
            .close(&principal(3), |request| {
                assert_eq!(request.method, "GET");
                let mut value = state.clone();
                if request.route.ends_with(&operation) {
                    value["closeout_evidence"] = json!(again.evidence);
                }
                Ok(Reply {
                    status: 200,
                    body: Some(value),
                })
            })
            .unwrap();
        assert_eq!(receipt["merge_commit"], *valid);
        state["state"] = json!("accepted");
    }
}
