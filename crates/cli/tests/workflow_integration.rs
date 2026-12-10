use std::process::Command;

#[test]
fn integration_command_is_only_available_with_the_preview_feature() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["workflow", "integration", "--help"])
        .output()
        .unwrap();
    if cfg!(feature = "workflow-role-preview") {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let help = String::from_utf8(output.stdout).unwrap();
        for subcommand in [
            "authorize",
            "record",
            "closeout",
            "inspect",
            "invalidate-head",
        ] {
            assert!(help.contains(subcommand));
        }
    } else {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("unrecognized subcommand"));
    }
}

#[test]
fn closeout_is_preview_only_and_requires_explicit_receipt_evidence() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["workflow", "integration", "closeout", "--help"])
        .output()
        .unwrap();
    if cfg!(feature = "workflow-role-preview") {
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        for flag in ["--work-revision", "--integration-event", "--merge-commit"] {
            assert!(help.contains(flag));
        }
        assert!(
            !help
                .split_whitespace()
                .any(|word| matches!(word, "--pr" | "--repo"))
        );
    } else {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("unrecognized subcommand"));
    }
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use serde_json::{Value, json};
    use std::{
        env, fs,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        path::Path,
        process::{Command, Output},
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const DIGEST: &str = "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524";
    const SINGLE_PARENT_DIGEST: &str =
        "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32";
    const SINGLE_PARENT_VERIFICATION: &str = "githubSingleParentReviewedTreeAttestation";
    const CLOSEOUT_DIGEST: &str =
        "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311";
    const CHANGED_HEAD_DIGEST: &str =
        "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c";
    const CHANGED_HEAD: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const PHASE_CHILD_DIGEST: &str =
        "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";
    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000003";
    const REPO_ID: u64 = 9_007_199_254_740_993;
    const PR_ID: u64 = 9_007_199_254_740_995;
    const AUTH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ARTIFACT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ONTOLOGY: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const TECHNICAL: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const SHA: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const ROUTE: &str = "/projects/sample/tasks/ticket/workflow/attempts";
    const WORKING_DIGEST: &str = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91";
    const MERGED_SECOND: i64 = 1_767_225_601;
    const REF: &str = "refs/heads/topic/final";

    struct GitFixture {
        root: tempfile::TempDir,
        base: String,
        head: String,
        tree: String,
        merge: String,
        tip: String,
    }

    impl GitFixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let git = |args: &[&str]| run_git(root.path(), args);
            git(&["init", "--template=", "--object-format=sha1", "-q"][..]);
            fs::write(root.path().join("file"), "base\n").unwrap();
            git(&["add", "file"]);
            let base_tree = git(&["write-tree"]);
            let base = git(&["commit-tree", &base_tree, "-m", "base"]);
            fs::write(root.path().join("file"), "head\n").unwrap();
            git(&["add", "file"]);
            let tree = git(&["write-tree"]);
            let head = git(&["commit-tree", &tree, "-p", &base, "-m", "head"]);
            let merge = git(&[
                "commit-tree",
                &tree,
                "-p",
                &base,
                "-p",
                &head,
                "-m",
                "merge",
            ]);
            let tip = git(&["commit-tree", &tree, "-p", &merge, "-m", "later tip"]);
            Self {
                root,
                base,
                head,
                tree,
                merge,
                tip,
            }
        }

        fn context(&self) -> Value {
            json!({
                "workflow_digest": DIGEST, "work_revision": 9, "attempt": 2,
                "integration_target": {"provider": "github", "host": "github.com",
                    "owner":"example","repository":"project","repository_id": REPO_ID.to_string(), "ref": REF},
                "artifact_event_id": ARTIFACT, "base": self.base, "head": self.head, "sha256": SHA,
                "ontology_event_id": ONTOLOGY, "technical_event_id": TECHNICAL,
                "authorization": {"event_id": AUTH, "recorded_at": (MERGED_SECOND - 1) * 1_000_000 + 999_999,
                    "pull_request": {"id": PR_ID.to_string(), "number": "42",
                        "base_repository_id": REPO_ID.to_string(), "head_repository_id": REPO_ID.to_string(),
                        "target_ref": REF, "base":self.base,"head":self.head,"state":"open"}},
                "latest_generation": 3
            })
        }
    }

    fn run_git(repo: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(repo)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.test")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.test")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    struct Provider(tempfile::TempDir);

    impl Provider {
        fn new(git: &GitFixture, merged: bool) -> Self {
            let fixture = Self(tempfile::tempdir().unwrap());
            let home = fixture.0.path();
            let gh = home.join("gh");
            fs::write(
                &gh,
                r#"#!/bin/sh
set -eu
test "$1" = api
test "$2" = --hostname
test "$3" = github.com
test "$4" = --method
test "$5" = GET
test "$GH_PROMPT_DISABLED" = 1
test "$GH_TOKEN" = fixture-only
test -z "${GH_HOST+x}${GH_REPO+x}${GH_ENTERPRISE_TOKEN+x}${GHE_TOKEN+x}${TIXOLOGY_SECRET_KEY+x}"
for arg do endpoint=$arg; done
printf '%s\n' "$endpoint" >> "$HOME/provider.log"
case "$endpoint" in
  repos/example/project)
    if test "$(grep -xc "$endpoint" "$HOME/provider.log")" = 1; then
      exec cat "$HOME/repo.json"
    fi
    exec cat "$HOME/repo-after.json";;
  repos/example/project/pulls/42) exec cat "$HOME/pr.json";;
  repos/example/project/git/ref/heads/topic/final) exec cat "$HOME/ref.json";;
  *) exit 42;;
esac
"#,
            )
            .unwrap();
            fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
            let repo = json!({"id":REPO_ID,"full_name":"Example/Project"});
            fixture.write("repo.json", &repo);
            fixture.write("repo-after.json", &repo);
            fixture.write("pr.json", &json!({
                "id":PR_ID, "number":42, "state":if merged {"closed"} else {"open"}, "draft":false,
                "merged":merged, "merged_at":merged.then_some("2026-01-01T00:00:01Z"),
                "merge_commit_sha":git.merge,
                "base":{"ref":"topic/final","sha":if merged {&git.tip} else {&git.base},"repo":repo},
                "head":{"ref":"feature","sha":git.head,"repo":repo}
            }));
            fixture.write("ref.json", &json!({
                "ref":REF,"url":"https://api.github.com/repos/Example/Project/git/refs/heads/topic/final",
                "object":{"type":"commit","sha":git.tip}
            }));
            fixture
        }

        fn write(&self, name: &str, value: &Value) {
            fs::write(self.0.path().join(name), value.to_string()).unwrap();
        }

        fn calls(&self) -> String {
            fs::read_to_string(self.0.path().join("provider.log")).unwrap_or_default()
        }

        fn exchange(
            &self,
            action: &str,
            git: &GitFixture,
            expected: Vec<Step>,
        ) -> (Output, Vec<Value>) {
            self.exchange_at(action, git, expected, 2)
        }

        fn exchange_at(
            &self,
            action: &str,
            git: &GitFixture,
            expected: Vec<Step>,
            attempt: u8,
        ) -> (Output, Vec<Value>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let verify_origin = origin.clone();
            let server = thread::spawn(move || {
                let mut posted = Vec::new();
                for step in expected {
                    let deadline = Instant::now() + Duration::from_secs(3);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(
                                    Instant::now() < deadline,
                                    "missing expected request {}",
                                    step.suffix
                                );
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("{error}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut reader = BufReader::new(&mut stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let path = if step.suffix == "workflow" {
                        "/projects/sample/tasks/ticket/workflow".to_owned()
                    } else {
                        format!("{ROUTE}/{attempt}/{}", step.suffix)
                    };
                    assert_eq!(line.trim_end(), format!("{} {path} HTTP/1.1", step.method));
                    let mut auth = None;
                    let mut length = 0;
                    loop {
                        line.clear();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        let (key, value) = line.trim_end().split_once(':').unwrap();
                        match key.to_ascii_lowercase().as_str() {
                            "authorization" => auth = Some(value.trim().to_owned()),
                            "content-length" => length = value.trim().parse().unwrap(),
                            _ => {}
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64;
                    tixology_identity::verify(
                        &auth.unwrap(),
                        &format!("{verify_origin}{path}"),
                        step.method,
                        &body,
                        now,
                    )
                    .unwrap();
                    if step.method == "POST" {
                        posted.push(serde_json::from_slice(&body).unwrap());
                    }
                    let body = step.value.to_string();
                    write!(
                        stream,
                        "HTTP/1.1 {} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        step.status,
                        body.len()
                    )
                    .unwrap();
                }
                posted
            });
            let home = self.0.path();
            let path = env::join_paths(
                std::iter::once(home.to_path_buf())
                    .chain(env::split_paths(&env::var_os("PATH").unwrap())),
            )
            .unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
            command
                .env_clear()
                .env("PATH", path)
                .env("HOME", home)
                .env("XDG_CONFIG_HOME", home)
                .env("XDG_STATE_HOME", home)
                .env("GH_TOKEN", "fixture-only")
                .env("GH_HOST", "wrong.example")
                .env("GH_REPO", "wrong/repo")
                .env("GH_ENTERPRISE_TOKEN", "fixture-enterprise")
                .env("GHE_TOKEN", "fixture-other-enterprise")
                .env("TIXOLOGY_SECRET_KEY", SECRET)
                .env("TIXOLOGY_ORIGIN", origin)
                .env("TIXOLOGY_PROJECT", "sample")
                .args([
                    "workflow",
                    "integration",
                    if matches!(action, "closeout-changed-head" | "closeout-phase-child") {
                        "closeout"
                    } else {
                        action
                    },
                    "ticket",
                    "--attempt",
                    &attempt.to_string(),
                    "--grant",
                    "role-grant",
                ]);
            if action != "inspect" {
                command.args(["--operation-key", "operation"]);
            }
            if matches!(
                action,
                "closeout" | "closeout-changed-head" | "closeout-phase-child"
            ) {
                command.args([
                    "--work-revision",
                    "9",
                    "--integration-event",
                    AUTH,
                    "--merge-commit",
                    &git.merge,
                ]);
            } else {
                command.args(["--pr", "42"]);
            }
            if action == "closeout-changed-head" {
                command.args(["--workflow-digest", CHANGED_HEAD_DIGEST]);
            } else if action == "closeout-phase-child" {
                command.args(["--workflow-digest", PHASE_CHILD_DIGEST]);
            } else if action == "inspect" {
                command.args(["--authorization-event", AUTH]);
            } else if action == "invalidate-head" {
                command.args([
                    "--authorization-event",
                    AUTH,
                    "--observed-head",
                    CHANGED_HEAD,
                ]);
            }
            if action == "record" {
                command
                    .args([
                        "--authorization-event",
                        AUTH,
                        "--lease-generation",
                        "3",
                        "--repo",
                    ])
                    .arg(git.root.path());
            }
            let output = command.output().unwrap();
            (output, server.join().unwrap())
        }
    }

    struct Step {
        method: &'static str,
        suffix: &'static str,
        status: u16,
        value: Value,
    }

    fn miss(kind: &'static str) -> Step {
        Step {
            method: "GET",
            suffix: if kind == "integrator" {
                "integration-receipts/integrator/role-grant/operation"
            } else {
                "integration-receipts/maintainer/role-grant/operation"
            },
            status: 404,
            value: json!({"error":"integration receipt does not exist"}),
        }
    }

    fn context(kind: &'static str, git: &GitFixture) -> Step {
        Step {
            method: "GET",
            suffix: if kind == "integrator" {
                "integration-context/integrator/role-grant"
            } else {
                "integration-context/maintainer/role-grant"
            },
            status: 200,
            value: git.context(),
        }
    }

    fn successful(output: &Output) {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn closeout_reads_the_accepted_pin_and_resends_the_same_scope_on_retry() {
        let git = GitFixture::new();
        let github = Provider::new(&git, false);
        let receipt = json!({"event_id":ARTIFACT,"to_state":"https://tixology.dev/workflows/reviewed-build#done"});
        let expected = json!({"workflow_digest":PHASE_CHILD_DIGEST,"expected_revision":9,"grant_id":"role-grant",
            "integration_event_id":AUTH,"merge_commit":git.merge,"idempotency_key":"operation"});
        for (status, value) in [
            (200, receipt.clone()),
            (200, receipt.clone()),
            (409, json!({"error":"workflow closeout conflict"})),
            (403, json!({"error":"workflow closeout forbidden"})),
        ] {
            let (output, sent) = github.exchange(
                "closeout",
                &git,
                vec![
                    Step {
                        method: "GET",
                        suffix: "workflow",
                        status: 200,
                        value: json!({"workflow":{"digest":PHASE_CHILD_DIGEST}}),
                    },
                    Step {
                        method: "POST",
                        suffix: "closeout",
                        status,
                        value,
                    },
                ],
            );
            assert_eq!(sent.as_slice(), std::slice::from_ref(&expected));
            assert!(github.calls().is_empty());
            if status == 200 {
                successful(&output);
                assert_eq!(
                    serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                    receipt
                );
            } else {
                assert!(!output.status.success());
            }
        }
    }

    #[test]
    fn implicit_closeout_refuses_an_absent_or_unsupported_pin_without_posting() {
        let git = GitFixture::new();
        let github = Provider::new(&git, false);
        for workflow in [Value::Null, json!({"digest":SINGLE_PARENT_DIGEST})] {
            let (output, sent) = github.exchange(
                "closeout",
                &git,
                vec![Step {
                    method: "GET",
                    suffix: "workflow",
                    status: 200,
                    value: json!({"workflow":workflow}),
                }],
            );
            assert!(!output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("supported closeout workflow pin")
            );
            assert!(sent.is_empty());
        }
    }

    #[test]
    fn closeout_rejects_bad_receipt_identifiers_and_attempt_before_signing() {
        let argv = [
            "workflow",
            "integration",
            "closeout",
            "ticket",
            "--attempt",
            "2",
            "--grant",
            "role-grant",
            "--work-revision",
            "9",
            "--operation-key",
            "operation",
            "--integration-event",
            AUTH,
            "--merge-commit",
            "dddddddddddddddddddddddddddddddddddddddd",
        ];
        for (flag, invalid) in [
            ("--attempt", "0"),
            ("--integration-event", "not-an-event"),
            ("--merge-commit", "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        ] {
            let mut args = argv;
            let index = args.iter().position(|arg| *arg == flag).unwrap();
            args[index + 1] = invalid;
            let output = Command::new(env!("CARGO_BIN_EXE_tix"))
                .env_clear()
                .args(args)
                .output()
                .unwrap();
            assert!(!output.status.success());
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("invalid value") && error.contains(flag),
                "{error}"
            );
        }
    }

    #[test]
    fn integration_cli_authorizes_only_the_exact_open_pr_with_full_width_ids() {
        let git = GitFixture::new();
        let github = Provider::new(&git, false);
        let (output, sent) = github.exchange(
            "authorize",
            &git,
            vec![
                miss("maintainer"),
                context("maintainer", &git),
                Step {
                    method: "POST",
                    suffix: "integration-authorizations",
                    status: 200,
                    value: json!({"event_id":AUTH}),
                },
            ],
        );
        successful(&output);
        assert_eq!(
            github.calls(),
            "repos/example/project\nrepos/example/project/pulls/42\nrepos/example/project\n"
        );
        assert_eq!(
            sent,
            [json!({
                "workflow_digest": DIGEST, "expected_revision":9, "grant_id":"role-grant", "idempotency_key":"operation",
                "artifact_event_id":ARTIFACT,"ontology_event_id":ONTOLOGY,"technical_event_id":TECHNICAL,
                "pull_request":{"id":PR_ID.to_string(),"number":"42","base_repository_id":REPO_ID.to_string(),
                    "head_repository_id":REPO_ID.to_string(),"target_ref":REF,"base":git.base,"head":git.head,"state":"open"}
            })]
        );
    }

    #[test]
    fn integration_cli_sends_only_verified_classic_merge_evidence() {
        let git = GitFixture::new();
        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange(
            "record",
            &git,
            vec![
                miss("integrator"),
                context("integrator", &git),
                Step {
                    method: "POST",
                    suffix: "integrations",
                    status: 200,
                    value: json!({"event_id":AUTH}),
                },
            ],
        );
        successful(&output);
        assert_eq!(
            github.calls(),
            "repos/example/project\nrepos/example/project/pulls/42\nrepos/example/project/git/ref/heads/topic/final\nrepos/example/project\n"
        );
        assert_eq!(
            sent,
            [json!({
                "workflow_digest":DIGEST,"expected_revision":9,"grant_id":"role-grant","idempotency_key":"operation",
                "authorization_event_id":AUTH,"lease_generation":3,
                "proof":{"pull_request_id":PR_ID.to_string(),"pull_request_number":"42",
                    "base_repository_id":REPO_ID.to_string(),"head_repository_id":REPO_ID.to_string(),"target_ref":REF,
                    "head":git.head,"merge_commit":git.merge,"first_parent":git.base,"second_parent":git.head,"merge_parent_count":2,
                    "merge_tree":git.tree,"reviewed_head_tree":git.tree,"target_tip":git.tip,"target_contains_merge":true,
                    "reported_merged_at":MERGED_SECOND,"verification":"githubMergeCommitAttestation"}
            })]
        );
    }

    fn squash_fixture() -> GitFixture {
        let mut git = GitFixture::new();
        let repo = git.root.path();
        run_git(
            repo,
            &["switch", "--discard-changes", "--detach", &git.base],
        );
        run_git(repo, &["merge", "--squash", &git.head]);
        run_git(repo, &["commit", "-m", "squash reviewed changes"]);
        let squash = run_git(repo, &["rev-parse", "HEAD"]);
        assert_ne!(squash, git.head);
        assert_eq!(
            run_git(repo, &["rev-list", "--parents", "-n", "1", &squash]),
            format!("{squash} {}", git.base)
        );
        assert_eq!(run_git(repo, &["rev-parse", "HEAD^{tree}"]), git.tree);
        run_git(repo, &["commit", "--allow-empty", "-m", "later target tip"]);
        git.tip = run_git(repo, &["rev-parse", "HEAD"]);
        git.merge = squash;
        git
    }

    #[test]
    fn classic_preview_refuses_a_real_squash_distinct_from_the_reviewed_head() {
        let git = squash_fixture();
        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange(
            "record",
            &git,
            vec![miss("integrator"), context("integrator", &git)],
        );
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("exactly two parents"));
        assert!(sent.is_empty());
    }

    fn single_parent_context(kind: &'static str, git: &GitFixture) -> Step {
        let mut step = context(kind, git);
        step.value["workflow_digest"] = json!(SINGLE_PARENT_DIGEST);
        step
    }

    fn changed_head_context(kind: &'static str, git: &GitFixture) -> Step {
        let mut step = context(kind, git);
        step.value["workflow_digest"] = json!(CHANGED_HEAD_DIGEST);
        step
    }

    fn invalidation_lookup(status: u16, value: Value) -> Step {
        Step {
            method: "GET",
            suffix: "integration-invalidation-receipts/role-grant/operation",
            status,
            value,
        }
    }

    fn change_provider_head(github: &Provider) {
        let mut pull: Value =
            serde_json::from_slice(&fs::read(github.0.path().join("pr.json")).unwrap()).unwrap();
        pull["head"]["sha"] = json!(CHANGED_HEAD);
        github.write("pr.json", &pull);
    }

    #[test]
    fn inspect_reports_open_or_merged_without_submitting_evidence() {
        let git = squash_fixture();
        for (merged, changed, status) in [
            (false, false, "open_unchanged"),
            (false, true, "open_changed"),
            (true, false, "merged_record_required"),
        ] {
            let github = Provider::new(&git, merged);
            if changed {
                change_provider_head(&github);
            }
            let (output, sent) = github.exchange(
                "inspect",
                &git,
                vec![changed_head_context("integrator", &git)],
            );
            successful(&output);
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["status"], status);
            assert_eq!(
                report["observed_head"],
                if changed { CHANGED_HEAD } else { &git.head }
            );
            if merged {
                assert_eq!(report["merge_commit"], git.merge);
            }
            assert!(report.get("verification").is_none() && sent.is_empty());
        }
    }

    #[test]
    fn inspection_refuses_draft_closed_unmerged_and_merged_with_a_changed_head() {
        let git = squash_fixture();
        for (scenario, state, merged) in [
            ("draft", "open", false),
            ("closed-unmerged", "closed", false),
            ("merged-changed-head", "closed", true),
        ] {
            let github = Provider::new(&git, merged);
            let mut pull: Value =
                serde_json::from_slice(&fs::read(github.0.path().join("pr.json")).unwrap())
                    .unwrap();
            pull["state"] = json!(state);
            pull["draft"] = json!(scenario == "draft");
            if merged {
                pull["head"]["sha"] = json!(CHANGED_HEAD);
            }
            github.write("pr.json", &pull);
            let (output, sent) = github.exchange(
                "inspect",
                &git,
                vec![changed_head_context("integrator", &git)],
            );
            assert!(!output.status.success() && sent.is_empty(), "{scenario}");
        }
    }

    #[test]
    fn inspection_refuses_a_merged_result_equal_to_the_authorized_base_or_head() {
        let git = squash_fixture();
        for invalid in [&git.base, &git.head] {
            let github = Provider::new(&git, true);
            let mut pull: Value =
                serde_json::from_slice(&fs::read(github.0.path().join("pr.json")).unwrap())
                    .unwrap();
            pull["merge_commit_sha"] = json!(invalid);
            github.write("pr.json", &pull);
            let (output, sent) = github.exchange(
                "inspect",
                &git,
                vec![changed_head_context("integrator", &git)],
            );
            assert!(!output.status.success() && sent.is_empty());
        }
    }

    #[test]
    fn changed_head_invalidation_signs_open_pr_after_lookup_and_replays_without_gh() {
        for digest in [CHANGED_HEAD_DIGEST, PHASE_CHILD_DIGEST] {
            check_invalidation(digest);
        }
    }

    #[test]
    fn staged_changed_head_invalidation_signs_the_exact_approval_and_lease() {
        check_invalidation(WORKING_DIGEST);
    }

    fn check_invalidation(digest: &str) {
        let git = squash_fixture();
        let mut context = changed_head_context("maintainer", &git);
        let staged = digest == WORKING_DIGEST;
        let attempt = if staged { 1 } else { 2 };
        context.value["workflow_digest"] = json!(digest);
        context.value["attempt"] = json!(attempt);
        if staged {
            context.value["invalidation"] = json!({
                "grant_id": "role-grant", "authorization_event_id": AUTH, "approval_digest": SHA,
                "lease_event_id": TECHNICAL, "lease_generation": 3, "expected_sequence": 12,
            });
        }
        let github = Provider::new(&git, false);
        change_provider_head(&github);
        let receipt = json!({"task":"ticket","attempt":attempt,"workflow_digest":digest,
            "grant_id":"role-grant","idempotency_key":"operation","authorization_event_id":AUTH,
            "pull_request_number":"42","observed_head":CHANGED_HEAD,"event_id":ARTIFACT});
        let (output, sent) = github.exchange_at(
            "invalidate-head",
            &git,
            vec![
                invalidation_lookup(
                    404,
                    json!({"error":"integration invalidation receipt does not exist"}),
                ),
                context,
                Step {
                    method: "POST",
                    suffix: "integration-invalidations",
                    status: 200,
                    value: receipt.clone(),
                },
            ],
            attempt,
        );
        successful(&output);
        let mut expected = json!({"workflow_digest":digest,"expected_revision":9,
            "grant_id":"role-grant","idempotency_key":"operation","authorization_event_id":AUTH,
            "pull_request":{"id":PR_ID.to_string(),"number":"42","base_repository_id":REPO_ID.to_string(),
            "head_repository_id":REPO_ID.to_string(),"target_ref":REF,"base":git.base,"head":CHANGED_HEAD,
            "state":"open","draft":false,"merged":false}});
        if staged {
            expected["approval_digest"] = json!(SHA);
            expected["lease_event_id"] = json!(TECHNICAL);
            expected["lease_generation"] = json!(3);
            expected["expected_sequence"] = json!(12);
        }
        assert_eq!(sent, [expected]);
        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange_at(
            "invalidate-head",
            &git,
            vec![invalidation_lookup(200, receipt.clone())],
            attempt,
        );
        successful(&output);
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            receipt
        );
        assert!(sent.is_empty() && github.calls().is_empty());
    }

    #[test]
    fn invalidation_refuses_unqualified_provider_observations_before_posting() {
        let git = squash_fixture();
        for scenario in [
            "unchanged",
            "different-observation",
            "closed",
            "merged",
            "draft",
            "missing-draft",
            "retargeted",
            "moved-base",
            "different-repo",
            "different-pr-id",
            "different-number",
        ] {
            let github = Provider::new(&git, false);
            let mut pull: Value =
                serde_json::from_slice(&fs::read(github.0.path().join("pr.json")).unwrap())
                    .unwrap();
            pull["head"]["sha"] = json!(CHANGED_HEAD);
            match scenario {
                "unchanged" => pull["head"]["sha"] = json!(git.head),
                "different-observation" => pull["head"]["sha"] = json!(git.merge),
                "closed" => pull["state"] = json!("closed"),
                "merged" => {
                    pull["state"] = json!("closed");
                    pull["merged"] = json!(true);
                    pull["merged_at"] = json!("2026-01-01T00:00:01Z");
                }
                "draft" => pull["draft"] = json!(true),
                "missing-draft" => {
                    pull.as_object_mut().unwrap().remove("draft");
                }
                "retargeted" => pull["base"]["ref"] = json!("another-branch"),
                "moved-base" => pull["base"]["sha"] = json!(git.merge),
                "different-repo" => pull["head"]["repo"]["id"] = json!(REPO_ID + 1),
                "different-pr-id" => pull["id"] = json!(PR_ID + 1),
                "different-number" => pull["number"] = json!(43),
                _ => unreachable!(),
            }
            github.write("pr.json", &pull);
            let (output, sent) = github.exchange(
                "invalidate-head",
                &git,
                vec![
                    invalidation_lookup(
                        404,
                        json!({"error":"integration invalidation receipt does not exist"}),
                    ),
                    changed_head_context("maintainer", &git),
                ],
            );
            assert!(!output.status.success() && sent.is_empty(), "{scenario}");
        }
    }

    #[test]
    fn scope_mismatches_and_wrong_receipt_misses_never_read_the_provider() {
        let git = squash_fixture();
        let exact = json!({"task":"ticket","attempt":2,"workflow_digest":CHANGED_HEAD_DIGEST,
            "grant_id":"role-grant","idempotency_key":"operation","authorization_event_id":AUTH,
            "pull_request_number":"42","observed_head":CHANGED_HEAD,"event_id":ARTIFACT});
        for (field, value) in [
            ("task", json!("other-task")),
            ("attempt", json!(1)),
            ("workflow_digest", json!(CLOSEOUT_DIGEST)),
            ("grant_id", json!("other-grant")),
            ("idempotency_key", json!("different-operation")),
            ("authorization_event_id", json!(ARTIFACT)),
            ("pull_request_number", json!("43")),
            ("observed_head", json!(git.head)),
        ] {
            let github = Provider::new(&git, true);
            let mut altered = exact.clone();
            altered[field] = value;
            let (output, sent) = github.exchange(
                "invalidate-head",
                &git,
                vec![invalidation_lookup(200, altered)],
            );
            assert!(
                !output.status.success() && sent.is_empty() && github.calls().is_empty(),
                "{field}"
            );
        }

        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange(
            "invalidate-head",
            &git,
            vec![invalidation_lookup(
                404,
                json!({"error":"integration receipt does not exist"}),
            )],
        );
        assert!(!output.status.success() && sent.is_empty() && github.calls().is_empty());

        let github = Provider::new(&git, true);
        let mut older = changed_head_context("integrator", &git);
        older.value["workflow_digest"] = json!(CLOSEOUT_DIGEST);
        let (output, sent) = github.exchange("inspect", &git, vec![older]);
        assert!(!output.status.success() && sent.is_empty() && github.calls().is_empty());
    }

    #[test]
    fn phase_child_closeout_and_changed_head_scope_preserve_the_exact_digest() {
        let git = squash_fixture();
        let github = Provider::new(&git, false);
        let (output, sent) = github.exchange(
            "closeout-phase-child",
            &git,
            vec![Step {
                method: "POST",
                suffix: "closeout",
                status: 200,
                value: json!({"event_id":AUTH}),
            }],
        );
        successful(&output);
        assert_eq!(sent[0]["workflow_digest"], PHASE_CHILD_DIGEST);
        assert!(github.calls().is_empty());

        let github = Provider::new(&git, false);
        let mut scoped = changed_head_context("integrator", &git);
        scoped.value["workflow_digest"] = json!(PHASE_CHILD_DIGEST);
        let (output, sent) = github.exchange("inspect", &git, vec![scoped]);
        successful(&output);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["workflow_digest"], PHASE_CHILD_DIGEST);
        assert_eq!(report["status"], "open_unchanged");
        assert!(sent.is_empty());
    }

    #[test]
    fn changed_head_closeout_signs_the_explicit_digest() {
        let git = squash_fixture();
        let github = Provider::new(&git, false);
        let (output, sent) = github.exchange(
            "closeout-changed-head",
            &git,
            vec![Step {
                method: "POST",
                suffix: "closeout",
                status: 200,
                value: json!({"event_id":AUTH}),
            }],
        );
        successful(&output);
        assert_eq!(sent[0]["workflow_digest"], CHANGED_HEAD_DIGEST);
        assert!(github.calls().is_empty());
    }

    #[test]
    fn single_parent_cli_authorizes_and_records_the_exact_reviewed_tree() {
        for digest in [
            SINGLE_PARENT_DIGEST,
            CLOSEOUT_DIGEST,
            CHANGED_HEAD_DIGEST,
            PHASE_CHILD_DIGEST,
        ] {
            check_single_parent_cli(digest);
        }
    }

    fn check_single_parent_cli(digest: &str) {
        let git = squash_fixture();
        let context = |kind| {
            let mut step = single_parent_context(kind, &git);
            step.value["workflow_digest"] = json!(digest);
            step
        };
        let github = Provider::new(&git, false);
        let (output, sent) = github.exchange(
            "authorize",
            &git,
            vec![
                miss("maintainer"),
                context("maintainer"),
                Step {
                    method: "POST",
                    suffix: "integration-authorizations",
                    status: 200,
                    value: json!({"event_id":AUTH}),
                },
            ],
        );
        successful(&output);
        assert_eq!(sent[0]["workflow_digest"], digest);
        assert_eq!(sent[0]["pull_request"]["head"], git.head);
        assert_eq!(sent[0]["pull_request"]["base"], git.base);

        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange(
            "record",
            &git,
            vec![
                miss("integrator"),
                context("integrator"),
                Step {
                    method: "POST",
                    suffix: "integrations",
                    status: 200,
                    value: json!({"event_id":AUTH}),
                },
            ],
        );
        successful(&output);
        assert_eq!(
            sent,
            [json!({
                "workflow_digest":digest,"expected_revision":9,"grant_id":"role-grant","idempotency_key":"operation",
                "authorization_event_id":AUTH,"lease_generation":3,
                "proof":{"pull_request_id":PR_ID.to_string(),"pull_request_number":"42",
                    "base_repository_id":REPO_ID.to_string(),"head_repository_id":REPO_ID.to_string(),"target_ref":REF,
                    "head":git.head,"merge_commit":git.merge,"first_parent":git.base,"merge_parent_count":1,
                    "merge_tree":git.tree,"reviewed_head_tree":git.tree,"target_tip":git.tip,"target_contains_merge":true,
                    "reported_merged_at":MERGED_SECOND,"verification":SINGLE_PARENT_VERIFICATION}
            })]
        );

        let mut receipt = sent[0].clone();
        receipt["event_id"] = json!(AUTH);
        receipt["attempt"] = json!(2);
        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange(
            "record",
            &git,
            vec![Step {
                status: 200,
                value: receipt.clone(),
                ..miss("integrator")
            }],
        );
        successful(&output);
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            receipt
        );
        assert!(sent.is_empty() && github.calls().is_empty());

        for (field, value) in [
            ("pull_request_number", json!("43")),
            ("verification", json!("githubMergeCommitAttestation")),
            ("merge_parent_count", json!(2)),
            ("second_parent", json!(git.head)),
        ] {
            let mut wrong = receipt.clone();
            wrong["proof"][field] = value;
            let github = Provider::new(&git, true);
            let (output, sent) = github.exchange(
                "record",
                &git,
                vec![Step {
                    status: 200,
                    value: wrong,
                    ..miss("integrator")
                }],
            );
            assert!(
                !output.status.success() && sent.is_empty() && github.calls().is_empty(),
                "{field}"
            );
        }
    }

    #[test]
    fn single_parent_cli_refuses_inexact_git_objects_before_posting() {
        for (scenario, expected) in [
            ("classic", "exactly one parent"),
            (
                "fast-forward",
                "must differ from the reviewed base and head",
            ),
            ("wrong-parent", "parent does not match the reviewed base"),
            ("wrong-tree", "tree does not match"),
            ("missing", "local Git"),
            ("unreachable", "does not contain the exact merge commit"),
        ] {
            let mut git = squash_fixture();
            let repo = git.root.path();
            match scenario {
                "classic" => {
                    git.merge = run_git(
                        repo,
                        &[
                            "commit-tree",
                            &git.tree,
                            "-p",
                            &git.base,
                            "-p",
                            &git.head,
                            "-m",
                            "classic merge",
                        ],
                    );
                    git.tip = git.merge.clone();
                }
                "fast-forward" => {
                    git.merge = git.head.clone();
                    git.tip = git.head.clone();
                }
                "wrong-parent" => {
                    let other =
                        run_git(repo, &["commit-tree", &git.tree, "-m", "different parent"]);
                    git.merge = run_git(
                        repo,
                        &[
                            "commit-tree",
                            &git.tree,
                            "-p",
                            &other,
                            "-m",
                            "wrong parent result",
                        ],
                    );
                    git.tip = git.merge.clone();
                }
                "wrong-tree" => {
                    let base_tree =
                        run_git(repo, &["rev-parse", &format!("{}^{{tree}}", git.base)]);
                    git.merge = run_git(
                        repo,
                        &[
                            "commit-tree",
                            &base_tree,
                            "-p",
                            &git.base,
                            "-m",
                            "wrong tree result",
                        ],
                    );
                    git.tip = git.merge.clone();
                }
                "missing" => git.merge = "f".repeat(40),
                "unreachable" => git.tip = git.head.clone(),
                _ => unreachable!(),
            }
            let github = Provider::new(&git, true);
            let (output, sent) = github.exchange(
                "record",
                &git,
                vec![
                    miss("integrator"),
                    single_parent_context("integrator", &git),
                ],
            );
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && sent.is_empty(),
                "{scenario}: {error}"
            );
            assert!(error.contains(expected), "{scenario}: {error}");
        }
    }

    #[test]
    fn single_parent_cli_refuses_changed_provider_metadata_and_late_consent() {
        let git = squash_fixture();
        for (scenario, expected) in [
            ("head", "merged with the reviewed head"),
            ("target", "pinned repository, ref or number"),
            ("repository", "repository identity changed"),
            ("late-consent", "strictly after the authorization"),
        ] {
            let github = Provider::new(&git, true);
            let mut context = single_parent_context("integrator", &git);
            if scenario == "repository" {
                github.write(
                    "repo-after.json",
                    &json!({"id":REPO_ID+1,"full_name":"Example/Project"}),
                );
            } else if scenario == "late-consent" {
                context.value["authorization"]["recorded_at"] = json!(MERGED_SECOND * 1_000_000);
            } else {
                let mut pull: Value =
                    serde_json::from_slice(&fs::read(github.0.path().join("pr.json")).unwrap())
                        .unwrap();
                match scenario {
                    "head" => pull["head"]["sha"] = json!(git.base),
                    "target" => pull["base"]["ref"] = json!("other-target"),
                    _ => unreachable!(),
                }
                github.write("pr.json", &pull);
            }
            let (output, sent) = github.exchange("record", &git, vec![miss("integrator"), context]);
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && sent.is_empty(),
                "{scenario}: {error}"
            );
            assert!(error.contains(expected), "{scenario}: {error}");
        }
    }

    #[test]
    fn receipt_recovery_never_observes_mutable_provider_state_on_a_hit_or_denial() {
        let git = GitFixture::new();
        let github = Provider::new(&git, true);
        let receipt = json!({
            "workflow_digest":DIGEST,"attempt":2,"grant_id":"role-grant","idempotency_key":"operation",
            "lease_generation":3,"authorization_event_id":AUTH,
            "proof":{"pull_request_number":"42"},"event_id":AUTH
        });
        let mut wrong = receipt.clone();
        wrong["proof"]["pull_request_number"] = json!("43");
        for (status, value, should_succeed) in [
            (200, receipt.clone(), true),
            (200, wrong, false),
            (404, json!({"error":"not found"}), false),
            (403, json!({"error":"permission denied"}), false),
        ] {
            let (output, sent) = github.exchange(
                "record",
                &git,
                vec![Step {
                    status,
                    value,
                    ..miss("integrator")
                }],
            );
            assert_eq!(
                output.status.success(),
                should_succeed,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if should_succeed {
                assert_eq!(
                    serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                    receipt
                );
            }
            assert!(sent.is_empty());
            assert!(github.calls().is_empty());
        }
        let authorizing = json!({
            "workflow_digest":DIGEST,"attempt":2,"grant_id":"role-grant","idempotency_key":"operation",
            "pull_request":{"number":"42"},"event_id":AUTH
        });
        let (output, sent) = github.exchange(
            "authorize",
            &git,
            vec![Step {
                status: 200,
                value: authorizing.clone(),
                ..miss("maintainer")
            }],
        );
        successful(&output);
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            authorizing
        );
        assert!(sent.is_empty() && github.calls().is_empty());
    }

    #[test]
    fn revalidation_refuses_repository_identity_changes() {
        let git = GitFixture::new();
        let github = Provider::new(&git, true);
        github.write(
            "repo-after.json",
            &json!({"id":REPO_ID+1,"full_name":"Example/Project"}),
        );
        let (output, sent) = github.exchange(
            "record",
            &git,
            vec![miss("integrator"), context("integrator", &git)],
        );
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("repository identity changed"));
        assert!(sent.is_empty());
    }

    #[test]
    fn integration_refuses_grafts_alternates_and_promisor_packs() {
        for (marker, message) in [
            (".git/info/grafts", "info/grafts"),
            (".git/objects/info/alternates", "objects/info/alternates"),
            (".git/objects/pack/fixture.promisor", "promisor pack"),
        ] {
            let git = GitFixture::new();
            let path = git.root.path().join(marker);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
            let github = Provider::new(&git, true);
            let (output, sent) = github.exchange(
                "record",
                &git,
                vec![miss("integrator"), context("integrator", &git)],
            );
            assert!(!output.status.success(), "{marker}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(message), "{marker}: {stderr}");
            assert!(sent.is_empty());
        }
    }

    #[test]
    fn integration_refuses_nonancestor_reviewed_base_even_with_exact_merge_parents() {
        let mut git = GitFixture::new();
        git.head = run_git(
            git.root.path(),
            &["commit-tree", &git.tree, "-m", "unrelated head"],
        );
        git.merge = run_git(
            git.root.path(),
            &[
                "commit-tree",
                &git.tree,
                "-p",
                &git.base,
                "-p",
                &git.head,
                "-m",
                "merge",
            ],
        );
        git.tip = git.merge.clone();
        let github = Provider::new(&git, true);
        let (output, sent) = github.exchange(
            "record",
            &git,
            vec![miss("integrator"), context("integrator", &git)],
        );
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("base must be an ancestor"), "{stderr}");
        assert!(sent.is_empty());
    }

    #[test]
    fn integration_rejects_inexact_provider_proof_before_signing() {
        let git = GitFixture::new();
        for (name, message) in [
            ("fork", "does not match the pinned repository"),
            (
                "unmerged",
                "did not report the authorized pull request merged",
            ),
            ("fraction", "exact UTC second"),
            ("same-second", "strictly after the authorization"),
            ("wrong-ref", "does not match the pinned branch"),
            ("wrong-tip", "does not contain the exact merge commit"),
            ("squash", "exactly two parents"),
        ] {
            let github = Provider::new(&git, true);
            if matches!(name, "wrong-ref" | "wrong-tip") {
                let mut reference: Value =
                    serde_json::from_slice(&fs::read(github.0.path().join("ref.json")).unwrap())
                        .unwrap();
                if name == "wrong-ref" {
                    reference["url"] = json!(
                        "https://wrong.example/repos/Example/Project/git/refs/heads/topic/final"
                    );
                } else {
                    reference["object"]["sha"] = json!(git.base);
                }
                github.write("ref.json", &reference);
            } else {
                let mut pull: Value =
                    serde_json::from_slice(&fs::read(github.0.path().join("pr.json")).unwrap())
                        .unwrap();
                match name {
                    "fork" => pull["head"]["repo"]["id"] = json!(REPO_ID + 1),
                    "unmerged" => pull["merged"] = json!(false),
                    "fraction" => pull["merged_at"] = json!("2026-01-01T00:00:01.500Z"),
                    "same-second" => pull["merged_at"] = json!("2026-01-01T00:00:00Z"),
                    "squash" => pull["merge_commit_sha"] = json!(git.head),
                    _ => unreachable!(),
                }
                github.write("pr.json", &pull);
            }
            let (output, sent) = github.exchange(
                "record",
                &git,
                vec![miss("integrator"), context("integrator", &git)],
            );
            assert!(!output.status.success(), "{name}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(message), "{name}: {error}");
            assert!(sent.is_empty(), "{name}");
        }
    }
}
