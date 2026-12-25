//! TDD tests for real `tix_release_prepare.py` parity (notes, tree, preview, prepare, admit, supersede, report).

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    CiOpsError, CiResult,
    event::TixCiClient,
    process::{canonical_json_sha256, hmac_sha256_hex},
    release,
    release_prepare::{
        PrepareGithubApi, admit_preview, compute_notes, compute_tree_sha, prepare_release,
        report_preview, supersede_preview, validate_prepare_request, validate_preview_offline,
        verify_local_repo_objects,
    },
};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn make_repo(root: &Path) -> (PathBuf, String, String, String) {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("README.md"), "init\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "chore: init"]);
    let prior = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["tag", "v1.0.0", &prior]);
    fs::write(repo.join("feature.txt"), "hello\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "feat(cli): add release"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let base_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]);
    (repo, prior, base, base_tree)
}

#[derive(Default)]
struct MockPrepareGh {
    repo_id: i64,
    repo: String,
    main_sha: String,
    releases: Vec<Value>,
    commits: BTreeMap<String, Value>,
    refs: BTreeMap<String, String>,
    pulls: Vec<Value>,
    check_runs: Vec<Value>,
    posts: Vec<(String, Value)>,
}

impl PrepareGithubApi for MockPrepareGh {
    fn call(
        &mut self,
        path: &str,
        body: Option<&Value>,
        method: &str,
        allow_404: bool,
        _allow_422: bool,
    ) -> CiResult<Option<Value>> {
        validate_prepare_request(method, path, body)?;
        if method == "GET" {
            if path.is_empty() {
                return Ok(Some(json!({ "id": self.repo_id, "full_name": self.repo })));
            }
            if path == "git/ref/heads/main" {
                return Ok(Some(
                    json!({ "object": { "type": "commit", "sha": self.main_sha } }),
                ));
            }
            if path.starts_with("releases?") {
                return Ok(Some(Value::Array(self.releases.clone())));
            }
            if let Some(tag) = path.strip_prefix("git/ref/tags/") {
                if let Some(sha) = self.refs.get(&format!("refs/tags/{tag}")) {
                    return Ok(Some(json!({ "object": { "type": "commit", "sha": sha } })));
                }
                return if allow_404 {
                    Ok(None)
                } else {
                    Err(CiOpsError::new("not_found", path))
                };
            }
            if let Some(branch) = path.strip_prefix("git/ref/heads/") {
                if let Some(sha) = self.refs.get(&format!("refs/heads/{branch}")) {
                    return Ok(Some(json!({ "object": { "type": "commit", "sha": sha } })));
                }
                return if allow_404 {
                    Ok(None)
                } else {
                    Err(CiOpsError::new("not_found", path))
                };
            }
            if let Some(sha) = path.strip_prefix("git/commits/") {
                if let Some(c) = self.commits.get(sha) {
                    return Ok(Some(c.clone()));
                }
                return if allow_404 {
                    Ok(None)
                } else {
                    Err(CiOpsError::new("not_found", path))
                };
            }
            if path.starts_with("pulls?") {
                return Ok(Some(Value::Array(self.pulls.clone())));
            }
            if let Some(rest) = path.strip_prefix("pulls/") {
                if rest.contains("/files") {
                    return Ok(Some(json!([{ "filename": "releases/v1.1.0.md" }])));
                }
                let num: i64 = rest.parse().unwrap();
                let pr = self
                    .pulls
                    .iter()
                    .find(|p| p["number"].as_i64() == Some(num))
                    .cloned();
                return Ok(pr);
            }
            if path.contains("/check-runs?") {
                return Ok(Some(json!({
                    "total_count": self.check_runs.len(),
                    "check_runs": self.check_runs,
                })));
            }
            return Err(CiOpsError::new(
                "not_found",
                format!("unexpected GET {path}"),
            ));
        }

        let b = body.unwrap().clone();
        self.posts.push((path.to_owned(), b.clone()));
        if path == "git/blobs" {
            return Ok(Some(json!({ "sha": "1".repeat(40) })));
        }
        if path == "git/trees" {
            // Mirror expected tree SHA injected by test via commits map key sentinel or b["tree_override"].
            let tree_sha = self
                .commits
                .get("__next_tree__")
                .and_then(|v| v.as_str())
                .unwrap_or("2".repeat(40).as_str())
                .to_owned();
            return Ok(Some(json!({ "sha": tree_sha })));
        }
        if path == "git/commits" {
            let sha = "3".repeat(40);
            self.commits.insert(
                sha.clone(),
                json!({
                    "sha": sha,
                    "tree": { "sha": b["tree"] },
                    "parents": [{ "sha": b["parents"][0] }],
                    "message": b["message"],
                }),
            );
            return Ok(Some(json!({ "sha": sha })));
        }
        if path == "git/refs" {
            let ref_name = b["ref"].as_str().unwrap().to_owned();
            let sha = b["sha"].as_str().unwrap().to_owned();
            self.refs.insert(ref_name, sha);
            return Ok(Some(json!({ "ref": b["ref"] })));
        }
        if path == "pulls" {
            let pr = json!({
                "number": 42,
                "html_url": "https://github.com/org/repo/pull/42",
                "base": { "sha": self.main_sha },
                "head": { "sha": "3".repeat(40) },
                "labels": [],
            });
            self.pulls.push(pr.clone());
            return Ok(Some(pr));
        }
        if path.ends_with("/labels") {
            let labels = json!([{ "name": "phase-release" }]);
            return Ok(Some(labels));
        }
        if path == "check-runs" {
            let mut row = b;
            row["app"] = json!({ "id": 77 });
            row["id"] = json!(900);
            self.check_runs.push(row.clone());
            return Ok(Some(row));
        }
        Err(CiOpsError::new(
            "refused",
            format!("unexpected POST {path}"),
        ))
    }
}

struct MockTix {
    expected_req: Value,
    state: String,
    superseded_at: Option<i64>,
}

impl TixCiClient for MockTix {
    fn request_ci(&mut self, args: &[String]) -> CiResult<Value> {
        match args[0].as_str() {
            "request" => Ok(self.expected_req.clone()),
            "inspect" => {
                let op = format!("{}.0", self.expected_req["request_id"].as_str().unwrap());
                let run_id = if self.state == "superseded" {
                    json!(tixology_ci_ops::process::sha256_hex(
                        format!("ci-run:\"{op}\":1").as_bytes()
                    ))
                } else {
                    Value::Null
                };
                let mut dispatch = json!({
                    "state": self.state,
                    "checks": [{
                        "operation_id": op,
                        "check_id": "preview",
                        "required": 1,
                        "retry_authorized": 0,
                        "state": if self.state == "superseded" { "cancelled" } else { "queued" },
                        "attempt": if self.state == "superseded" { json!(1) } else { Value::Null },
                        "run_id": run_id,
                    }],
                });
                if let Some(ts) = self.superseded_at {
                    dispatch["superseded_at"] = json!(ts);
                }
                Ok(json!({ "request": self.expected_req, "dispatch": dispatch }))
            }
            "supersede" => {
                self.state = "superseded".into();
                self.superseded_at = Some(1_700_000_050);
                Ok(json!({ "superseded_at": 1_700_000_050 }))
            }
            _ => Err(CiOpsError::new("refused", "bad tix op")),
        }
    }
}

#[test]
fn prepare_self_check_executes_fixture_bundle_instead_of_echo_stub() {
    let prep = release::prepare_self_check("prepare", false).expect("prepare self-check");
    assert_eq!(prep["mode"], json!("prepare"));
    assert_eq!(prep["tag"], json!("v1.36.0"));
    assert_eq!(
        prep["notes_sha256"],
        json!("9862791869fb3d0dd167d7c9e3c4b6845921d85da59e3a1a4b1950e1471de65d")
    );

    let prev = release::prepare_self_check("preview", true).expect("preview self-check");
    assert_eq!(prev["mode"], json!("preview"));
    assert_eq!(prev["tag"], json!("v1.36.0"));
    assert_eq!(prev["number"], json!(353));

    // Wrong label must fail closed in preview mode.
    assert!(release::prepare_self_check("preview", false).is_err());
}

#[test]
fn compute_notes_tree_sha_and_validate_preview_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _prior, base, _base_tree) = make_repo(tmp.path());
    let releases = vec![json!({ "tag_name": "v1.0.0", "draft": false, "prerelease": false })];
    let info = compute_notes("org/repo", &base, &releases, &repo, true).unwrap();
    assert_eq!(info["tag"], json!("v1.1.0"));
    assert_eq!(info["previous"], json!("v1.0.0"));
    assert_eq!(info["notes_path"], json!("releases/v1.1.0.md"));

    // Virtual tree computation must not mutate repo_dir's git object store.
    let (blob_sha, tree_sha) = compute_tree_sha(
        &repo,
        &base,
        info["notes_path"].as_str().unwrap(),
        info["notes"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(blob_sha.len(), 40);
    assert_eq!(tree_sha.len(), 40);
    let check_obj = Command::new("git")
        .args(["-C", repo.to_str().unwrap(), "cat-file", "-e", &blob_sha])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(
        !check_obj.success(),
        "compute_tree_sha must not write into repo_dir"
    );

    // Create a release branch commit matching the generated notes.
    git(&repo, &["checkout", "-qb", "release/v1.1.0"]);
    fs::create_dir_all(repo.join("releases")).unwrap();
    fs::write(
        repo.join("releases/v1.1.0.md"),
        info["notes"].as_str().unwrap(),
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(
        &repo,
        &["commit", "-qm", "chore(release): complete phase v1.1.0"],
    );
    let tip = git(&repo, &["rev-parse", "HEAD"]);

    let pull = json!({
        "number": 7,
        "state": "open",
        "head": { "sha": tip, "ref": "release/v1.1.0", "repo": { "id": 99, "full_name": "org/repo" } },
        "base": { "sha": base, "ref": "main", "repo": { "id": 99, "full_name": "org/repo" } },
        "labels": [{ "name": "phase-release" }],
    });
    let ok = validate_preview_offline(
        "org/repo",
        &base,
        &tip,
        &pull,
        &releases,
        &repo,
        Some(&base),
        None,
    )
    .unwrap();
    assert_eq!(ok["tag"], json!("v1.1.0"));
    assert_eq!(ok["number"], json!(7));

    // Stale live main refused.
    assert!(
        validate_preview_offline(
            "org/repo",
            &base,
            &tip,
            &pull,
            &releases,
            &repo,
            Some(&"d".repeat(40)),
            None
        )
        .is_err()
    );

    // Missing tag in local repo -> local_repo_incomplete.
    let err = verify_local_repo_objects(
        &repo,
        &base,
        &tip,
        &[json!({ "tag_name": "v9.9.9", "draft": false, "prerelease": false })],
    )
    .unwrap_err();
    assert_eq!(err.code, "local_repo_incomplete");
}

#[test]
fn prepare_release_post_allowlist_and_preview_lifecycle() {
    assert!(validate_prepare_request("POST", "releases", Some(&json!({}))).is_err());
    assert!(
        validate_prepare_request(
            "POST",
            "git/refs",
            Some(&json!({ "ref": "refs/tags/v1.1.0" }))
        )
        .is_err()
    );
    assert!(
        validate_prepare_request(
            "POST",
            "git/refs",
            Some(&json!({ "ref": "refs/heads/release/v1.1.0" }))
        )
        .is_ok()
    );

    let tmp = tempfile::tempdir().unwrap();
    let (repo, _prior, base, _base_tree) = make_repo(tmp.path());
    let releases = vec![json!({ "tag_name": "v1.0.0", "draft": false, "prerelease": false })];
    let info = compute_notes("org/repo", &base, &releases, &repo, true).unwrap();
    let (_blob, expected_tree) = compute_tree_sha(
        &repo,
        &base,
        info["notes_path"].as_str().unwrap(),
        info["notes"].as_str().unwrap().as_bytes(),
    )
    .unwrap();

    let state = tmp.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let mut gh = MockPrepareGh {
        repo_id: 99,
        repo: "org/repo".into(),
        main_sha: base.clone(),
        releases: releases.clone(),
        ..Default::default()
    };
    gh.commits
        .insert("__next_tree__".into(), Value::String(expected_tree.clone()));
    let pin = json!({
        "repository": "org/repo",
        "repository_id": 99,
        "base": base,
        "ref": "refs/heads/main",
        "expires_at": 1_800_000_000,
        "create_pr": true,
    });
    let res = prepare_release(&pin, &repo, &mut gh, &state, 1_700_000_000).unwrap();
    assert_eq!(res["tag"], json!("v1.1.0"));
    assert_eq!(res["tree"], json!(expected_tree));
    assert_eq!(res["pull_number"], json!(42));

    // Re-run reuses the existing matching branch and open PR without duplicate POSTs.
    let posts_before = gh.posts.len();
    let res2 = prepare_release(&pin, &repo, &mut gh, &state, 1_700_000_000).unwrap();
    assert_eq!(res2["commit"], res["commit"]);
    assert_eq!(gh.posts.len(), posts_before + 1); // only label POST because mock pull had empty labels

    // Preview admit + supersede + report_preview.
    git(&repo, &["checkout", "-qb", "release/v1.1.0"]);
    fs::create_dir_all(repo.join("releases")).unwrap();
    fs::write(
        repo.join("releases/v1.1.0.md"),
        info["notes"].as_str().unwrap(),
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(
        &repo,
        &["commit", "-qm", "chore(release): complete phase v1.1.0"],
    );
    let tip = git(&repo, &["rev-parse", "HEAD"]);
    let tip_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]);

    let plan = json!({
        "repository": "org/repo",
        "head": tip,
        "tree": tip_tree,
        "checks": [{
            "check_id": "preview",
            "kind": "command",
            "argv": ["tix", "ci", "release", "prepare-self-check", "--mode", "preview", "--phase-release-label", "true"],
        }],
        "execution": { "approval": "ok" },
        "execution_sha256": "a".repeat(64),
        "policy_sha256": "b".repeat(64),
    });
    let prev_pin = json!({
        "project": "proj",
        "ticket": "preview-7",
        "revision": 1,
        "plan_sha256": canonical_json_sha256(&plan).unwrap(),
        "repository_id": 99,
        "pr": 7,
        "base": base,
        "has_phase_release_label": true,
        "expires_at": 1_800_000_000,
    });
    let mut frozen = json!({
        "project": "proj",
        "ticket": "preview-7",
        "revision": 1,
        "plan_sha256": prev_pin["plan_sha256"],
        "repository": "org/repo",
        "tree": tip_tree,
        "head": tip,
        "checks": plan["checks"],
        "policy_sha256": plan["policy_sha256"],
        "state": "ready_for_ci",
        "version": 1,
    });
    let req_id = canonical_json_sha256(&frozen).unwrap();
    frozen["request_id"] = Value::String(req_id.clone());

    let pr_obj = json!({
        "number": 7,
        "state": "open",
        "head": { "sha": tip, "ref": "release/v1.1.0", "repo": { "id": 99, "full_name": "org/repo" } },
        "base": { "sha": base, "ref": "main", "repo": { "id": 99, "full_name": "org/repo" } },
        "labels": [{ "name": "phase-release" }],
    });
    gh.pulls = vec![pr_obj.clone()];
    gh.commits.insert(
        tip.clone(),
        json!({ "sha": tip, "tree": { "sha": tip_tree } }),
    );

    let secret = b"0123456789abcdef0123456789abcdef";
    let event = json!({
        "action": "opened",
        "number": 7,
        "repository": { "id": 99, "full_name": "org/repo" },
        "pull_request": pr_obj,
    });
    let raw = serde_json::to_vec(&event).unwrap();
    let sig = format!("sha256={}", hmac_sha256_hex(secret, &raw));
    let mut tix = MockTix {
        expected_req: frozen.clone(),
        state: "waiting_for_listener".into(),
        superseded_at: None,
    };
    let admitted = admit_preview(
        &prev_pin,
        &plan,
        secret,
        &sig,
        &raw,
        &mut gh,
        &mut tix,
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(admitted["request_id"], json!(req_id));

    // Report preview posts neutral check-run.
    let report_pin = json!({
        "repository": "org/repo",
        "repository_id": 99,
        "app": 77,
        "pr": 7,
        "base": base,
        "head": tip,
        "tree": tip_tree,
        "project": "proj",
        "ticket": "preview-7",
        "revision": 1,
        "request_id": req_id,
        "run_id": "run-1",
        "check_id": "preview",
    });
    let check_id = report_preview(
        &report_pin,
        &mut || Ok("passed".into()),
        &mut gh,
        &state,
        &repo,
    )
    .unwrap();
    assert_eq!(check_id, 900);
    assert_eq!(gh.check_runs[0]["conclusion"], json!("neutral"));
    assert_eq!(
        gh.check_runs[0]["output"]["title"],
        json!("Shadow preview passed")
    );

    // Label removal makes preview stale -> supersede_preview succeeds.
    gh.pulls[0]["labels"] = json!([]);
    let cancelled =
        supersede_preview(&prev_pin, &plan, &req_id, &mut gh, &mut tix, 1_700_000_000).unwrap();
    assert_eq!(cancelled.len(), 1);
}

#[test]
fn supersede_preview_rejects_empty_checks_dispatch() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _prior, base, _base_tree) = make_repo(tmp.path());
    git(&repo, &["checkout", "-qb", "release/v1.1.0"]);
    fs::create_dir_all(repo.join("releases")).unwrap();
    fs::write(repo.join("releases/v1.1.0.md"), "# v1.1.0\n\nNotes.\n").unwrap();
    git(&repo, &["add", "."]);
    git(
        &repo,
        &["commit", "-qm", "chore(release): complete phase v1.1.0"],
    );
    let tip = git(&repo, &["rev-parse", "HEAD"]);
    let tip_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]);

    let plan = json!({
        "repository": "org/repo",
        "head": tip,
        "tree": tip_tree,
        "checks": [{
            "check_id": "preview",
            "kind": "command",
            "argv": ["tix", "ci", "release", "prepare-self-check", "--mode", "preview", "--phase-release-label", "true"],
        }],
        "execution": { "approval": "ok" },
        "execution_sha256": "a".repeat(64),
        "policy_sha256": "b".repeat(64),
    });
    let prev_pin = json!({
        "project": "proj",
        "ticket": "preview-7",
        "revision": 1,
        "plan_sha256": canonical_json_sha256(&plan).unwrap(),
        "repository_id": 99,
        "pr": 7,
        "base": base,
        "has_phase_release_label": true,
        "expires_at": 1_800_000_000,
    });
    let mut frozen = json!({
        "project": "proj",
        "ticket": "preview-7",
        "revision": 1,
        "plan_sha256": prev_pin["plan_sha256"],
        "repository": "org/repo",
        "tree": tip_tree,
        "head": tip,
        "checks": plan["checks"],
        "policy_sha256": plan["policy_sha256"],
        "state": "ready_for_ci",
        "version": 1,
    });
    let req_id = canonical_json_sha256(&frozen).unwrap();
    frozen["request_id"] = json!(req_id);

    let mut gh = MockPrepareGh {
        repo_id: 99,
        repo: "org/repo".into(),
        main_sha: base.clone(),
        ..Default::default()
    };
    gh.pulls.push(json!({
        "state": "open",
        "number": 7,
        "head": { "sha": tip, "ref": "release/v1.1.0", "repo": { "id": 99, "full_name": "org/repo" } },
        "base": { "sha": base, "ref": "main", "repo": { "id": 99, "full_name": "org/repo" } },
        "labels": [],
    }));

    struct EmptyChecksTix(Value);
    impl TixCiClient for EmptyChecksTix {
        fn request_ci(&mut self, args: &[String]) -> CiResult<Value> {
            assert_eq!(args[0], "inspect");
            Ok(json!({
                "request": self.0,
                "dispatch": {
                    "state": "superseded",
                    "superseded_at": 1_700_000_010,
                    "checks": [],
                }
            }))
        }
    }

    let mut tix = EmptyChecksTix(frozen.clone());
    let err = supersede_preview(&prev_pin, &plan, &req_id, &mut gh, &mut tix, 1_700_000_000)
        .expect_err("superseded dispatch with empty checks must be refused");
    assert_eq!(err.code, "refused");
    assert!(
        err.message.contains("check count mismatch"),
        "expected event::inspect_dispatch error, got: {}",
        err.message
    );

    // Mid-operation expiry recheck via clock callback: starts valid, expires before supersede call.
    let calls = std::cell::Cell::new(0);
    let clock = || {
        let n = calls.get();
        calls.set(n + 1);
        if n == 0 { 1_700_000_000 } else { 1_800_000_000 }
    };
    let op = format!("{req_id}.0");
    let mut waiting_tix = MockTix {
        expected_req: frozen,
        state: "waiting_for_listener".into(),
        superseded_at: None,
    };
    let _ = op;
    let err = tixology_ci_ops::release_prepare::supersede_preview_with_clock(
        &prev_pin,
        &plan,
        &req_id,
        &mut gh,
        &mut waiting_tix,
        &clock,
    )
    .expect_err("mid-operation expiry must be caught by clock callback");
    assert_eq!(err.code, "refused");
    assert!(
        err.message.contains("expiry"),
        "expected expiry error, got: {}",
        err.message
    );
}
