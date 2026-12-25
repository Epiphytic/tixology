//! Full 8-scenario SDK conformance suite plus real fake-CLI / stubbed API tests
//! for all three bridge plugins (`github-events`, `beads-sync`, `queue-watcher`).

use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    BeadsSyncBridge, GithubEventsBridge, QueueWatcherBridge,
    bridges::{
        beads_sync::{self, BeadsSyncConfig},
        queue_watcher::{self, Rules},
    },
    event::{self, GithubApi, TixCiClient},
    process::{canonical_json_sha256, hmac_sha256_hex, sha256_hex},
    register_all_bridge_plugins,
};
use tixology_plugin_sdk::{
    BridgeConformanceFixture, BridgeEnvelope, BridgePlugin, BridgeStatus, PluginConfig,
    PluginErrorKind, PluginPlatform, PluginRegistry, PreflightContext, TixPlugin,
    assert_conformance_passed, run_bridge_conformance,
};

fn make_fixture(
    plugin: &impl TixPlugin,
    secret_key: &str,
    secret_ref: &str,
) -> BridgeConformanceFixture {
    let manifest = plugin.manifest();
    let mut secret_refs = BTreeMap::new();
    secret_refs.insert(secret_key.to_owned(), secret_ref.to_owned());
    let valid_config = PluginConfig {
        plugin_id: manifest.id.clone(),
        revision: 7,
        values: serde_json::Map::new(),
        secret_refs,
        granted_permissions: manifest.permissions.clone(),
    };
    let mut available_secrets = BTreeSet::new();
    available_secrets.insert(secret_ref.to_owned());
    let preflight_context = PreflightContext {
        plugin_id: manifest.id.clone(),
        platform: PluginPlatform::Linux,
        expected_revision: 7,
        available_secrets,
        granted_permissions: manifest.permissions.clone(),
        config: valid_config.clone(),
    };
    let envelope = BridgeEnvelope {
        delivery_id: format!("deliv-{}-001", manifest.id),
        revision: 7,
        source: manifest.id.clone(),
        event_type: "delivery".to_owned(),
        sequence: 1,
        payload_digest: sha256_hex(b"{}"),
        payload: json!({}),
    };
    BridgeConformanceFixture {
        valid_config,
        preflight_context,
        envelope,
        secret_canary: "SUPER_SECRET_CANARY_TOKEN_98765".to_owned(),
    }
}

#[test]
fn all_three_bridge_plugins_pass_8_scenario_sdk_conformance() {
    let mut registry = PluginRegistry::new();
    register_all_bridge_plugins(&mut registry).expect("register all bridge plugins");
    assert_eq!(registry.len(), 3);

    let mut gh = GithubEventsBridge::new().expect("github-events");
    let gh_fix = make_fixture(
        &gh,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
    );
    let gh_rep = run_bridge_conformance(&mut gh, &gh_fix);
    assert_eq!(gh_rep.results.len(), 8);
    assert_conformance_passed(&gh_rep).expect("github-events conformance");

    let mut beads = BeadsSyncBridge::new().expect("beads-sync");
    let beads_fix = make_fixture(&beads, "signer_ref", "secret://bridges/beads-sync/signer");
    let beads_rep = run_bridge_conformance(&mut beads, &beads_fix);
    assert_eq!(beads_rep.results.len(), 8);
    assert_conformance_passed(&beads_rep).expect("beads-sync conformance");

    let mut qw = QueueWatcherBridge::new().expect("queue-watcher");
    let qw_fix = make_fixture(&qw, "signer_ref", "secret://bridges/queue-watcher/signer");
    let qw_rep = run_bridge_conformance(&mut qw, &qw_fix);
    assert_eq!(qw_rep.results.len(), 8);
    assert_conformance_passed(&qw_rep).expect("queue-watcher conformance");
}

#[test]
fn bridges_refuse_before_preflight_on_stale_revision_and_after_shutdown() {
    let mut gh = GithubEventsBridge::new().expect("github-events");
    let fix = make_fixture(
        &gh,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
    );
    let err = gh
        .ingest(&fix.envelope)
        .expect_err("must refuse before preflight");
    assert_eq!(err.kind, PluginErrorKind::Lifecycle);

    gh.preflight(&fix.preflight_context).expect("preflight");
    let mut stale = fix.envelope.clone();
    stale.revision = 6;
    let err = gh.ingest(&stale).expect_err("must refuse stale revision");
    assert_eq!(err.kind, PluginErrorKind::StaleRevision);

    let first = gh.ingest(&fix.envelope).expect("first ingest");
    assert_eq!(first.status, BridgeStatus::Accepted);
    assert_eq!(first.effects_applied, 1);

    let dup = gh.ingest(&fix.envelope).expect("dup ingest");
    assert_eq!(dup.status, BridgeStatus::DuplicateIgnored);
    assert_eq!(dup.effects_applied, 0);

    gh.shutdown().expect("shutdown");
    let err = gh
        .ingest(&fix.envelope)
        .expect_err("must refuse after shutdown");
    assert_eq!(err.kind, PluginErrorKind::Lifecycle);

    let dbg = format!("{gh:?}");
    assert!(!dbg.contains(&fix.secret_canary));
}

struct StubGithub {
    pr_state: String,
    head_sha: String,
    base_sha: String,
    tree_sha: String,
    repo_id: i64,
    repo_name: String,
    pr_num: i64,
}

impl GithubApi for StubGithub {
    fn get(&mut self, path: &str) -> tixology_ci_ops::CiResult<Value> {
        if path == "git/ref/heads/main" {
            Ok(json!({ "object": { "type": "commit", "sha": self.base_sha } }))
        } else if path == format!("git/commits/{}", self.head_sha) {
            Ok(json!({ "sha": self.head_sha, "tree": { "sha": self.tree_sha } }))
        } else if path == format!("pulls/{}", self.pr_num) {
            Ok(json!({
                "number": self.pr_num,
                "state": self.pr_state,
                "head": { "sha": self.head_sha, "repo": { "id": self.repo_id, "full_name": self.repo_name } },
                "base": { "ref": "main", "sha": self.base_sha, "repo": { "id": self.repo_id, "full_name": self.repo_name } }
            }))
        } else {
            Err(tixology_ci_ops::CiOpsError::new(
                "not_found",
                "stub github miss",
            ))
        }
    }
}

struct StubTixCi {
    frozen: Value,
    state: String,
    superseded_at: Option<i64>,
    drop_next_supersede_reply: bool,
    supersede_calls: usize,
    request_calls: usize,
}

impl StubTixCi {
    fn dispatch_view(&self) -> Value {
        let req_id = self.frozen["request_id"].as_str().unwrap();
        let mut dispatch = json!({
            "state": self.state,
            "checks": [{
                "operation_id": format!("{req_id}.0"),
                "check_id": "unit",
                "required": 1,
                "retry_authorized": 0,
                "state": if self.state == "superseded" { "cancelled" } else { "queued" },
                "attempt": if self.state == "superseded" { json!(1) } else { Value::Null },
                "run_id": if self.state == "superseded" {
                    json!(sha256_hex(format!("ci-run:\"{req_id}.0\":1").as_bytes()))
                } else {
                    Value::Null
                },
            }]
        });
        if let Some(ts) = self.superseded_at {
            dispatch["superseded_at"] = json!(ts);
        }
        json!({ "request": self.frozen, "dispatch": dispatch })
    }
}

impl TixCiClient for StubTixCi {
    fn request_ci(&mut self, args: &[String]) -> tixology_ci_ops::CiResult<Value> {
        match args[0].as_str() {
            "request" => {
                self.request_calls += 1;
                Ok(self.frozen.clone())
            }
            "inspect" => Ok(self.dispatch_view()),
            "supersede" => {
                self.supersede_calls += 1;
                self.state = "superseded".into();
                self.superseded_at = Some(1700000100);
                if self.drop_next_supersede_reply {
                    self.drop_next_supersede_reply = false;
                    return Err(tixology_ci_ops::CiOpsError::retryable(
                        "disconnected",
                        "simulated lost reply after commit",
                    ));
                }
                Ok(self.dispatch_view())
            }
            _ => Err(tixology_ci_ops::CiOpsError::new(
                "invalid_input",
                "unknown ci arg",
            )),
        }
    }
}

#[test]
fn github_events_admit_and_supersede_stale_with_lost_reply_recovery() {
    let base = "a".repeat(40);
    let head = "b".repeat(40);
    let tree = "c".repeat(40);
    let plan = json!({
        "repository": "Epiphytic/tixology",
        "head": head,
        "tree": tree,
        "checks": [{ "check_id": "unit", "kind": "command" }],
        "execution": { "approval": "op-sig-1" },
        "execution_sha256": "d".repeat(64),
        "policy_sha256": "e".repeat(64),
    });
    let plan_sha = canonical_json_sha256(&plan).unwrap();
    let pin = json!({
        "project": "tixology",
        "ticket": "task-1",
        "revision": 1,
        "plan_sha256": plan_sha,
        "repository_id": 42,
        "pr": 99,
        "base": base,
        "expires_at": 1700009999,
    });
    let frozen = event::build_snapshot(&pin, &plan).unwrap();
    let req_id = frozen["request_id"].as_str().unwrap().to_owned();
    let secret = b"0123456789abcdef0123456789abcdef";
    let body = serde_json::to_vec(&json!({
        "action": "opened",
        "number": 99,
        "repository": { "id": 42, "full_name": "Epiphytic/tixology" },
        "pull_request": {
            "number": 99,
            "state": "open",
            "head": { "sha": head, "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
            "base": { "ref": "main", "sha": base, "repo": { "id": 42, "full_name": "Epiphytic/tixology" } }
        }
    }))
    .unwrap();
    let sig = format!("sha256={}", hmac_sha256_hex(secret, &body));

    let mut gh = StubGithub {
        pr_state: "open".into(),
        head_sha: head.clone(),
        base_sha: base.clone(),
        tree_sha: tree.clone(),
        repo_id: 42,
        repo_name: "Epiphytic/tixology".into(),
        pr_num: 99,
    };
    let mut tix = StubTixCi {
        frozen: frozen.clone(),
        state: "waiting_for_listener".into(),
        superseded_at: None,
        drop_next_supersede_reply: true,
        supersede_calls: 0,
        request_calls: 0,
    };

    // Wrong signature fails closed.
    let bad = event::admit(
        &pin,
        &plan,
        secret,
        &format!("sha256={}", "0".repeat(64)),
        &body,
        &mut gh,
        &mut tix,
        1700000000,
    )
    .unwrap_err();
    assert_eq!(bad.code, "invalid_signature");

    // Valid delivery succeeds.
    let got = event::admit(
        &pin, &plan, secret, &sig, &body, &mut gh, &mut tix, 1700000000,
    )
    .expect("admit valid webhook");
    assert_eq!(got, req_id);
    assert_eq!(tix.request_calls, 1);

    // Close PR so it becomes stale, simulate lost reply on supersede, verify recovery.
    gh.pr_state = "closed".into();
    let cancelled = event::supersede_stale(&pin, &plan, &req_id, &mut gh, &mut tix, 1700000000)
        .expect("lost-reply supersession must confirm via re-inspect");
    assert_eq!(tix.supersede_calls, 1);
    assert_eq!(cancelled.len(), 1);
}

#[test]
fn beads_sync_poll_and_queue_watcher_locked_state_work_end_to_end() {
    let cfg = BeadsSyncConfig {
        origin: "https://tix.example".into(),
        project: "proj".into(),
        scope: "/task/alpha/".into(),
        tracker: "/tmp/tracker".into(),
        prefix: "tx".into(),
        import_sources: vec!["tracker".into()],
        interval_seconds: 60,
    };
    let node = json!({
        "urn:tixology:vocab:id": ["task-1"],
        "urn:tixology:vocab:path": ["/task/alpha/task-1/"],
        "urn:tixology:vocab:title": ["Alpha task"],
    });
    let (issue_id, ext_ref) = beads_sync::target(&cfg, &node).unwrap();
    let mut created = Vec::new();
    let report = beads_sync::poll_with_backends(
        &cfg,
        false,
        |args, _| {
            if args[0] == "export" {
                Ok(json!({ "@graph": [node] }))
            } else {
                Ok(json!({ "id": "task-1", "path": "/task/alpha/task-1/", "status": "completed" }))
            }
        },
        |args| {
            if args[0] == "list" {
                Ok(json!([]))
            } else {
                created.push(args.to_vec());
                Ok(json!({ "ok": true }))
            }
        },
    )
    .unwrap();
    assert_eq!(report["updated"], 1);
    assert_eq!(created.len(), 2); // create + close update
    assert!(created[0].iter().any(|a| a == &format!("--id={issue_id}")));
    assert!(
        created[0]
            .iter()
            .any(|a| a == &format!("--external-ref={}", ext_ref.as_deref().unwrap()))
    );

    // Queue watcher locked private state file.
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("watcher-state.json");
    let scope = vec!["https://tix.example".into(), "proj".into(), "npub1".into()];
    let rules = Rules {
        seconds: 1800,
        observations: 3,
        max_gap: 660,
    };
    let mut accepted = BTreeMap::new();
    accepted.insert("task-1".into(), Some(1_000_000_000i64));
    for t in [1000i64, 1600, 2200, 2800] {
        let rows = vec![json!({
            "id": "task-1",
            "eligible": true,
            "next_action": "claim",
            "blockers": [],
            "lease": null,
            "resumable": false,
            "observed_at": t,
            "work_revision": 1,
            "node_version": 2,
            "downstream_count": 3,
            "role": "builder"
        })];
        let out =
            queue_watcher::run_locked_poll(&state_path, &scope, &rows, &accepted, rules, |_| {
                Ok("Check builder capacity".into())
            })
            .unwrap();
        let alerts = out["alerts"].as_array().unwrap();
        if t == 2800 {
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0]["evidence"]["ready_span_seconds"], 1800);
        } else {
            assert!(alerts.is_empty());
        }
    }
    let meta = std::fs::metadata(Path::new(&state_path)).unwrap();
    assert_eq!(meta.permissions().mode() & 0o077, 0);
}
