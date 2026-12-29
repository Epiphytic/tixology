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
        github_events,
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
    payload: Value,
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
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let envelope = BridgeEnvelope {
        delivery_id: format!("deliv-{}-001", manifest.id),
        revision: 7,
        source: manifest.id.clone(),
        event_type: "delivery".to_owned(),
        sequence: 1,
        payload_digest: sha256_hex(&payload_bytes),
        payload,
    };
    BridgeConformanceFixture {
        valid_config,
        preflight_context,
        envelope,
        secret_canary: "SUPER_SECRET_CANARY_TOKEN_98765".to_owned(),
    }
}

const TEST_WEBHOOK_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
const TEST_CLOCK_SECS: i64 = 1_700_000_000;

fn sign_gh_payload(event: Value) -> Value {
    let raw_body = serde_json::to_string(&event).unwrap();
    let sig = format!(
        "sha256={}",
        hmac_sha256_hex(TEST_WEBHOOK_SECRET, raw_body.as_bytes())
    );
    json!({
        "raw_body": raw_body,
        "signature": sig,
    })
}

fn gh_supersede_fixture() -> (Value, Box<StubGithub>, Box<StubTixCi>) {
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
    let pin = json!({
        "project": "tixology",
        "ticket": "task-1",
        "revision": 1,
        "plan_sha256": canonical_json_sha256(&plan).unwrap(),
        "repository_id": 42,
        "pr": 7,
        "base": base,
        "expires_at": TEST_CLOCK_SECS + 3600,
    });
    let frozen = event::build_snapshot(&pin, &plan).unwrap();
    let req_id = frozen["request_id"].as_str().unwrap().to_owned();
    let payload = sign_gh_payload(json!({
        "action": "supersede_stale",
        "pin": pin,
        "plan": plan,
        "request_id": req_id,
    }));
    let gh_api = Box::new(StubGithub {
        pr_state: "closed".into(),
        head_sha: head,
        base_sha: base,
        tree_sha: tree,
        repo_id: 42,
        repo_name: "Epiphytic/tixology".into(),
        pr_num: 7,
    });
    let tix = Box::new(StubTixCi {
        frozen,
        state: "waiting_for_listener".into(),
        superseded_at: None,
        drop_next_supersede_reply: false,
        supersede_calls: 0,
        request_calls: 0,
    });
    (payload, gh_api, tix)
}

fn gh_payload() -> Value {
    gh_supersede_fixture().0
}

fn new_configured_gh_bridge() -> GithubEventsBridge {
    let (_, gh_api, tix) = gh_supersede_fixture();
    GithubEventsBridge::new()
        .expect("github-events")
        .with_webhook_secret(TEST_WEBHOOK_SECRET.to_vec())
        .with_clock(Box::new(|| TEST_CLOCK_SECS))
        .with_backends(gh_api, tix)
}

struct TestBeadsBackend {
    export: Value,
    statuses: BTreeMap<String, Value>,
    issues: BTreeMap<String, Value>,
}

impl beads_sync::BeadsBackend for TestBeadsBackend {
    fn tix(&mut self, args: &[String], _body: Option<&Value>) -> tixology_ci_ops::CiResult<Value> {
        match args.first().map(String::as_str) {
            Some("export") => Ok(self.export.clone()),
            Some("status") => {
                let task = args.get(2).map(String::as_str).unwrap_or("");
                self.statuses
                    .get(task)
                    .cloned()
                    .ok_or_else(|| tixology_ci_ops::CiOpsError::new("not_found", "task missing"))
            }
            _ => Err(tixology_ci_ops::CiOpsError::new(
                "invalid_input",
                "unsupported tix op",
            )),
        }
    }
    fn bd(&mut self, args: &[String]) -> tixology_ci_ops::CiResult<Value> {
        match args.first().map(String::as_str) {
            Some("list") | Some("show") => {
                Ok(Value::Array(self.issues.values().cloned().collect()))
            }
            Some("create") => {
                let mut id = String::new();
                let mut title = String::new();
                let mut ext = String::new();
                for a in &args[1..] {
                    if let Some(v) = a.strip_prefix("--id=") {
                        id = v.to_owned();
                    } else if let Some(v) = a.strip_prefix("--title=") {
                        title = v.to_owned();
                    } else if let Some(v) = a.strip_prefix("--external-ref=") {
                        ext = v.to_owned();
                    }
                }
                let row = json!({
                    "id": id,
                    "title": title,
                    "status": "open",
                    "external_ref": ext,
                });
                self.issues.insert(id, row.clone());
                Ok(row)
            }
            Some("update") => Ok(json!({ "updated": true })),
            _ => Err(tixology_ci_ops::CiOpsError::new(
                "invalid_input",
                "unsupported bd op",
            )),
        }
    }
}

fn beads_backend() -> Box<TestBeadsBackend> {
    let task = "conf-t1";
    let mut statuses = BTreeMap::new();
    statuses.insert(
        task.to_owned(),
        json!({ "id": task, "path": "/task/conf/conf-t1/", "status": "open" }),
    );
    Box::new(TestBeadsBackend {
        export: json!({
            "@graph": [{
                "urn:tixology:vocab:id": [task],
                "urn:tixology:vocab:path": ["/task/conf/conf-t1/"],
                "urn:tixology:vocab:title": ["Conf task"],
            }]
        }),
        statuses,
        issues: BTreeMap::new(),
    })
}

fn beads_payload() -> Value {
    json!({
        "config": {
            "origin": "https://tix.dev.epiphytic.org",
            "project": "tixology",
            "scope": "/task/conf/",
            "tracker": "/tmp/tracker",
            "prefix": "tix",
        },
        "check_only": false,
    })
}

fn qw_payload() -> Value {
    json!({
        "rows": [{
            "id": "conf-q1",
            "eligible": true,
            "next_action": "claim",
            "blockers": [],
            "lease": null,
            "resumable": false,
            "observed_at": 1000,
            "work_revision": 1,
            "node_version": 1,
            "downstream_count": 1,
            "role": "builder",
        }]
    })
}

#[test]
fn all_three_bridge_plugins_pass_8_scenario_sdk_conformance() {
    let mut registry = PluginRegistry::new();
    register_all_bridge_plugins(&mut registry).expect("register all bridge plugins");
    assert_eq!(registry.len(), 3);

    let mut gh = new_configured_gh_bridge();
    let gh_fix = make_fixture(
        &gh,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
        gh_payload(),
    );
    let gh_rep = run_bridge_conformance(&mut gh, &gh_fix);
    assert_eq!(gh_rep.results.len(), 8);
    assert_conformance_passed(&gh_rep).expect("github-events conformance");

    let mut beads = BeadsSyncBridge::new()
        .expect("beads-sync")
        .with_backend(beads_backend());
    let beads_fix = make_fixture(
        &beads,
        "signer_ref",
        "secret://bridges/beads-sync/signer",
        beads_payload(),
    );
    let beads_rep = run_bridge_conformance(&mut beads, &beads_fix);
    assert_eq!(beads_rep.results.len(), 8);
    assert_conformance_passed(&beads_rep).expect("beads-sync conformance");

    let mut qw = QueueWatcherBridge::new().expect("queue-watcher");
    let qw_fix = make_fixture(
        &qw,
        "signer_ref",
        "secret://bridges/queue-watcher/signer",
        qw_payload(),
    );
    let qw_rep = run_bridge_conformance(&mut qw, &qw_fix);
    assert_eq!(qw_rep.results.len(), 8);
    assert_conformance_passed(&qw_rep).expect("queue-watcher conformance");
}

#[test]
fn bridges_refuse_before_preflight_on_stale_revision_and_after_shutdown() {
    let mut gh = new_configured_gh_bridge();
    let fix = make_fixture(
        &gh,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
        gh_payload(),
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

    // Reject mismatched payload_digest.
    let mut bad_digest = fix.envelope.clone();
    bad_digest.payload_digest = "0".repeat(64);
    assert!(gh.ingest(&bad_digest).is_err());

    // Reject empty payload instead of faking effects_applied: 1.
    let empty_env = BridgeEnvelope {
        delivery_id: "empty-deliv".into(),
        revision: 7,
        source: "github-events".into(),
        event_type: "delivery".into(),
        sequence: 2,
        payload_digest: sha256_hex(b"{}"),
        payload: json!({}),
    };
    assert!(gh.ingest(&empty_env).is_err());

    let first = gh.ingest(&fix.envelope).expect("first ingest");
    assert_eq!(first.status, BridgeStatus::Accepted);
    assert_eq!(first.effects_applied, 1);

    let dup = gh.ingest(&fix.envelope).expect("dup ingest");
    assert_eq!(dup.status, BridgeStatus::DuplicateIgnored);
    assert_eq!(dup.effects_applied, 0);

    // Re-delivering the exact same already-superseded event with a NEW delivery_id
    // MUST report effects_applied == 0 (no newly cancelled runs).
    let mut redeliver = fix.envelope.clone();
    redeliver.delivery_id = "deliv-github-events-redeliver-002".into();
    redeliver.sequence = 2;
    let redeliver_res = gh
        .ingest(&redeliver)
        .expect("redelivery of already-superseded event");
    assert_eq!(redeliver_res.status, BridgeStatus::Accepted);
    assert_eq!(
        redeliver_res.effects_applied, 0,
        "already-cancelled run must not be recounted on redelivery"
    );

    // Reused delivery_id with different payload_digest MUST fail closed as conflict.
    let alt_payload = sign_gh_payload(json!({
        "target": {
            "pr": 2,
            "repository_id": 42,
            "repository": "Epiphytic/tixology",
            "head": "b".repeat(40),
            "base": "a".repeat(40),
        },
        "pr": {
            "number": 2,
            "state": "open",
            "head": { "sha": "b".repeat(40), "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
            "base": { "sha": "a".repeat(40), "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
        }
    }));
    let conflict = BridgeEnvelope {
        delivery_id: fix.envelope.delivery_id.clone(),
        revision: 7,
        source: "github-events".into(),
        event_type: "delivery".into(),
        sequence: 3,
        payload_digest: sha256_hex(&serde_json::to_vec(&alt_payload).unwrap()),
        payload: alt_payload,
    };
    let err = gh
        .ingest(&conflict)
        .expect_err("reused delivery_id with different digest must conflict");
    assert_eq!(err.code, "delivery_payload_conflict");

    gh.shutdown().expect("shutdown");
    let err = gh
        .ingest(&fix.envelope)
        .expect_err("must refuse after shutdown");
    assert_eq!(err.kind, PluginErrorKind::Lifecycle);

    let dbg = format!("{gh:?}");
    assert!(!dbg.contains(&fix.secret_canary));
}

#[test]
fn github_bridge_enforces_webhook_hmac_and_beads_uses_show_for_comma_ids() {
    // 1. Preflight reports ready: false and ingest refuses when no webhook secret is loaded.
    let mut gh_no_secret = GithubEventsBridge::new().expect("github-events");
    let no_sec_fix = make_fixture(
        &gh_no_secret,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
        gh_payload(),
    );
    let pf_no_sec = gh_no_secret
        .preflight(&no_sec_fix.preflight_context)
        .unwrap();
    assert!(!pf_no_sec.ready);
    assert!(
        pf_no_sec
            .checks
            .iter()
            .any(|c| c.name == "webhook_secret" && !c.passed)
    );
    let err = gh_no_secret
        .ingest(&no_sec_fix.envelope)
        .expect_err("must refuse without webhook secret");
    assert_eq!(err.code, "secret_required");

    // 2. Refuse invalid signature and never trust unauthenticated outer fields.
    let secret = TEST_WEBHOOK_SECRET.to_vec();
    let mut gh = GithubEventsBridge::new()
        .expect("github-events")
        .with_webhook_secret(secret.clone())
        .with_clock(Box::new(|| 1_800_000_000));
    let event_body = json!({
        "target": {
            "pr": 1,
            "repository_id": 42,
            "repository": "Epiphytic/tixology",
            "head": "b".repeat(40),
            "base": "a".repeat(40),
        },
        "pr": {
            "number": 1,
            "state": "open",
            "head": { "sha": "b".repeat(40), "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
            "base": { "sha": "a".repeat(40), "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
        }
    });
    let raw_body = serde_json::to_string(&event_body).unwrap();
    let sig = format!("sha256={}", hmac_sha256_hex(&secret, raw_body.as_bytes()));
    let bad_payload = json!({
        "raw_body": raw_body,
        "signature": "sha256=deadbeef",
        "target": event_body["target"],
        "pr": event_body["pr"],
    });
    let fix = make_fixture(
        &gh,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
        bad_payload,
    );
    assert!(gh.preflight(&fix.preflight_context).unwrap().ready);
    let err = gh
        .ingest(&fix.envelope)
        .expect_err("invalid signature must fail");
    assert_eq!(err.code, "invalid_signature");

    // 3. Valid read-only check_pull reports effects_applied == 0 (never counts validation as mutation).
    let good_payload = json!({ "raw_body": raw_body, "signature": sig });
    let good_env = BridgeEnvelope {
        delivery_id: "signed-1".into(),
        revision: 7,
        source: "github-events".into(),
        event_type: "delivery".into(),
        sequence: 2,
        payload_digest: sha256_hex(&serde_json::to_vec(&good_payload).unwrap()),
        payload: good_payload,
    };
    let ok = gh.ingest(&good_env).expect("valid signature must pass");
    assert_eq!(ok.status, BridgeStatus::Accepted);
    assert_eq!(
        ok.effects_applied, 0,
        "read-only check_pull must report 0 effects"
    );

    // 3b. Already-superseded supersede_stale whose check is already cancelled reports effects_applied == 0.
    let (sup_payload, gh_api_zero, mut tix_zero) = gh_supersede_fixture();
    tix_zero.state = "superseded".into();
    tix_zero.superseded_at = Some(TEST_CLOCK_SECS - 10);
    let mut gh_zero = GithubEventsBridge::new()
        .expect("github-events")
        .with_webhook_secret(TEST_WEBHOOK_SECRET.to_vec())
        .with_clock(Box::new(|| TEST_CLOCK_SECS))
        .with_backends(gh_api_zero, tix_zero);
    let zero_fix = make_fixture(
        &gh_zero,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
        sup_payload,
    );
    assert!(
        gh_zero
            .preflight(&zero_fix.preflight_context)
            .unwrap()
            .ready
    );
    let zero_res = gh_zero
        .ingest(&zero_fix.envelope)
        .expect("zero-cancel supersede");
    assert_eq!(zero_res.status, BridgeStatus::Accepted);
    assert_eq!(
        zero_res.effects_applied, 0,
        "already-superseded request with cancelled check must report 0 effects"
    );

    let plan = json!({
        "repository": "Epiphytic/tixology",
        "head": "b".repeat(40),
        "tree": "c".repeat(40),
        "checks": [{ "check_id": "unit", "kind": "command" }],
        "execution": { "approval": "op-sig-1" },
        "execution_sha256": "d".repeat(64),
        "policy_sha256": "e".repeat(64),
    });
    let pin = json!({
        "project": "tixology",
        "ticket": "task-1",
        "revision": 1,
        "plan_sha256": canonical_json_sha256(&plan).unwrap(),
        "repository_id": 42,
        "pr": 1,
        "base": "a".repeat(40),
        "expires_at": 1_799_999_999,
    });
    let expired_payload = sign_gh_payload(json!({
        "pin": pin,
        "plan": plan,
        "now_secs": 1_000_000_000,
    }));
    let expired_env = BridgeEnvelope {
        delivery_id: "expired-pin-1".into(),
        revision: 7,
        source: "github-events".into(),
        event_type: "delivery".into(),
        sequence: 3,
        payload_digest: sha256_hex(&serde_json::to_vec(&expired_payload).unwrap()),
        payload: expired_payload,
    };
    assert!(
        gh.ingest(&expired_env).is_err(),
        "sender now_secs must not override bridge clock for expired pin"
    );

    // 4. Beads sync preflight reports ready: false without backend; already-current returns 0 effects.
    let mut bd_no_be = BeadsSyncBridge::new().expect("beads-sync");
    let bd_fix = make_fixture(
        &bd_no_be,
        "signer_ref",
        "secret://bridges/beads-sync/signer",
        beads_payload(),
    );
    let pf_bd_missing = bd_no_be.preflight(&bd_fix.preflight_context).unwrap();
    assert!(!pf_bd_missing.ready);
    assert!(
        pf_bd_missing
            .checks
            .iter()
            .any(|c| c.name == "beads_backend" && !c.passed)
    );
    assert_eq!(
        bd_no_be.ingest(&bd_fix.envelope).unwrap_err().code,
        "unsupported"
    );

    let mut bd_live = BeadsSyncBridge::new()
        .expect("beads-sync")
        .with_backend(beads_backend());
    assert!(bd_live.preflight(&bd_fix.preflight_context).unwrap().ready);
    let d1 = bd_live.ingest(&bd_fix.envelope).unwrap();
    assert_eq!(d1.effects_applied, 1);
    let second_env = BridgeEnvelope {
        delivery_id: "beads-second-poll".into(),
        ..bd_fix.envelope.clone()
    };
    let d2 = bd_live.ingest(&second_env).unwrap();
    assert_eq!(
        d2.effects_applied, 0,
        "already-current issue must report 0 effects"
    );

    // Beads sync per-ID `bd show` fallback when imported issue ID contains a comma.
    let cfg = BeadsSyncConfig {
        origin: "https://tix.dev.epiphytic.org".into(),
        project: "tixology".into(),
        scope: "/task/imp/".into(),
        tracker: "/tmp/tracker".into(),
        prefix: "tix".into(),
        import_sources: vec!["tracker".into()],
        interval_seconds: 60,
    };
    let ext_id = "ext,with,comma";
    let imp_sha = beads_sync::beads_digest(
        b"tixology:import:beads:v1\0",
        &["tixology", "/task/imp/", "tracker", ext_id],
    );
    let task_id = format!("import-{imp_sha}");
    let export = json!({
        "@graph": [{
            "urn:tixology:vocab:id": [task_id],
            "urn:tixology:vocab:path": [format!("/task/imp/{task_id}/")],
            "urn:tixology:vocab:title": ["Comma ID"],
            "urn:tixology:vocab:document": [{ "@value": json!({ "id": ext_id }).to_string() }],
        }]
    });
    let mut saw_show = false;
    let rep = beads_sync::poll_with_backends(
        &cfg,
        true,
        |args, _| {
            if args[0] == "export" {
                Ok(export.clone())
            } else {
                Ok(json!({ "id": task_id, "path": format!("/task/imp/{task_id}/"), "status": "open" }))
            }
        },
        |args| {
            if args[0] == "show" && args[1] == format!("--id={ext_id}") {
                saw_show = true;
                Ok(json!([{ "id": ext_id, "title": "Comma ID", "status": "open" }]))
            } else {
                panic!("unexpected bd args: {args:?}");
            }
        },
    )
    .unwrap();
    assert!(saw_show);
    assert_eq!(rep["current"], 1);
    assert_eq!(rep["failed"], 0);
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

#[test]
fn github_polling_filters_and_deduplicates_with_explicit_admission_mode() {
    use std::sync::{Arc, Mutex};
    use tixology_ci_ops::bridges::github_events::{GithubPrPoller, PollConfig};

    struct Pulls(Arc<Mutex<Value>>);
    impl GithubApi for Pulls {
        fn get(&mut self, path: &str) -> tixology_ci_ops::CiResult<Value> {
            assert_eq!(
                path,
                "pulls?state=open&sort=updated&direction=desc&per_page=30"
            );
            Ok(self.0.lock().unwrap().clone())
        }
    }
    let config = PollConfig {
        repository: "Epiphytic/tixology".into(),
        repository_id: 42,
        base_branch: "main".into(),
        per_page: 30,
    };
    let pull = json!({
        "number": 1, "state": "open",
        "head": {"sha": "b".repeat(40), "repo": {"id": 42, "full_name": "Epiphytic/tixology"}},
        "base": {"sha": "a".repeat(40), "ref": "main", "repo": {"id": 42, "full_name": "Epiphytic/tixology"}}
    });
    let mut fork = pull.clone();
    fork["number"] = json!(2);
    fork["head"]["repo"]["id"] = json!(123);
    let mut wrong_repo = pull.clone();
    wrong_repo["number"] = json!(3);
    wrong_repo["base"]["repo"]["full_name"] = json!("other/repo");
    let pulls = Arc::new(Mutex::new(json!([pull, fork, wrong_repo])));
    let mut poller = GithubPrPoller::new(config.clone()).unwrap();
    let mut sequence = 1;
    let envelopes = poller
        .poll_open_pulls(&mut Pulls(pulls.clone()), 7, &mut sequence)
        .unwrap();
    assert_eq!(envelopes.len(), 1);
    assert_eq!(poller.seen_count(), 1);
    assert!(poller.checkpoint().is_some());

    let mut webhook = GithubEventsBridge::new()
        .unwrap()
        .with_webhook_secret(TEST_WEBHOOK_SECRET.to_vec());
    let mut ctx = make_fixture(
        &webhook,
        "webhook_secret_ref",
        "secret://bridges/github-events/webhook",
        json!({}),
    )
    .preflight_context;
    assert!(webhook.preflight(&ctx).unwrap().ready);
    assert!(webhook.ingest(&envelopes[0]).is_err());
    ctx.available_secrets.clear();
    ctx.config.secret_refs.clear();
    let bridge = GithubEventsBridge::new()
        .unwrap()
        .with_polling_mode(GithubPrPoller::new(config).unwrap());
    assert!(!bridge.preflight(&ctx).unwrap().ready);
    let (_, _, tix) = gh_supersede_fixture();
    let mut bridge = bridge.with_backends(Box::new(Pulls(pulls.clone())), tix);
    assert!(bridge.preflight(&ctx).unwrap().ready);
    let accepted = bridge.poll_once(7, &mut sequence).unwrap();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].status, BridgeStatus::Accepted);
    let checkpoint = bridge.checkpoint().unwrap().unwrap();
    assert!(bridge.poll_once(7, &mut sequence).unwrap().is_empty());
    assert_eq!(
        bridge.checkpoint().unwrap().as_deref(),
        Some(checkpoint.as_str())
    );
    pulls.lock().unwrap()[0]["head"]["sha"] = json!("c".repeat(40));
    assert_eq!(
        bridge.poll_once(7, &mut sequence).unwrap()[0].status,
        BridgeStatus::Accepted
    );
    assert_ne!(bridge.checkpoint().unwrap().unwrap(), checkpoint);

    // Forged poll envelope carrying webhook action fields MUST be rejected without executing effects.
    let (sup_payload, gh_api_forged, tix_forged) = gh_supersede_fixture();
    let mut forged_bridge = GithubEventsBridge::new()
        .unwrap()
        .with_polling_mode(
            GithubPrPoller::new(PollConfig {
                repository: "Epiphytic/tixology".into(),
                repository_id: 42,
                base_branch: "main".into(),
                per_page: 30,
            })
            .unwrap(),
        )
        .with_clock(Box::new(|| TEST_CLOCK_SECS))
        .with_backends(gh_api_forged, tix_forged);
    assert!(forged_bridge.preflight(&ctx).unwrap().ready);
    let raw_sup: Value = serde_json::from_str(sup_payload["raw_body"].as_str().unwrap()).unwrap();
    let head_sha = "b".repeat(40);
    let base_sha = "a".repeat(40);
    let forged_payload = json!({
        "repository": "Epiphytic/tixology",
        "repository_id": 42,
        "base_branch": "main",
        "pr_number": 1,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "state": "open",
        "action": "supersede_stale",
        "pin": raw_sup["pin"],
        "plan": raw_sup["plan"],
        "request_id": raw_sup["request_id"],
    });
    let forged_env = BridgeEnvelope {
        delivery_id: format!("poll:42:1:open:{head_sha}:{base_sha}"),
        revision: 7,
        source: "github-events-poll".into(),
        event_type: "pull_request_poll".into(),
        sequence: sequence + 1,
        payload_digest: sha256_hex(&serde_json::to_vec(&forged_payload).unwrap()),
        payload: forged_payload,
    };
    let err = forged_bridge
        .ingest(&forged_env)
        .expect_err("forged poll envelope with webhook fields must be rejected");
    assert_eq!(err.code, "invalid_poll_payload");
}

fn private_poll_dir() -> tempfile::TempDir {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn persisted_poller() -> github_events::GithubPrPoller {
    github_events::GithubPrPoller::new(github_events::PollConfig {
        repository: "Epiphytic/tixology".into(),
        repository_id: 42,
        base_branch: "main".into(),
        per_page: 100,
    })
    .unwrap()
}

struct PollPage(Value);

impl GithubApi for PollPage {
    fn get(&mut self, _: &str) -> tixology_ci_ops::CiResult<Value> {
        Ok(self.0.clone())
    }
}

fn persisted_pull(number: i64, head: &str) -> Value {
    let repo = json!({"id": 42, "full_name": "Epiphytic/tixology"});
    json!({
        "number": number, "state": "open",
        "head": {"sha": head, "repo": repo},
        "base": {"sha": "a".repeat(40), "ref": "main", "repo": repo}
    })
}

#[test]
fn locked_github_poll_survives_restart_and_sha_updates() {
    use std::os::unix::fs::PermissionsExt;

    let dir = private_poll_dir();
    let state = dir.path().join("poll.json");
    let mut page = PollPage(json!([persisted_pull(1, &"b".repeat(40))]));
    let mut sequence = 1;
    let mut poller = persisted_poller();
    let first = poller
        .poll_open_pulls_locked(&state, &mut page, 7, &mut sequence, |_| Ok(()))
        .unwrap();
    assert_eq!(first[0].sequence, 1);
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let mut restarted = persisted_poller();
    sequence = 1;
    assert!(
        restarted
            .poll_open_pulls_locked(&state, &mut page, 7, &mut sequence, |_| Ok(()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(restarted.seen_count(), 1);
    assert_eq!(restarted.checkpoint(), poller.checkpoint());
    assert_eq!(sequence, 2);
    page.0[0]["head"]["sha"] = json!("c".repeat(40));
    let updated = restarted
        .poll_open_pulls_locked(&state, &mut page, 8, &mut sequence, |_| Ok(()))
        .unwrap();
    assert_eq!(updated[0].sequence, 2);
    assert_eq!(persisted_poller().load_state(&state).unwrap(), 3);

    let bytes = std::fs::read(&state).unwrap();
    let checkpoint = restarted.checkpoint();
    page.0 = Value::Null;
    assert!(
        restarted
            .poll_open_pulls_locked(&state, &mut page, 9, &mut sequence, |_| Ok(()))
            .is_err()
    );
    assert_eq!(std::fs::read(&state).unwrap(), bytes);
    assert_eq!(restarted.checkpoint(), checkpoint);
    assert_eq!(sequence, 3);
}

#[test]
fn locked_github_poll_preserves_fifo_across_reload() {
    use tixology_ci_ops::bridges::MAX_SEEN_DELIVERIES;

    let dir = private_poll_dir();
    let state = dir.path().join("poll.json");
    let mut poller = persisted_poller();
    let mut sequence = 1;
    let head = "b".repeat(40);
    for batch in 0..101 {
        let pulls: Vec<_> = (1..=100)
            .map(|n| persisted_pull(batch * 100 + n, &head))
            .collect();
        assert_eq!(
            poller
                .poll_open_pulls_locked(
                    &state,
                    &mut PollPage(json!(pulls)),
                    7,
                    &mut sequence,
                    |_| Ok(())
                )
                .unwrap()
                .len(),
            100
        );
    }
    assert_eq!(poller.seen_count(), MAX_SEEN_DELIVERIES);
    let mut restarted = persisted_poller();
    let mut page = PollPage(json!([
        persisted_pull(1, &head),
        persisted_pull(10_100, &head)
    ]));
    let result = restarted
        .poll_open_pulls_locked(&state, &mut page, 7, &mut sequence, |_| Ok(()))
        .unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].payload["pr_number"], 1);
    assert_eq!(restarted.seen_count(), MAX_SEEN_DELIVERIES);
}

#[test]
fn locked_github_poll_rejects_insecure_or_invalid_state() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    let dir = private_poll_dir();
    let state = dir.path().join("poll.json");
    let mut poller = persisted_poller();
    let mut page = PollPage(json!([persisted_pull(1, &"b".repeat(40))]));
    poller
        .poll_open_pulls_locked(&state, &mut page, 7, &mut 1, |_| Ok(()))
        .unwrap();
    let bytes = fs::read(&state).unwrap();
    let valid: Value = serde_json::from_slice(&bytes).unwrap();
    for mode in [0o640, 0o660, 0o644, 0o666] {
        fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
        assert!(poller.load_state(&state).is_err(), "accepted mode {mode:o}");
    }
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&state, "{").unwrap();
    assert!(poller.load_state(&state).is_err());
    for (key, value) in [
        ("unknown", json!(true)),
        ("version", json!(2)),
        ("repository_id", json!(43)),
        ("base_branch", json!("other")),
        ("next_sequence", json!(0)),
        ("entries", json!(vec![valid["entries"][0].clone(); 2])),
        ("entries", json!(vec![valid["entries"][0].clone(); 10_001])),
        (
            "entries",
            json!([{"pr_number": 1, "delivery_id": "invalid"}]),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[key] = value;
        fs::write(&state, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(poller.load_state(&state).is_err(), "accepted invalid {key}");
        assert_eq!(poller.seen_count(), 1);
    }
    let moved = dir.path().join("moved.json");
    fs::rename(&state, &moved).unwrap();
    fs::write(&moved, bytes).unwrap();
    symlink(&moved, &state).unwrap();
    assert!(poller.load_state(&state).is_err());
    fs::remove_file(&state).unwrap();
    fs::rename(&moved, &state).unwrap();
    let lock = dir.path().join("poll.json.lock");
    fs::remove_file(&lock).unwrap();
    symlink(&state, &lock).unwrap();
    assert!(poller.load_state(&state).is_err());
}

#[test]
fn locked_github_poll_rejects_public_parent() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let state = dir.path().join("poll.json");
    let mut page = PollPage(json!([persisted_pull(1, &"b".repeat(40))]));
    let err = persisted_poller()
        .poll_open_pulls_locked(&state, &mut page, 7, &mut 1, |_| Ok(()))
        .unwrap_err();
    assert_eq!(err.code, "insecure_path");
    assert!(!state.exists());
    assert!(!dir.path().join("poll.json.lock").exists());
}

#[test]
fn locked_github_poll_retries_failed_emission_without_committing() {
    use std::fs;

    let dir = private_poll_dir();
    let state = dir.path().join("poll.json");
    let mut poller = persisted_poller();
    let mut sequence = 1;
    for (number, head, seen) in [(1, "b", 0), (2, "c", 1)] {
        let mut page = PollPage(json!([persisted_pull(number, &head.repeat(40))]));
        let before = fs::read(&state).ok();
        let checkpoint = poller.checkpoint();
        let initial_sequence = sequence;
        let mut failed_batch = None;
        let err = poller
            .poll_open_pulls_locked(&state, &mut page, 7, &mut sequence, |envelopes| {
                assert_eq!(fs::read(&state).ok(), before);
                failed_batch = Some(serde_json::to_value(envelopes)?);
                Err(tixology_ci_ops::CiOpsError::new(
                    "io_error",
                    "fixture emission failed",
                ))
            })
            .unwrap_err();
        assert_eq!(err.message, "fixture emission failed");
        assert_eq!(fs::read(&state).ok(), before);
        assert_eq!(poller.seen_count(), seen);
        assert_eq!(poller.checkpoint(), checkpoint);
        assert_eq!(sequence, initial_sequence);

        let retried = poller
            .poll_open_pulls_locked(&state, &mut page, 7, &mut sequence, |envelopes| {
                assert_eq!(Some(serde_json::to_value(envelopes)?), failed_batch);
                Ok(())
            })
            .unwrap();
        assert_eq!(retried.len(), 1);
        assert_eq!(sequence, initial_sequence + 1);
        assert_eq!(poller.seen_count(), seen + 1);
    }
}
