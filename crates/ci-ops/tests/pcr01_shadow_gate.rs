//! TDD tests for shadow gate fail-closed semantics and full `tix_shadow_gate.py` parity.

use std::{cell::RefCell, collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path};

use serde_json::{Value, json};
use tixology_ci_ops::{
    CiOpsError, CiResult,
    event::{
        GithubApi, GithubCheckApi, TixShadowRunner, evaluate_gate, evaluate_pools,
        evaluate_shadow_gate, gate_identity, publish_gate, validate_gate_pin, validate_identities,
        verify_attempt, verify_pool,
    },
};

const REPO: &str = "Epiphytic/tixology";
const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TREE: &str = "cccccccccccccccccccccccccccccccccccccccc";
const REQ_ID: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const PLAN_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const RUN_ID: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn sample_gate_pin() -> Value {
    json!({
        "repository": REPO,
        "repository_id": 1001,
        "app": 2002,
        "target_kind": "pull_request",
        "gate_name": "Tix shadow / phase-checks",
        "pr": 7,
        "base": BASE,
        "head": HEAD,
        "tree": TREE,
        "project": "mci07-fixture",
        "enforce_head_current": true,
        "pools": [{
            "pool_id": "pool-1",
            "project": "mci07-fixture",
            "ticket": "ticket-1",
            "revision": 1,
            "request_id": REQ_ID,
            "plan_sha256": PLAN_SHA,
            "checks": ["unit", "opt"]
        }],
        "upstream_dependencies": {},
        "protected_contexts": ["Phase checks / smoke"]
    })
}

fn sample_pool_result(dispatch_state: &str, unit_state: &str, opt_state: &str) -> Value {
    json!({
        "pool_id": "pool-1",
        "request_id": REQ_ID,
        "repository": REPO,
        "head": HEAD,
        "tree": TREE,
        "dispatch_state": dispatch_state,
        "checks": {
            "unit": { "state": unit_state, "archive_complete": true, "retry_authorized": 0, "required": true },
            "opt": { "state": opt_state, "archive_complete": true, "retry_authorized": 0, "required": false }
        }
    })
}

struct MockGh {
    runs: Vec<Value>,
    writes: RefCell<Vec<Value>>,
    head: String,
    base: String,
    tree: String,
    main_tip: String,
}

impl MockGh {
    fn new() -> Self {
        Self {
            runs: vec![json!({
                "name": "Phase checks / smoke",
                "app": { "id": 15368 },
                "status": "completed",
                "conclusion": "success",
            })],
            writes: RefCell::new(Vec::new()),
            head: HEAD.into(),
            base: BASE.into(),
            tree: TREE.into(),
            main_tip: HEAD.into(),
        }
    }
}

impl GithubApi for MockGh {
    fn get(&mut self, path: &str) -> CiResult<Value> {
        if path == "pulls/7" {
            Ok(json!({
                "number": 7,
                "state": "open",
                "head": { "sha": self.head, "repo": { "id": 1001, "full_name": REPO } },
                "base": { "ref": "main", "sha": self.base, "repo": { "id": 1001, "full_name": REPO } },
            }))
        } else if path == format!("git/commits/{HEAD}") {
            Ok(json!({ "sha": self.head, "tree": { "sha": self.tree } }))
        } else if path == "git/ref/heads/main" {
            Ok(json!({ "object": { "type": "commit", "sha": self.main_tip } }))
        } else if path.starts_with(&format!("commits/{HEAD}/check-runs?")) {
            Ok(json!({
                "total_count": self.runs.len(),
                "check_runs": self.runs,
            }))
        } else {
            Err(CiOpsError::new(
                "not_found",
                format!("unexpected GET {path}"),
            ))
        }
    }
}

impl GithubCheckApi for MockGh {
    fn post(&mut self, path: &str, body: &Value) -> CiResult<Value> {
        assert_eq!(path, "check-runs");
        let mut row = body.clone();
        row["app"] = json!({ "id": 2002 });
        row["id"] = json!(500 + self.writes.borrow().len() as i64 + 1);
        self.writes.borrow_mut().push(row.clone());
        self.runs.push(row.clone());
        Ok(row)
    }
}

struct MockRunner {
    responses: BTreeMap<Vec<String>, Value>,
}

impl TixShadowRunner for MockRunner {
    fn run_ci_json(&mut self, _project: &str, args: &[String], _cwd: &Path) -> CiResult<Value> {
        let key: Vec<String> = args
            .iter()
            .take_while(|a| a.as_str() != "--trust")
            .cloned()
            .collect();
        self.responses
            .get(&key)
            .cloned()
            .ok_or_else(|| CiOpsError::new("refused", format!("unmocked args {key:?}")))
    }

    fn run_ci_logs_raw(
        &mut self,
        _project: &str,
        _args: &[String],
        _cwd: &Path,
    ) -> CiResult<Vec<u8>> {
        Ok(b"ok log\n".to_vec())
    }
}

#[test]
fn evaluate_shadow_gate_fails_closed_on_empty_input() {
    let res = evaluate_shadow_gate(&[], 1.0);
    assert_eq!(
        res["passed"],
        json!(false),
        "empty input must fail closed: {res}"
    );
    assert_eq!(res["total_required"], json!(0));
    assert_eq!(res["passed_required"], json!(0));
    assert_eq!(res["pass_rate"], json!(0.0));
    assert_eq!(res["conclusion"], json!("neutral"));
}

#[test]
fn evaluate_shadow_gate_fails_closed_on_optional_only_and_invalid_threshold() {
    let optional_only = vec![json!({ "check_id": "opt", "required": 0, "state": "passed" })];
    let res = evaluate_shadow_gate(&optional_only, 0.0);
    assert_eq!(
        res["passed"],
        json!(false),
        "optional-only input must fail closed: {res}"
    );
    assert_eq!(res["pass_rate"], json!(0.0));

    let valid = vec![json!({ "check_id": "unit", "required": 1, "state": "passed" })];
    for bad in [f64::NAN, f64::INFINITY, -0.1, 1.1] {
        let r = evaluate_shadow_gate(&valid, bad);
        assert_eq!(
            r["passed"],
            json!(false),
            "bad min_pass_rate={bad} must fail closed: {r}"
        );
    }
    let ok = evaluate_shadow_gate(&valid, 1.0);
    assert_eq!(ok["passed"], json!(true));
    assert_eq!(ok["pass_rate"], json!(1.0));
}

#[test]
fn identities_and_gate_pin_validation_enforce_disjoint_names_and_exact_schema() {
    let checks = vec![json!({
        "check_id": "unit",
        "github_check_name": "Phase checks / unit",
        "shadow_check_name": "Tix shadow / unit",
    })];
    validate_identities(
        &checks,
        &["Other check".into()],
        &["Phase checks / smoke".into()],
    )
    .expect("disjoint identities should pass");
    assert!(validate_identities(&[], &[], &[]).is_err());
    assert!(
        validate_identities(
            &checks,
            &["Tix shadow / unit".into()],
            &["Phase checks / smoke".into()],
        )
        .is_err()
    );
    assert!(validate_identities(&checks, &[], &["Tix shadow / unit".into()],).is_err());

    let pin = sample_gate_pin();
    validate_gate_pin(&pin).expect("valid pin");

    let mut bad_main = pin.clone();
    bad_main["target_kind"] = json!("main_push");
    assert!(
        validate_gate_pin(&bad_main).is_err(),
        "main_push requires pr=null"
    );
    bad_main["pr"] = Value::Null;
    validate_gate_pin(&bad_main).expect("main_push with pr=null should pass");

    let mut colliding = pin.clone();
    colliding["protected_contexts"] = json!(["Tix shadow / phase-checks"]);
    assert!(validate_gate_pin(&colliding).is_err());
}

#[test]
fn evaluate_pools_and_publish_gate_handle_optional_deps_supersession_and_replay() {
    let pin = sample_gate_pin();

    // Optional failure still passes when required passes.
    let mut pass_opt_fail = |_pid: &str| Ok(sample_pool_result("passed", "passed", "failed"));
    let ev = evaluate_pools(&pin, &mut pass_opt_fail).unwrap();
    assert_eq!(ev["verdict"], json!("passed"));
    assert_eq!(ev["passed_checks"], json!(1));
    assert_eq!(ev["failed_checks"], json!(0));
    assert_eq!(ev["optional_failed_checks"], json!(1));

    // Superseded pool fails closed.
    let mut sup_fn = |_pid: &str| {
        let mut r = sample_pool_result("superseded", "failed", "passed");
        r["superseded_at"] = json!(1_700_000_000);
        Ok(r)
    };
    assert!(evaluate_pools(&pin, &mut sup_fn).is_err());

    // Failed upstream dependency yields verdict "failed".
    let mut dep_pin = pin.clone();
    dep_pin["upstream_dependencies"] = json!({ "release/select": "failed" });
    let dep_ev = evaluate_pools(&dep_pin, &mut pass_opt_fail).unwrap();
    assert_eq!(dep_ev["verdict"], json!("failed"));
    assert_eq!(dep_ev["failed_dependencies"], json!(["release/select"]));

    // Publish + idempotent replay + reservation guard.
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let mut gh = MockGh::new();
    let id1 = publish_gate(&pin, &mut pass_opt_fail, &mut gh, &state, &[]).unwrap();
    assert_eq!(id1, 501);
    assert_eq!(gh.writes.borrow().len(), 1);
    assert_eq!(gh.writes.borrow()[0]["conclusion"], json!("neutral"));

    // Replay reuses existing self match with 0 additional POSTs.
    let id2 = publish_gate(&pin, &mut pass_opt_fail, &mut gh, &state, &[]).unwrap();
    assert_eq!(id2, 501);
    assert_eq!(gh.writes.borrow().len(), 1);

    // Removing the check run while keeping reservation marker refuses duplicate POST.
    gh.runs.pop();
    assert!(publish_gate(&pin, &mut pass_opt_fail, &mut gh, &state, &[]).is_err());
    assert_eq!(gh.writes.borrow().len(), 1);

    // Evaluate gate rejects protected context collision.
    let identity = gate_identity(&pin).unwrap();
    assert!(
        evaluate_gate(
            &pin,
            &mut pass_opt_fail,
            &mut gh,
            Some(&identity),
            &["Tix shadow / phase-checks".into()],
        )
        .is_err()
    );
}

#[test]
fn verify_pool_and_verify_attempt_check_receipts_and_trust_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let trust_path = tmp.path().join(format!("{RUN_ID}.json"));
    fs::write(
        &trust_path,
        json!({ "admitted_at_ms": 1_000_000 }).to_string(),
    )
    .unwrap();
    fs::set_permissions(&trust_path, fs::Permissions::from_mode(0o600)).unwrap();

    let run = json!({
        "project": "mci07-fixture",
        "ticket": "ticket-1",
        "revision": 1,
        "repository": REPO,
        "head": HEAD,
        "tree": TREE,
        "request_id": REQ_ID,
        "run_id": RUN_ID,
        "attempt": 1,
        "check": { "kind": "command", "check_id": "unit" },
        "result_code": "passed",
        "exit_code": 0,
        "signal": Value::Null,
        "archive": { "complete": true },
    });
    let dispatch = json!({
        "state": "passed",
        "checks": [{
            "check_id": "unit",
            "state": "passed",
            "run_id": RUN_ID,
            "attempt": 1,
            "retry_authorized": 0,
            "required": 1,
        }],
    });
    let request = json!({
        "project": "mci07-fixture",
        "ticket": "ticket-1",
        "revision": 1,
        "repository": REPO,
        "head": HEAD,
        "tree": TREE,
        "request_id": REQ_ID,
        "plan_sha256": PLAN_SHA,
    });
    let mut responses = BTreeMap::new();
    responses.insert(
        vec!["inspect".into(), "ticket-1".into(), REQ_ID.into()],
        json!({ "request": request, "dispatch": dispatch }),
    );
    responses.insert(
        vec![
            "verify".into(),
            "ticket-1".into(),
            REQ_ID.into(),
            RUN_ID.into(),
        ],
        json!({ "verification": "signature_and_assignment", "run": run }),
    );
    responses.insert(
        vec![
            "inspect".into(),
            "ticket-1".into(),
            REQ_ID.into(),
            RUN_ID.into(),
        ],
        json!({ "run": run, "verified_outcome": "passed", "archive_key_version": 1 }),
    );
    let mut runner = MockRunner { responses };

    let attempt_pin = json!({
        "project": "mci07-fixture",
        "ticket": "ticket-1",
        "revision": 1,
        "repository": REPO,
        "head": HEAD,
        "tree": TREE,
        "request_id": REQ_ID,
        "run_id": RUN_ID,
        "check_id": "unit",
    });
    assert_eq!(
        verify_attempt(&attempt_pin, &trust_path, &mut runner, 2_000_000).unwrap(),
        "passed"
    );

    let pool = json!({
        "pool_id": "pool-1",
        "project": "mci07-fixture",
        "ticket": "ticket-1",
        "revision": 1,
        "request_id": REQ_ID,
        "plan_sha256": PLAN_SHA,
        "checks": ["unit"],
    });
    let pool_out = verify_pool(&pool, tmp.path(), &mut runner, 2_000_000).unwrap();
    assert_eq!(pool_out["dispatch_state"], json!("passed"));
    assert_eq!(pool_out["checks"]["unit"]["state"], json!("passed"));

    // Future admitted_at_ms fails closed.
    assert!(verify_attempt(&attempt_pin, &trust_path, &mut runner, 500).is_err());
}
