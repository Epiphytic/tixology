//! Unit and integration tests for `ci-ops` driver, redaction, schemas,
//! release bump, workflow conversion, and image policy controls.

use std::{cell::RefCell, collections::BTreeMap, fs, path::PathBuf, time::Duration, time::Instant};

use serde_json::{Value, json};
use tixology_ci_ops::{
    CiResult, ci_lock, convert,
    driver::{
        self, Archive, DriverHost, HostConfig, HostContext, RunOutcome, SubprocessDriverHost,
    },
    images::{self, ConcurrencyController},
    process::{ProcessOptions, now_unix_ms, run_with_deadline, sha256_hex},
    release::{self, SemVer},
    schemas, statement,
};

struct MockHost {
    runtime: Option<SubprocessDriverHost>,
    ctx: HostContext,
    shadow: Option<driver::ShadowTimingConfig>,
    fail_run: bool,
    fail_running: bool,
    offer: Value,
    source_dir: PathBuf,
    bundle_dir: PathBuf,
    attempt_path: PathBuf,
    logs: RefCell<Vec<Value>>,
    finished: bool,
    sealed: bool,
    submitted: Vec<Value>,
    recovered: Vec<String>,
    fail_submit_once: bool,
    is_cancelled: bool,
    updated_cancelled: bool,
    saw_guest_persisted_during_run: RefCell<bool>,
}

impl DriverHost for MockHost {
    fn preflight(&self) -> CiResult<()> {
        self.runtime.as_ref().map_or(Ok(()), DriverHost::preflight)
    }
    fn prepare(
        &mut self,
        source: &std::path::Path,
        bundle: &std::path::Path,
        binding: &Value,
    ) -> CiResult<()> {
        self.runtime
            .as_mut()
            .map_or(Ok(()), |host| host.prepare(source, bundle, binding))
    }
    fn context(&self) -> &HostContext {
        &self.ctx
    }
    fn shadow_timing_config(&self) -> driver::ShadowTimingConfig {
        self.shadow.clone().unwrap_or_default()
    }
    fn ready(&mut self) -> CiResult<Value> {
        Ok(self.offer.clone())
    }
    fn source(&mut self, offer: &Value) -> CiResult<(PathBuf, PathBuf, String, Value)> {
        if let Some(host) = &mut self.runtime {
            return host.source(offer);
        }
        let img = self.offer["assignment"]["binding"]["image"]
            .as_str()
            .unwrap()
            .to_owned();
        Ok((
            self.source_dir.clone(),
            self.bundle_dir.clone(),
            img,
            json!({ "cargo": "1.88.0" }),
        ))
    }
    fn sign_assignment(&mut self, offer: &Value) -> CiResult<Value> {
        Ok(json!({ "assignment": offer["assignment"], "issuer": "i", "listener": "l" }))
    }
    fn claim(&mut self, signed: &Value) -> CiResult<Value> {
        Ok(json!({ "assignment": signed["assignment"] }))
    }
    fn reserve(&mut self, _signed: &Value) -> CiResult<()> {
        Ok(())
    }
    fn running(&mut self, _assignment: &Value) -> CiResult<()> {
        if self.fail_running {
            return Err(tixology_ci_ops::CiOpsError::new(
                "refused",
                "fixture failed to start",
            ));
        }
        Ok(())
    }
    fn fail(&mut self, _assignment: &Value) -> CiResult<()> {
        Ok(())
    }
    fn finish(&mut self, _assignment: &Value) -> CiResult<()> {
        self.finished = true;
        Ok(())
    }
    fn current(&self, _offer: &Value) -> CiResult<bool> {
        Ok(!self.is_cancelled)
    }
    fn terminal(&mut self, _assignment: &Value, _request: &Value) -> CiResult<bool> {
        if self.is_cancelled {
            self.updated_cancelled = true;
            return Ok(true);
        }
        Ok(false)
    }
    fn post_log(&self, body: &Value) -> CiResult<Value> {
        self.logs.borrow_mut().push(body.clone());
        if body["action"] == "finish" {
            Ok(json!({
                "archive": { "complete": true, "manifest": "m.json", "sha256": "a".repeat(64) },
                "archive_key_version": 1,
                "error_tail": [],
                "truncated": false
            }))
        } else {
            let next = body["position"].as_u64().unwrap_or(0) + 1;
            Ok(json!({ "next_position": next }))
        }
    }
    fn seal(&mut self, offer: &Value, result: &Value, proof: &Value) -> CiResult<Value> {
        self.sealed = true;
        let doc = statement::build_statement(offer, result, proof, 1700000000, 1700000005)?;
        Ok(json!({
            "run_id": offer["assignment"]["run"],
            "archive_key_version": 1,
            "envelope": String::from_utf8(ci_lock::encode(&doc)?).unwrap(),
        }))
    }
    fn submit(&mut self, receipt: &Value) -> CiResult<Value> {
        if self.fail_submit_once {
            self.fail_submit_once = false;
            return Err(tixology_ci_ops::CiOpsError::retryable(
                "disconnected",
                "simulated submit disconnect",
            ));
        }
        self.submitted.push(receipt.clone());
        Ok(json!({ "run_id": receipt["run_id"], "outcome": "passed" }))
    }
    fn recover_guest(&mut self, _run: &str, _image: &str, cid: &str) -> CiResult<()> {
        self.recovered.push(cid.to_owned());
        Ok(())
    }
    fn run_check(
        &self,
        offer: &Value,
        binding: &Value,
        archive: &mut Archive<'_>,
        cancelled: &mut dyn FnMut() -> bool,
        record_guest: &mut dyn FnMut(&str, &str, &str) -> CiResult<()>,
    ) -> CiResult<RunOutcome> {
        if let Some(host) = &self.runtime {
            return host.run_check(offer, binding, archive, cancelled, record_guest);
        }
        if self.fail_run {
            return Err(tixology_ci_ops::CiOpsError::new(
                "refused",
                "fixture failure",
            ));
        }
        let run = self.offer["assignment"]["run"].as_str().unwrap();
        let img = self.offer["assignment"]["binding"]["image"]
            .as_str()
            .unwrap();
        record_guest(run, img, "cid-123")?;
        // Verify attempt.json already persisted guest record mid-run.
        let persisted = fs::read_to_string(&self.attempt_path).unwrap();
        if persisted.contains("cid-123") {
            *self.saw_guest_persisted_during_run.borrow_mut() = true;
        }
        if cancelled() {
            return Ok(RunOutcome {
                container: "cid-123".into(),
                exit_code: -1,
                signal: Some("SIGTERM".into()),
                result: "cancelled".into(),
                summary: None,
                review: None,
            });
        }
        archive.emit("stdout", b"hello ")?;
        archive.emit("stdout", b"SECRET_12345")?;
        archive.emit("stdout", b" world\n")?;
        Ok(RunOutcome {
            container: "cid-123".into(),
            exit_code: 0,
            signal: None,
            result: "passed".into(),
            summary: None,
            review: None,
        })
    }
    fn redaction_literals(&self, _offer: &Value) -> Vec<Vec<u8>> {
        vec![b"SECRET_12345".to_vec()]
    }
}

fn sample_offer() -> (HostContext, Value) {
    let request = json!({
        "project": "tixology",
        "policy_sha256": "p".repeat(64),
        "checks": [{ "check_id": "unit", "kind": "command" }],
    });
    let req_sha = ci_lock::digest(&request).unwrap();
    let img = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8";
    let offer = json!({
        "attempt": 1,
        "request": request,
        "execution_sha256": "e".repeat(64),
        "execution": {
            "approval": "ok",
            "devcontainer": { "platform": "linux/amd64" },
            "image": img,
        },
        "assignment": {
            "actor": "npub1listener",
            "listener": "slot-1",
            "audience": "aud",
            "generation": 1,
            "run": "1".repeat(64),
            "request_sha256": req_sha,
            "expires_at": now_unix_ms() + 120_000,
            "binding": {
                "project": "tixology",
                "policy_sha256": "p".repeat(64),
                "platform": "linux/amd64",
                "image": img,
                "check": "unit",
            }
        }
    });
    let ctx = HostContext {
        listener: "slot-1".into(),
        generation: 1,
        actor: "npub1listener".into(),
        audience: "aud".into(),
        project: "tixology".into(),
        review_enabled: false,
    };
    (ctx, offer)
}

#[test]
fn driver_tick_redacts_secrets_and_recovers_after_cancelled_restart() {
    let tmp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let source_dir = tmp.path().join("src");
    let bundle_dir = tmp.path().join("bundle");
    fs::create_dir(&source_dir).unwrap();
    fs::create_dir(&bundle_dir).unwrap();
    let (ctx, offer) = sample_offer();
    let mut host = MockHost {
        runtime: None,
        ctx,
        shadow: None,
        fail_run: false,
        fail_running: false,
        offer: offer.clone(),
        source_dir,
        bundle_dir,
        attempt_path: tmp.path().join("attempt.json"),
        logs: RefCell::new(Vec::new()),
        finished: false,
        sealed: false,
        submitted: Vec::new(),
        recovered: Vec::new(),
        fail_submit_once: false,
        is_cancelled: false,
        updated_cancelled: false,
        saw_guest_persisted_during_run: RefCell::new(false),
    };
    let res = driver::tick(tmp.path(), &mut host, true)
        .expect("tick")
        .expect("result");
    assert_eq!(res["outcome"], "passed");
    assert!(*host.saw_guest_persisted_during_run.borrow());
    assert!(host.finished);
    assert!(!tmp.path().join("attempt.json").exists());
    assert!(tmp.path().join("shadow-events.jsonl").exists());

    // Confirm secret was redacted across chunk emissions.
    let first_b64 = host.logs.borrow()[0]["data"].as_str().unwrap().to_owned();
    let decoded =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, first_b64).unwrap();
    let text = String::from_utf8(decoded).unwrap();
    assert!(text.contains("[REDACTED]"));
    assert!(!text.contains("SECRET_12345"));

    // Crash-restart recovery with cancelled check acknowledges cancellation and finishes slot.
    let attempt = json!({
        "assignment": offer["assignment"],
        "phase": "running",
        "request": offer["request"],
        "guest": [offer["assignment"]["run"], offer["assignment"]["binding"]["image"], "cid-old"],
        "receipt": { "run_id": offer["assignment"]["run"], "archive_key_version": 1, "envelope": "{}" },
        "result": "passed",
    });
    fs::write(
        tmp.path().join("attempt.json"),
        ci_lock::encode(&attempt).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            tmp.path().join("attempt.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    host.finished = false;
    host.fail_submit_once = true;
    host.is_cancelled = true;
    let out = driver::tick(tmp.path(), &mut host, false).expect("restart recovery");
    assert!(out.is_none());
    assert_eq!(host.recovered, vec!["cid-old"]);
    assert!(host.updated_cancelled);
    assert!(host.finished);
    assert!(!tmp.path().join("attempt.json").exists());
}

#[test]
fn schemas_release_bump_convert_and_image_policy_work() {
    assert_eq!(schemas::load_source_contract().unwrap().targets.len(), 17);
    assert_eq!(schemas::load_image_policy().unwrap().schema_version, 1);
    assert_eq!(schemas::load_prepare_profile().unwrap().checks.len(), 2);
    assert_eq!(
        schemas::load_publish_profile().unwrap().build_targets.len(),
        4
    );
    assert!(
        schemas::load_checks_catalog()
            .unwrap()
            .max_checkpoint_seconds
            == 900
    );

    let v = SemVer {
        major: 1,
        minor: 2,
        patch: 3,
    };
    assert_eq!(
        release::bump(v, &["fix: patch".into()]),
        SemVer {
            major: 1,
            minor: 2,
            patch: 4
        }
    );
    assert_eq!(
        release::bump(v, &["feat(cli): add ops".into()]),
        SemVer {
            major: 1,
            minor: 3,
            patch: 0
        }
    );
    assert_eq!(
        release::bump(v, &["feat!: break".into()]),
        SemVer {
            major: 2,
            minor: 0,
            patch: 0
        }
    );
    assert_eq!(
        release::bump(v, &["chore: x\n\nBREAKING CHANGE: y".into()]),
        SemVer {
            major: 2,
            minor: 0,
            patch: 0
        }
    );

    let mut cc = ConcurrencyController::new();
    let d1 = cc.submit("g", "r1", false);
    assert_eq!(d1.active.as_deref(), Some("r1"));
    let d2 = cc.submit("g", "r2", true);
    assert_eq!(d2.cancelled, vec!["r1"]);
    assert_eq!(d2.active.as_deref(), Some("r2"));
    assert_eq!(cc.complete("g", "r2").unwrap(), None);

    let tmp = tempfile::tempdir().unwrap();
    let df_good = tmp.path().join("Containerfile");
    fs::write(
        &df_good,
        format!("FROM ubuntu:22.04@sha256:{}\n", "a".repeat(64)),
    )
    .unwrap();
    assert_eq!(images::validate_dockerfile_pins(&df_good).unwrap().len(), 1);
    let df_bad = tmp.path().join("Containerfile.bad");
    fs::write(&df_bad, "FROM ubuntu:latest\n").unwrap();
    assert!(images::validate_dockerfile_pins(&df_bad).is_err());

    let wf_dir = tmp.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test --frozen\n",
    )
    .unwrap();
    let preview = convert::preview_workflows(tmp.path(), None).unwrap();
    assert_eq!(preview["active"], false);
    assert_eq!(preview["jobs"].as_array().unwrap().len(), 1);

    // Process-group deadline terminates runaway child AND pipe-holding grandchild cleanly.
    let t0 = Instant::now();
    let out = run_with_deadline(
        "sh",
        &["-c".into(), "sleep 40 & echo partial".into()],
        &ProcessOptions {
            timeout: Duration::from_secs(1),
            env: Some(&BTreeMap::new()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "grandchild holding stdout must not block past deadline: {:?}",
        t0.elapsed()
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("partial"));
    assert_eq!(sha256_hex(b"").len(), 64);

    // SubprocessDriverHost fails closed BEFORE calling ready() or claim().
    let cfg = HostConfig {
        origin: "https://tix.example".into(),
        project: "p".into(),
        profile: "listener".into(),
        issuer_profile: "issuer".into(),
        listener: "slot-1".into(),
        generation: 1,
        actor: "npub1".into(),
        audience: "aud".into(),
        state: tmp.path().to_path_buf(),
        root: tmp.path().to_path_buf(),
        enrollment: tmp.path().join("enroll.json"),
        agentd: PathBuf::from("/nonexistent/agentd"),
        tix: PathBuf::from("/nonexistent/tix"),
        review_broker: None,
        container_runtime: None,
        shadow_timing: None,
        source: Some(json!({
            "path": tmp.path().to_string_lossy(),
            "bundle": tmp.path().to_string_lossy(),
        })),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut real_host = SubprocessDriverHost::new(cfg);
    let err = driver::tick(tmp.path(), &mut real_host, false)
        .expect_err("SubprocessDriverHost must fail closed");
    assert_eq!(err.code, "invalid_image");
    assert!(!tmp.path().join("attempt.json").exists());

    // Tab-separated unpinned FROM must fail; chained stage alias must pass.
    let df_tab = tmp.path().join("Containerfile.tab");
    fs::write(&df_tab, "FROM\tubuntu:latest\n").unwrap();
    assert!(images::validate_dockerfile_pins(&df_tab).is_err());
    let df_chain = tmp.path().join("Containerfile.chain");
    fs::write(
        &df_chain,
        format!(
            "FROM ubuntu:22.04@sha256:{} AS base\nFROM base AS build\nFROM build\n",
            "a".repeat(64)
        ),
    )
    .unwrap();
    assert_eq!(
        images::validate_dockerfile_pins(&df_chain).unwrap().len(),
        1
    );

    // Path escape and invalid YAML constructs rejected in convert::preview_workflows.
    assert!(convert::preview_workflows(tmp.path(), Some("../outside.yml")).is_err());
    assert!(
        convert::parse_workflow_yaml_summary(
            "ci.yml",
            "name: x\njobs:\n  a: &anc\n    runs-on: ubuntu-latest\n  b:\n    needs: missing\n"
        )
        .is_err()
    );
    assert!(
        convert::parse_workflow_yaml_summary(
            "ci.yml",
            "name: x\njobs:\n  a:\n    runs-on: ubuntu-latest\n  a:\n    runs-on: ubuntu-latest\n"
        )
        .is_err()
    );
    assert!(
        convert::parse_workflow_yaml_summary(
            "ci.yml",
            "name: x\njobs:\n  a:\n    needs: nonexistent\n"
        )
        .is_err()
    );

    // Archive refuses > 64 redaction literals instead of silently truncating.
    let (_, offer) = sample_offer();
    let too_many: Vec<Vec<u8>> = (0..65).map(|i| format!("sec-{i}").into_bytes()).collect();
    let mut noop = |_: &Value| Ok(json!({}));
    assert!(Archive::new(&offer["assignment"], too_many, &mut noop).is_err());

    // YAML v3 regression suite backed by real unsafe-libyaml event parser.
    for bad in [
        "name: &a.b foo\non: push\n",
        "name: &é foo\non: push\n",
        "name: ! foo\non: push\n",
        "name: !!str bad\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n",
        "name: Flow\non: push\njobs: {a: {needs: nope}, a: {}} # trailing comment\n",
        "name: FlowJob\non: push\njobs:\n  a: {runs-on: x, needs: nope}\n",
        "name: SeqDup\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - {run: a, run: b}\n",
        "name: ArrDup\non: push\nenv: [{A: 1, A: 2}]\n",
        "name: MultiFlowDup\non: push\njobs: {\n  a: {runs-on: x},\n  a: {runs-on: y}\n}\n",
        "name: Apostrophe\non: push\nenv: {B: don't, A: *foo}\n",
        "name: PostBlockAlias\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          echo hi\n        env: *foo\n",
        "name: EnvDup\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      FOO: 1\n      FOO: 2\n",
        "name: QuotedMerge\non: push\njobs:\n  a:\n    \"<<\": {runs-on: ubuntu-latest}\n",
        "name: EmptyNeeds\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    needs:\n",
    ] {
        assert!(
            convert::parse_workflow_yaml_summary("bad.yml", bad).is_err(),
            "expected invalid YAML to be rejected:\n{bad}"
        );
    }
    for good in [
        "name: OK\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo \"x: *foo\"\n",
        "name: Cond\non: push\njobs:\n  a:\n    if: github.ref == 'x' && !cancelled()\n    runs-on: x\n",
        "name: MultiNeeds\non: push\njobs:\n  a:\n    runs-on: x\n  c:\n    runs-on: x\n  b:\n    runs-on: x\n    needs: [a,\n      c]\n",
        "name: EnvNeeds\non: push\nenv:\n  needs: ok\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: ./act\n        with:\n          needs: fine\n",
        "name: DashBlock\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - |\n        *foo\n",
        "name: PlainAmp\non: push\nname2: a &b c\n",
    ] {
        assert!(
            convert::parse_workflow_yaml_summary("good.yml", good).is_ok(),
            "expected valid YAML to be accepted:\n{good}"
        );
    }

    // Transient current() poll error MUST abort tick() with Err, never signing cancelled.
    struct ErrPollHost {
        inner: MockHost,
    }
    impl DriverHost for ErrPollHost {
        fn context(&self) -> &HostContext {
            self.inner.context()
        }
        fn ready(&mut self) -> CiResult<Value> {
            self.inner.ready()
        }
        fn source(&mut self, offer: &Value) -> CiResult<(PathBuf, PathBuf, String, Value)> {
            self.inner.source(offer)
        }
        fn sign_assignment(&mut self, offer: &Value) -> CiResult<Value> {
            self.inner.sign_assignment(offer)
        }
        fn claim(&mut self, signed: &Value) -> CiResult<Value> {
            self.inner.claim(signed)
        }
        fn reserve(&mut self, signed: &Value) -> CiResult<()> {
            self.inner.reserve(signed)
        }
        fn running(&mut self, assignment: &Value) -> CiResult<()> {
            self.inner.running(assignment)
        }
        fn fail(&mut self, assignment: &Value) -> CiResult<()> {
            self.inner.fail(assignment)
        }
        fn finish(&mut self, assignment: &Value) -> CiResult<()> {
            self.inner.finish(assignment)
        }
        fn current(&self, _offer: &Value) -> CiResult<bool> {
            Err(tixology_ci_ops::CiOpsError::retryable(
                "disconnected",
                "transient poll error",
            ))
        }
        fn terminal(&mut self, assignment: &Value, request: &Value) -> CiResult<bool> {
            self.inner.terminal(assignment, request)
        }
        fn post_log(&self, body: &Value) -> CiResult<Value> {
            self.inner.post_log(body)
        }
        fn seal(&mut self, _offer: &Value, _result: &Value, _proof: &Value) -> CiResult<Value> {
            panic!("must never seal a cancelled receipt on transient current() error")
        }
        fn submit(&mut self, receipt: &Value) -> CiResult<Value> {
            self.inner.submit(receipt)
        }
        fn recover_guest(&mut self, run: &str, image: &str, cid: &str) -> CiResult<()> {
            self.inner.recover_guest(run, image, cid)
        }
        fn run_check(
            &self,
            offer: &Value,
            binding: &Value,
            archive: &mut Archive<'_>,
            cancelled: &mut dyn FnMut() -> bool,
            record_guest: &mut dyn FnMut(&str, &str, &str) -> CiResult<()>,
        ) -> CiResult<RunOutcome> {
            self.inner
                .run_check(offer, binding, archive, cancelled, record_guest)
        }
    }
    let poll_tmp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(poll_tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let p_src = poll_tmp.path().join("src");
    let p_bundle = poll_tmp.path().join("bundle");
    fs::create_dir(&p_src).unwrap();
    fs::create_dir(&p_bundle).unwrap();
    let (p_ctx, p_offer) = sample_offer();
    let mut err_host = ErrPollHost {
        inner: MockHost {
            runtime: None,
            shadow: None,
            fail_run: false,
            fail_running: false,
            ctx: p_ctx,
            offer: p_offer,
            source_dir: p_src,
            bundle_dir: p_bundle,
            attempt_path: poll_tmp.path().join("attempt.json"),
            logs: RefCell::new(Vec::new()),
            finished: false,
            sealed: false,
            submitted: Vec::new(),
            recovered: Vec::new(),
            fail_submit_once: false,
            is_cancelled: false,
            updated_cancelled: false,
            saw_guest_persisted_during_run: RefCell::new(false),
        },
    };
    let poll_err = driver::tick(poll_tmp.path(), &mut err_host, false)
        .expect_err("transient current() error must fail tick");
    assert_eq!(poll_err.code, "disconnected");
}

#[test]
fn shadow_timestamps_round_trip() {
    use tixology_ci_ops::migration::shadow_audit::parse_timestamp_ns;

    for utc in [
        "1970-01-01T00:00:00.000000000Z",
        "2000-02-29T23:59:59.123456789Z",
        "9999-12-31T23:59:59.999999999Z",
    ] {
        let ns = parse_timestamp_ns(utc).unwrap() as u128;
        assert_eq!(driver::format_timestamp_ns(ns), utc);
    }
}

#[test]
fn shadow_tick_rows_reconcile_with_inventory() {
    use tixology_ci_ops::migration::shadow_audit::reconcile_observations;

    let cost = json!({
        "rate": 0.42, "currency": "USD", "rate_date": "2026-01-01",
        "fx_cad": 1.25, "fx_source": "fixture", "estimate": false, "uncertainty": "low"
    });
    for (fail_run, fail_running) in [(false, false), (true, false), (false, true)] {
        let failed = fail_run || fail_running;
        let tmp = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let source_dir = tmp.path().join("src");
        let bundle_dir = tmp.path().join("bundle");
        fs::create_dir(&source_dir).unwrap();
        fs::create_dir(&bundle_dir).unwrap();
        let (ctx, mut offer) = sample_offer();
        let pin = json!({
            "repository": "Epiphytic/tixology", "head": "a".repeat(40),
            "tree": "b".repeat(40), "plan_sha256": "c".repeat(64),
            "ticket": "MCI-05b", "revision": 1, "run": "d".repeat(64),
            "attempt": 1, "job": offer["assignment"]["run"],
            "platform": "linux/amd64", "image": offer["assignment"]["binding"]["image"]
        });
        let req = offer["request"].as_object_mut().unwrap();
        for field in [
            "repository",
            "head",
            "tree",
            "plan_sha256",
            "ticket",
            "revision",
        ] {
            req.insert(field.into(), pin[field].clone());
        }
        req.insert("request_id".into(), pin["run"].clone());
        offer["assignment"]["request_sha256"] = json!(ci_lock::digest(&offer["request"]).unwrap());
        let mut host = MockHost {
            runtime: None,
            ctx,
            shadow: Some(driver::ShadowTimingConfig {
                cost: serde_json::from_value(cost.clone()).unwrap(),
                ..Default::default()
            }),
            fail_run,
            fail_running,
            offer,
            source_dir,
            bundle_dir,
            attempt_path: tmp.path().join("attempt.json"),
            logs: RefCell::default(),
            finished: false,
            sealed: false,
            submitted: Vec::new(),
            recovered: Vec::new(),
            fail_submit_once: false,
            is_cancelled: false,
            updated_cancelled: false,
            saw_guest_persisted_during_run: RefCell::default(),
        };
        let result = driver::tick(tmp.path(), &mut host, true);
        assert_eq!(result.is_err(), failed, "{result:?}");
        let events = fs::read_to_string(tmp.path().join("shadow-events.jsonl")).unwrap();
        let costs = fs::read_to_string(tmp.path().join("shadow-costs.jsonl")).unwrap();
        let cost_row: Value = serde_json::from_str(&costs).unwrap();
        for (key, value) in cost.as_object().unwrap() {
            assert_eq!(&cost_row[key], value);
        }
        assert_eq!(cost_row["quantity"].is_null(), failed);
        assert_eq!(cost_row["period"].is_null(), failed);
        let audit = reconcile_observations(
            &[&pin.to_string()],
            &events.lines().collect::<Vec<_>>(),
            &costs.lines().collect::<Vec<_>>(),
        )
        .unwrap();
        for (key, expected) in [
            ("expected", 1),
            ("missing", 0),
            ("partial", usize::from(fail_running)),
            ("invalid", 0),
            ("malformed", 0),
            ("unmatched", 0),
            ("complete_chains", usize::from(!fail_running)),
            ("unknown_slots", usize::from(failed)),
        ] {
            assert_eq!(audit[key], expected, "{key}");
        }
        assert_eq!(
            audit["outcomes"],
            if fail_running {
                json!({})
            } else if fail_run {
                json!({"failure": 1})
            } else {
                json!({"success": 1})
            }
        );
    }
}

struct RuntimeFixture {
    dir: tempfile::TempDir,
    config: Value,
    offer: Value,
    pin: Value,
}

impl RuntimeFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        let source = path.join("src");
        let bundle = path.join("bundle");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&bundle).unwrap();
        fs::write(source.join("input.txt"), "approved input\n").unwrap();
        let (ctx, mut offer) = sample_offer();
        let image = offer["execution"]["image"].clone();
        let spec = json!({
            "version": 1, "image": image, "platform": "linux/amd64",
            "tools": {"cargo": "1.88.0"}, "inputs": ["input.txt"], "fixtures": [],
            "checks": [{"check_id": "unit", "version": "v1", "argv": ["cargo", "check"], "cwd": ".", "timeout": 1}],
            "fetch_refs": []
        });
        let (files, approval) = ci_lock::render_container(&source, &spec).unwrap();
        let lock: Value = serde_json::from_slice(&files["ci.lock.json"]).unwrap();
        for (name, bytes) in files {
            fs::write(bundle.join(name), bytes).unwrap();
        }
        offer["execution"]["approval"] = json!(approval);
        offer["execution_sha256"] = lock["plan_sha256"].clone();
        offer["assignment"]["binding"]["policy_sha256"] = lock["policy_sha256"].clone();
        let pin = json!({
            "repository": "Epiphytic/tixology", "head": "a".repeat(40),
            "tree": "b".repeat(40), "plan_sha256": lock["plan_sha256"],
            "ticket": "MCI-05b", "revision": 1, "run": "d".repeat(64),
            "attempt": 1, "job": offer["assignment"]["run"],
            "platform": "linux/amd64", "image": image
        });
        for field in [
            "repository",
            "head",
            "tree",
            "plan_sha256",
            "ticket",
            "revision",
        ] {
            offer["request"][field] = pin[field].clone();
        }
        offer["request"]["checks"][0]["version"] = json!("v1");
        offer["request"]["checks"][0]["argv"] = json!(["cargo", "check"]);
        offer["request"]["request_id"] = pin["run"].clone();
        offer["request"]["policy_sha256"] = lock["policy_sha256"].clone();
        offer["assignment"]["request_sha256"] = json!(ci_lock::digest(&offer["request"]).unwrap());
        let config = json!({
            "origin": "https://tix.example", "project": ctx.project, "listener": ctx.listener,
            "actor": ctx.actor, "audience": ctx.audience, "generation": ctx.generation,
            "profile": "listener", "issuer_profile": "issuer", "state": path, "root": path,
            "enrollment": path.join("enrollment"), "agentd": "/nonexistent/agentd",
            "tix": "/nonexistent/tix", "container_runtime": path.join("runtime"),
            "source": {
                "path": source, "bundle": bundle, "image": image,
                "image_id": "f".repeat(64),
                "repository": pin["repository"], "head": pin["head"], "tree": pin["tree"],
                "plan_sha256": pin["plan_sha256"], "approval": approval, "tools": spec["tools"]
            }
        });
        Self {
            dir,
            config,
            offer,
            pin,
        }
    }

    fn script(&self, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = PathBuf::from(self.config["container_runtime"].as_str().unwrap());
        fs::write(
            &path,
            format!("#!/bin/sh\ncd -- \"$(dirname -- \"$0\")\" || exit 91\n{body}\n"),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn host(&self) -> SubprocessDriverHost {
        SubprocessDriverHost::new(serde_json::from_value(self.config.clone()).unwrap())
    }

    fn mock_host(&self) -> MockHost {
        let path = self.dir.path();
        let runtime = self.host();
        MockHost {
            ctx: runtime.context().clone(),
            runtime: Some(runtime),
            shadow: None,
            fail_run: false,
            fail_running: false,
            offer: self.offer.clone(),
            source_dir: path.join("src"),
            bundle_dir: path.join("bundle"),
            attempt_path: path.join("attempt.json"),
            logs: RefCell::default(),
            finished: false,
            sealed: false,
            submitted: Vec::new(),
            recovered: Vec::new(),
            fail_submit_once: false,
            is_cancelled: false,
            updated_cancelled: false,
            saw_guest_persisted_during_run: RefCell::default(),
        }
    }

    fn image_row(&self) -> Value {
        json!({
            "Id": self.config["source"]["image_id"],
            "Digest": self.config["source"]["image"].as_str().unwrap().split_once('@').unwrap().1,
            "Os": "linux", "Architecture": "amd64",
        })
    }

    fn write_docker_image_row(&self, repo_digest: &str) {
        let mut row = self.image_row();
        row.as_object_mut().unwrap().remove("Digest");
        row["RepoDigests"] = json!([repo_digest]);
        fs::write(self.dir.path().join("image.json"), json!([row]).to_string()).unwrap();
    }

    fn run_check(&self, post: &mut dyn FnMut(&Value) -> CiResult<Value>) -> CiResult<RunOutcome> {
        let mut archive = Archive::new(&self.offer["assignment"], vec![], post)?;
        let outcome = self.host().run_check(
            &self.offer,
            &self.binding(),
            &mut archive,
            &mut || false,
            &mut |_, _, _| Ok(()),
        )?;
        archive.finish()?;
        Ok(outcome)
    }

    fn binding(&self) -> Value {
        let mut binding = driver::authorize(self.host().context(), &self.offer).unwrap();
        binding["tools"] = self.config["source"]["tools"].clone();
        binding["remaining"] = json!(120);
        binding
    }
}

#[test]
fn runtime_preflight_checks_pins_and_version() {
    let mut fixture = RuntimeFixture::new();
    fixture.script("test \"$1\" = version");
    fixture.host().preflight().unwrap();
    let image = fixture.config["source"]["image"].clone();
    fixture.config["source"]["image_id"] = image;
    fixture.host().preflight().unwrap();
    for invalid in [
        "ubuntu:latest",
        "ubuntu",
        "ghcr.io/org/app:v1",
        "",
        "sha256:abc",
        &format!("sha256:{}", "A".repeat(64)),
    ] {
        fixture.config["source"]["image_id"] = json!(invalid);
        assert_eq!(
            fixture.host().preflight().unwrap_err().code,
            "invalid_image"
        );
    }
    fixture.config["source"]
        .as_object_mut()
        .unwrap()
        .remove("image_id");
    assert_eq!(
        fixture.host().preflight().unwrap_err().code,
        "invalid_image"
    );
    fixture.config["source"]["image_id"] = fixture.config["source"]["image"].clone();
    fixture.script("exit 42");
    assert_eq!(
        fixture.host().preflight().unwrap_err().code,
        "preflight_failed"
    );
    fixture.script("exec /bin/sleep 60");
    let start = Instant::now();
    assert_eq!(
        fixture.host().preflight().unwrap_err().code,
        "preflight_failed"
    );
    assert!(start.elapsed() < Duration::from_secs(15));
    fs::remove_file(fixture.dir.path().join("runtime")).unwrap();
    assert_eq!(
        fixture.host().preflight().unwrap_err().code,
        "preflight_failed"
    );
}

#[test]
fn runtime_prepare_verifies_rendered_bundle() {
    let fixture = RuntimeFixture::new();
    let path = fixture.dir.path();
    let mut host = fixture.host();
    let source = path.join("src");
    let bundle = path.join("bundle");
    let binding = fixture.binding();
    host.prepare(&source, &bundle, &binding).unwrap();
    for (key, value) in [
        ("approval", json!("wrong")),
        ("image", json!("ubuntu:latest")),
    ] {
        let mut invalid = binding.clone();
        invalid[key] = value;
        assert!(host.prepare(&source, &bundle, &invalid).is_err());
    }
    let lock_path = bundle.join("ci.lock.json");
    let original = fs::read(&lock_path).unwrap();
    let mut lock: Value = serde_json::from_slice(&original).unwrap();
    lock["policy"]["network"] = json!("host");
    fs::write(&lock_path, ci_lock::encode(&lock).unwrap()).unwrap();
    assert!(host.prepare(&source, &bundle, &binding).is_err());
    fs::write(&lock_path, original).unwrap();
    fs::write(bundle.join("extra"), "").unwrap();
    assert!(host.prepare(&source, &bundle, &binding).is_err());
}

#[test]
fn runtime_prepare_requires_complete_binding() {
    let fixture = RuntimeFixture::new();
    let source = fixture.dir.path().join("src");
    let bundle = fixture.dir.path().join("bundle");
    let mut host = fixture.host();
    let mut accepted = Vec::new();
    for key in [
        "execution_sha256",
        "tools",
        "remaining",
        "check_id",
        "version",
        "argv",
    ] {
        for remove in [true, false] {
            let mut binding = fixture.binding();
            let fields = if ["check_id", "version", "argv"].contains(&key) {
                &mut binding["request_check"]
            } else {
                &mut binding
            };
            if remove {
                fields.as_object_mut().unwrap().remove(key);
            } else {
                fields[key] = if key == "remaining" {
                    json!(120.5)
                } else {
                    Value::Null
                };
            }
            if host.prepare(&source, &bundle, &binding).is_ok() {
                accepted.push((key, remove));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted incomplete bindings: {accepted:?}"
    );
}

fn fixture_log_reply(log: &Value) -> CiResult<Value> {
    Ok(json!({
        "next_position": log["position"].as_u64().unwrap_or(0) + 1,
        "archive": {"complete": true},
        "archive_key_version": 1,
    }))
}

fn write_runtime_script(fixture: &RuntimeFixture, start: &str, inspect: &str) {
    fixture.script(&format!(
        r#"
case "$1" in
version) exit 0 ;;
image)
    test "$2" = inspect && test "$3" = '{}' || exit 91
    /bin/cat image.json ;;
create)
    printf '%s
' "$@" > args
    echo {} ;;
start) /bin/cat >/dev/null; {start} ;;
inspect) {inspect} ;;
rm) printf '%s
' "$@" > rm-args ;;
*) exit 99 ;;
esac
"#,
        fixture.config["source"]["image_id"].as_str().unwrap(),
        "e".repeat(64),
    ));
    fs::write(
        fixture.dir.path().join("image.json"),
        json!([fixture.image_row()]).to_string(),
    )
    .unwrap();
}

const HEALTHY_STATE: &str = r#"echo '{"OOMKilled":false,"Error":"","Running":false,"ExitCode":0}'"#;

#[test]
fn runtime_creates_by_local_image_id_with_distinct_manifest_digest() {
    let fixture = RuntimeFixture::new();
    assert_ne!(fixture.image_row()["Id"], fixture.image_row()["Digest"]);
    write_runtime_script(&fixture, "exit 0", HEALTHY_STATE);
    let outcome = fixture.run_check(&mut fixture_log_reply).unwrap();
    assert_eq!(outcome.result, "passed");
    let args = fs::read_to_string(fixture.dir.path().join("args")).unwrap();
    assert!(
        args.lines()
            .any(|arg| arg == fixture.config["source"]["image_id"])
    );
}

#[test]
fn runtime_rejects_image_inspection_mismatches_before_create() {
    let fixture = RuntimeFixture::new();
    write_runtime_script(&fixture, "exit 0", HEALTHY_STATE);
    let mut accepted = Vec::new();
    for (key, value) in [
        ("Id", json!(format!("sha256:{}", "1".repeat(64)))),
        ("Digest", json!(format!("sha256:{}", "2".repeat(64)))),
        ("Os", json!("windows")),
        ("Architecture", json!("arm64")),
    ] {
        let mut row = fixture.image_row();
        row[key] = value;
        fs::write(
            fixture.dir.path().join("image.json"),
            json!([row]).to_string(),
        )
        .unwrap();
        match fixture.run_check(&mut fixture_log_reply) {
            Err(err) => assert_eq!(err.code, "invalid_image"),
            Ok(_) => accepted.push(key),
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted image mismatches: {accepted:?}"
    );
    assert!(!fixture.dir.path().join("args").exists());
}

#[test]
fn runtime_uses_docker_and_podman_flags() {
    for (runtime, podman) in [("fake-docker", false), ("fake-podman", true)] {
        let mut fixture = RuntimeFixture::new();
        let path = fixture.dir.path();
        fixture.config["container_runtime"] = json!(path.join(runtime));
        write_runtime_script(&fixture, "exit 0", HEALTHY_STATE);
        if !podman {
            fixture.write_docker_image_row(fixture.config["source"]["image"].as_str().unwrap());
        }
        assert_eq!(
            fixture.run_check(&mut fixture_log_reply).unwrap().result,
            "passed"
        );
        let args = fs::read_to_string(path.join("args")).unwrap();
        let rm = fs::read_to_string(path.join("rm-args")).unwrap();
        assert_eq!(
            args.lines().any(|arg| arg.starts_with("--http-proxy")),
            podman
        );
        assert_eq!(args.lines().any(|arg| arg.starts_with("--timeout")), podman);
        let expected_rm = if podman {
            "rm\n--force\n--time=0\n--volumes\n"
        } else {
            "rm\n--force\n--volumes\n"
        };
        assert_eq!(rm, format!("{expected_rm}{}\n", "e".repeat(64)));
        assert!(args.lines().any(|arg| arg == "--log-driver=none"));
        if podman {
            assert!(args.lines().any(|arg| arg == "--http-proxy=false"));
            assert!(args.lines().any(|arg| arg == "--timeout=1"));
        }
    }
}

#[test]
fn runtime_rejects_docker_repo_digest_mismatch_before_create() {
    let mut fixture = RuntimeFixture::new();
    let path = fixture.dir.path();
    fixture.config["container_runtime"] = json!(path.join("fake-docker"));
    write_runtime_script(&fixture, "exit 0", HEALTHY_STATE);
    fixture.write_docker_image_row(&format!("example.test/check@sha256:{}", "2".repeat(64)));

    let err = fixture.run_check(&mut fixture_log_reply).err().unwrap();
    assert_eq!(err.code, "invalid_image");
    assert!(!path.join("args").exists());
}

#[test]
fn runtime_authenticates_check_exit_status_and_strips_marker() {
    let cases = [
        (
            "inspect failure",
            "exit 125",
            "exit 1",
            "infrastructure_error",
            -1,
            None,
        ),
        (
            "state mismatch",
            r#"printf '\000TIXSIG\000' >&2; exit 7"#,
            HEALTHY_STATE,
            "infrastructure_error",
            -1,
            None,
        ),
        (
            "success state mismatch",
            "exit 0",
            r#"echo '{"OOMKilled":false,"Error":"","Running":false,"ExitCode":7}'"#,
            "infrastructure_error",
            -1,
            None,
        ),
        (
            "bootstrap failure",
            "echo bootstrap >&2; exit 7",
            r#"echo '{"OOMKilled":false,"Error":"","Running":false,"ExitCode":7}'"#,
            "infrastructure_error",
            -1,
            None,
        ),
        (
            "check failure",
            r#"printf 'check stderr\000TIXSIG\000' >&2; exit 7"#,
            r#"echo '{"OOMKilled":false,"Error":"","Running":false,"ExitCode":7}'"#,
            "failed",
            7,
            None,
        ),
        (
            "signal",
            r#"printf 'check stderr\000TIXSIG\011' >&2; exit 137"#,
            r#"echo '{"OOMKilled":false,"Error":"","Running":false,"ExitCode":137}'"#,
            "failed",
            -1,
            Some("SIGKILL"),
        ),
    ];
    let mut mismatches = Vec::new();
    for (label, start, inspect, result, exit_code, signal) in cases {
        let fixture = RuntimeFixture::new();
        write_runtime_script(&fixture, start, inspect);
        let mut stderr = Vec::new();
        let outcome = fixture
            .run_check(&mut |log| {
                if log["stream"] == "stderr"
                    && let Some(data) = log["data"].as_str()
                {
                    stderr.extend(
                        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data)
                            .unwrap(),
                    );
                }
                fixture_log_reply(log)
            })
            .unwrap();
        let actual = (
            outcome.result.as_str(),
            outcome.exit_code,
            outcome.signal.as_deref(),
        );
        if actual != (result, exit_code, signal)
            || stderr.windows(7).any(|bytes| bytes == b"\0TIXSIG")
        {
            mismatches.push((label, outcome.to_json(), stderr));
        } else if signal.is_some() {
            assert_eq!(outcome.to_json().get("exit_code"), Some(&Value::Null));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:?}");
}

#[test]
fn runtime_capture_overflow_never_finishes_or_seals_archive() {
    let fixture = RuntimeFixture::new();
    write_runtime_script(
        &fixture,
        "/bin/dd if=/dev/zero bs=1048576 count=5 2>/dev/null",
        HEALTHY_STATE,
    );
    let mut host = fixture.mock_host();
    let result = driver::tick(fixture.dir.path(), &mut host, true);
    assert!(fixture.dir.path().join("rm-args").exists());
    assert!(
        host.logs
            .borrow()
            .iter()
            .all(|log| log["action"] != "finish")
    );
    assert!(!host.sealed);
    assert!(host.submitted.is_empty());
    let err = result.unwrap_err();
    assert_eq!(err.code, "infrastructure_error");
    assert_eq!(err.message, "container output exceeded capture limit");
}

#[test]
fn runtime_executes_and_cleans_up_checks() {
    const CHILD: &str = "CI_OPS_RUNTIME_TEST_CHILD";
    const HOST_SECRET: &str = "runtime-test-host-secret";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime_executes_and_cleans_up_checks",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("HOME", "/runtime-test-host-home")
            .env("SSH_AUTH_SOCK", HOST_SECRET)
            .env("AWS_ACCESS_KEY_ID", HOST_SECRET)
            .env("GH_TOKEN", HOST_SECRET)
            .env("GITHUB_TOKEN", HOST_SECRET)
            .env("TIX_TEST_SECRET", HOST_SECRET)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let fixture = RuntimeFixture::new();
    let cid = "e".repeat(64);
    let run = fixture.offer["assignment"]["run"].as_str().unwrap();
    let name = format!("tix-ci-{}", &run[..32]);
    let path = fixture.dir.path();
    fixture.script(&format!(
        r#"
case "$1" in
version) exit 0 ;;
image) echo '{image_rows}' ;;
create)
    printf '%s\n' "$@" > args
    /usr/bin/env > runtime-env
    if test -f attempt.json; then cp attempt.json create-attempt; fi
    echo {cid} ;;
start)
    if test -f attempt.json; then cp attempt.json start-attempt; fi
    /bin/cat > snapshot.tar
    if test -f timeout; then exec /bin/sleep 60; fi
    echo 'stdout SECRET_12345'
    echo 'stderr SECRET_12345' >&2
    if test -f fail; then printf '\000TIXSIG\000' >&2; exit 7; fi ;;
inspect)
    status=0
    if test -f fail; then status=7; fi
    printf '{{"OOMKilled":false,"Error":"","Running":false,"ExitCode":%s}}\n' "$status" ;;
rm) printf '%s\n' "$@" > rm-args ;;
*) exit 99 ;;
esac
"#,
        image_rows = json!([fixture.image_row()]),
    ));
    let mut host = fixture.mock_host();
    driver::tick(path, &mut host, true).unwrap().unwrap();
    for (file, expected) in [("create-attempt", name.as_str()), ("start-attempt", &cid)] {
        let entry: Value = serde_json::from_slice(&fs::read(path.join(file)).unwrap()).unwrap();
        assert_eq!(
            entry["guest"],
            json!([run, fixture.config["source"]["image_id"], expected])
        );
    }
    let args = fs::read_to_string(path.join("args")).unwrap();
    for flag in [
        "--network=none",
        "--read-only",
        "--pull=never",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=1001:1001",
        "HOME=/home/ci",
    ] {
        assert!(args.lines().any(|arg| arg == flag), "{flag}");
    }
    assert!(args.contains("/usr/bin/env -i"));
    assert!(args.contains("/usr/bin/python3\n-I\n-c\nimport os, subprocess, sys"));
    assert!(args.ends_with("\ncargo\ncheck\n"));
    assert!(!args.contains("SSH_AUTH_SOCK"));
    assert!(!args.contains(HOST_SECRET));
    assert!(!args.contains("/runtime-test-host-home"));
    let runtime_env = fs::read_to_string(path.join("runtime-env")).unwrap();
    assert!(
        runtime_env
            .lines()
            .any(|line| line == "HOME=/runtime-test-host-home")
    );
    assert!(!runtime_env.contains(HOST_SECRET));
    for name in runtime_env
        .lines()
        .filter_map(|line| line.split_once('=').map(|(key, _)| key))
    {
        assert!(
            [
                "PATH",
                "LANG",
                "TMPDIR",
                "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS",
                "HOME",
                "PWD",
                "OLDPWD",
                "SHLVL",
                "_"
            ]
            .contains(&name),
            "{name}"
        );
    }
    let tar = std::process::Command::new("/usr/bin/tar")
        .arg("-xOf")
        .arg(path.join("snapshot.tar"))
        .arg("input.txt")
        .output()
        .unwrap();
    assert!(tar.status.success());
    assert_eq!(tar.stdout, b"approved input\n");
    for stream in ["stdout", "stderr"] {
        let logs = host.logs.borrow();
        let chunk = logs
            .iter()
            .filter_map(|log| log["data"].as_str())
            .map(|data| {
                let bytes =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data)
                        .unwrap();
                String::from_utf8(bytes).unwrap()
            })
            .find(|data| data.contains(stream))
            .unwrap();
        assert!(chunk.contains("[REDACTED]"));
        assert!(!chunk.contains("SECRET_12345"));
    }
    let audit = tixology_ci_ops::migration::shadow_audit::reconcile_observations_bytes(
        &[fixture.pin.to_string().as_bytes()],
        &fs::read_to_string(path.join("shadow-events.jsonl"))
            .unwrap()
            .lines()
            .map(str::as_bytes)
            .collect::<Vec<_>>(),
        &fs::read_to_string(path.join("shadow-costs.jsonl"))
            .unwrap()
            .lines()
            .map(str::as_bytes)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(audit["outcomes"], json!({"success": 1}));
    let expected_rm = format!("rm\n--force\n--time=0\n--volumes\n{cid}\n");
    assert_eq!(
        fs::read_to_string(path.join("rm-args")).unwrap(),
        expected_rm
    );

    for (marker, result, exit_code) in [("fail", "failed", 7), ("timeout", "timeout", -1)] {
        fs::write(path.join(marker), "").unwrap();
        fs::remove_file(path.join("rm-args")).unwrap();
        let mut post = |_: &Value| Ok(json!({"next_position": 1}));
        let mut archive = Archive::new(&fixture.offer["assignment"], vec![], &mut post).unwrap();
        let start = Instant::now();
        let outcome = fixture
            .host()
            .run_check(
                &fixture.offer,
                &fixture.binding(),
                &mut archive,
                &mut || false,
                &mut |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(outcome.result, result);
        assert_eq!(outcome.exit_code, exit_code);
        assert_eq!(outcome.signal, None);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(
            fs::read_to_string(path.join("rm-args")).unwrap(),
            expected_rm
        );
        fs::remove_file(path.join(marker)).unwrap();
    }
}

#[test]
fn runtime_recovery_checks_identity_and_proves_absence() {
    let fixture = RuntimeFixture::new();
    let mut host = fixture.host();
    let run = fixture.offer["assignment"]["run"].as_str().unwrap();
    let image = fixture.config["source"]["image_id"].as_str().unwrap();
    let name = format!("tix-ci-{}", &run[..32]);
    let cid = "e".repeat(64);
    let path = fixture.dir.path();
    fixture.script(
        r#"
case "$1" in
container) /bin/cat inspection.json ;;
ps) /bin/cat containers ;;
rm) printf '%s\n' "$@" > removed ;;
*) exit 99 ;;
esac
"#,
    );
    let rows = json!([{"Name": format!("/{name}"), "Id": cid, "Image": image, "Config": {"Labels": {"tix.ci.run": run}}}]);
    let inspection = path.join("inspection.json");
    let removed = path.join("removed");
    fs::write(&inspection, rows.to_string()).unwrap();
    for target in [&name, &cid] {
        host.recover_guest(run, image, target).unwrap();
        assert_eq!(
            fs::read_to_string(&removed).unwrap(),
            format!("rm\n--force\n--time=0\n--volumes\n{cid}\n")
        );
        fs::remove_file(&removed).unwrap();
    }
    for mismatch_image in [false, true] {
        let mut invalid = rows.clone();
        if mismatch_image {
            invalid[0]["Image"] = json!("a".repeat(64));
        } else {
            invalid[0]["Config"]["Labels"]["tix.ci.run"] = json!("f".repeat(64));
        }
        fs::write(&inspection, invalid.to_string()).unwrap();
        assert!(host.recover_guest(run, image, &name).is_err());
        assert!(!removed.exists());
    }
    fs::remove_file(inspection).unwrap();
    assert!(host.recover_guest(run, image, &name).is_err());
    fs::write(path.join("containers"), format!("{cid} {name}\n")).unwrap();
    assert!(host.recover_guest(run, image, &name).is_err());
    fs::write(path.join("containers"), format!("{cid} {name}-other\n")).unwrap();
    host.recover_guest(run, image, &name).unwrap();
    assert!(!removed.exists());
}
