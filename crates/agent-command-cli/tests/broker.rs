use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CLI: &str = env!("CARGO_BIN_EXE_tix-agent-command");
const ISSUER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TARGET: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const GENERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EXPIRES: u64 = 1_800_000_000_000;
const BASE: &str = "/tasks/task/managed-commands";

struct Fixture {
    _temp: tempfile::TempDir,
    dir: PathBuf,
    policy: PathBuf,
    payload: PathBuf,
    result: PathBuf,
}

impl Fixture {
    fn new(actor: &str) -> Self {
        let temp = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::var_os("HOME").unwrap())
            .unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let policy = dir.join("policy.json");
        let payload = dir.join("payload.txt");
        let result = dir.join("result.txt");
        let tix = dir.join("tix");
        write_json(
            &policy,
            &json!({
                "origin": "http://127.0.0.1:8888",
                "project": "fleet",
                "task": "task",
                "profile": "fixture",
                "tix": tix,
                "grant": "grant",
                "issuer": ISSUER,
                "target": TARGET,
                "command": "check",
                "audience": "worker",
                "generation": GENERATION,
                "actor": actor,
            }),
        );
        write(&payload, b"payload\n", 0o600);
        write(&result, b"result\n", 0o600);
        let key = if actor == "issuer" { ISSUER } else { TARGET };
        write(&tix, format!(r#"#!/bin/sh
test "$1 $2 $3 $4 $5 $6 $7" = '--origin http://127.0.0.1:8888 --project fleet --profile fixture --identity-file' || exit 7
test "$(cat "$8")" = '{{"profile":"fixture","public_key":"{key}"}}' || exit 8
test -z "$TIXOLOGY_SECRET_KEY" && test "$TIXOLOGY_RECOVERY_BUDGET_MS" = 0 || exit 9
shift 8
case "$1" in
  pubkey)
    if test -f changed-key; then printf '%s\n' 'other'; else printf '%s\n' '{key}'; fi
    ;;
  request)
    printf '%s %s\n' "$2" "$3" >>requests
    if test "$2" = POST; then
      test "$4 $5" = '--json -' || exit 10
      cat >request.json
    fi
    if test -f unknown; then
      printf '%s\n' 'unverified-body'
      printf '%s\n' 'tix: request outcome unknown: HTTP 409 Conflict' 'broker-private-diagnostic' >&2
      exit 3
    fi
    if test -f denied; then
      printf '%s\n' 'tix: HTTP 403 Forbidden' 'broker-private-diagnostic' >&2
      exit 1
    fi
    if test -f stall; then sleep 10; fi
    if test -f oversized; then cat /dev/zero; fi
    count=$(wc -l <requests | tr -d ' ')
    if test -f "response-$count.json"; then cat "response-$count.json"; else cat response.json; fi
    ;;
  *) exit 11 ;;
esac
"#).as_bytes(), 0o700);
        Self {
            _temp: temp,
            dir,
            policy,
            payload,
            result,
        }
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(CLI);
        command
            .arg("--policy")
            .arg(&self.policy)
            .env("TIXOLOGY_SECRET_KEY", "fixture-only");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cli().args(args).output().unwrap()
    }

    fn send(&self) -> Output {
        self.run(&[
            "send",
            "operation",
            "--payload-file",
            self.payload.to_str().unwrap(),
            "--expires-at",
            &EXPIRES.to_string(),
        ])
    }

    fn reply(&self, record: &Value) {
        write_json(&self.dir.join("response.json"), record);
    }

    fn requests(&self) -> String {
        fs::read_to_string(self.dir.join("requests")).unwrap_or_default()
    }

    fn body(&self) -> Value {
        serde_json::from_slice(&fs::read(self.dir.join("request.json")).unwrap()).unwrap()
    }
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn record(state: &str, version: u64, payload: &str, result: Option<&str>) -> Value {
    json!({
        "grant": "grant", "issuer": ISSUER, "target": TARGET, "audience": "worker",
        "command": "check", "generation": GENERATION, "operation": "operation",
        "expires_at": EXPIRES, "payload": payload, "digest": digest(payload),
        "version": version, "state": state, "result": result, "updated_at": EXPIRES - 50,
    })
}

fn write(path: &Path, contents: &[u8], mode: u32) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn write_json(path: &Path, value: &Value) {
    write(path, &serde_json::to_vec(value).unwrap(), 0o600);
}

fn succeeded(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn rejected(output: Output) {
    assert!(
        !output.status.success(),
        "unexpected stdout: {:?}",
        output.stdout
    );
    assert!(output.stdout.is_empty());
}

fn uncertain(output: Output) {
    let error = str::from_utf8(&output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(4), "{error}");
    assert!(output.stdout.is_empty());
    assert!(error.contains("outcome unknown"));
    assert!(error.contains("result operation"));
    assert!(!error.contains("broker-private-diagnostic"));
    assert!(!error.contains("unverified-body"));
}

#[test]
fn distinguishes_uncertain_post_from_definitive_refusal_without_replay() {
    let f = Fixture::new("issuer");
    write(&f.dir.join("unknown"), b"", 0o600);
    uncertain(f.send());
    assert_eq!(f.requests(), format!("POST {BASE}\n"));

    fs::remove_file(f.dir.join("unknown")).unwrap();
    write(&f.dir.join("denied"), b"", 0o600);
    let refusal = f.send();
    assert_eq!(refusal.status.code(), Some(1));
    let stderr = str::from_utf8(&refusal.stderr).unwrap();
    assert!(stderr.contains("HTTP 403"));
    assert!(!stderr.contains("outcome unknown"));
    assert!(!stderr.contains("broker-private-diagnostic"));
    assert_eq!(f.requests(), format!("POST {BASE}\nPOST {BASE}\n"));
}

#[test]
fn treats_post_timeout_as_uncertain_and_preserves_read_failure_exit() {
    let f = Fixture::new("issuer");
    write(&f.dir.join("stall"), b"", 0o600);
    let start = Instant::now();
    uncertain(f.run(&[
        "--timeout-ms",
        "150",
        "send",
        "operation",
        "--payload-file",
        f.payload.to_str().unwrap(),
        "--expires-at",
        &EXPIRES.to_string(),
    ]));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(f.requests(), format!("POST {BASE}\n"));
    assert_eq!(
        f.run(&["--timeout-ms", "150", "result", "operation"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn malformed_successful_post_response_is_uncertain() {
    let f = Fixture::new("issuer");
    write(&f.dir.join("response.json"), b"unverified-body", 0o600);
    uncertain(f.send());
    f.reply(&record("submitted", 1, "unverified-body", None));
    uncertain(f.send());
    assert_eq!(f.requests(), format!("POST {BASE}\nPOST {BASE}\n"));
}

#[test]
fn submission_hashes_exact_bytes_and_sends_only_broker_fields() {
    let f = Fixture::new("issuer");
    // Most of this JSON representation is escaped, so the POST exercises
    // partial pipe writes without putting the payload on a command line.
    let payload = format!("{}$(touch child-ran)🪺\n", "\0".repeat(2000));
    write(&f.payload, payload.as_bytes(), 0o600);
    let reply = record("submitted", 1, &payload, None);
    f.reply(&reply);
    assert_eq!(succeeded(f.send()), reply);
    assert_eq!(f.requests(), format!("POST {BASE}\n"));
    assert_eq!(f.body()["payload"], payload);
    assert_eq!(f.body()["digest"], digest(&payload));
    assert_eq!(f.body().as_object().unwrap().len(), 10);
    assert!(!f.dir.join("child-ran").exists());
}

#[test]
fn record_validation_rejects_payload_scope_operation_and_shape_substitution() {
    let f = Fixture::new("issuer");
    let baseline = record("submitted", 1, "payload\n", None);
    for (field, value) in [
        ("payload", json!("changed")),
        ("operation", json!("other-op")),
        ("grant", json!("other-grant")),
        ("generation", json!("0".repeat(64))),
        ("issuer", json!("0".repeat(64))),
        ("target", json!("0".repeat(64))),
        ("audience", json!("other")),
        ("command", json!("other")),
        ("version", json!(0)),
        ("state", json!("unknown")),
        ("extra", json!(true)),
    ] {
        let mut changed = baseline.clone();
        changed[field] = value;
        f.reply(&changed);
        rejected(f.run(&["result", "operation"]));
    }
    let mut omitted = baseline;
    omitted.as_object_mut().unwrap().remove("result");
    f.reply(&omitted);
    rejected(f.run(&["result", "operation"]));
}

#[test]
fn transition_confirms_expected_state_result_version_and_digest() {
    let f = Fixture::new("target");
    let expected = digest("payload\n");
    let action = [
        "finish",
        "operation",
        "--version",
        "3",
        "--digest",
        &expected,
        "--outcome",
        "succeeded",
        "--result-file",
        f.result.to_str().unwrap(),
    ];
    let verified = record("succeeded", 4, "payload\n", Some("result\n"));
    f.reply(&verified);
    assert_eq!(succeeded(f.run(&action)), verified);
    assert_eq!(f.requests(), format!("POST {BASE}/operation/finish\n"));
    assert_eq!(
        f.body(),
        json!({
            "grant": "grant", "generation": GENERATION, "digest": expected, "version": 3,
            "result": "result\n", "success": true
        })
    );
    for different in [
        record("failed", 4, "payload\n", Some("result\n")),
        record("succeeded", 5, "payload\n", Some("result\n")),
        record("succeeded", 4, "different", Some("result\n")),
        record("succeeded", 4, "payload\n", Some("changed")),
    ] {
        f.reply(&different);
        uncertain(f.run(&action));
    }
    rejected(f.run(&[
        "cancel",
        "operation",
        "--version",
        "3",
        "--digest",
        &expected,
    ]));
    assert_eq!(f.requests().lines().count(), 5);
}

#[test]
fn pending_filters_unrelated_grants_and_requires_active_target_records() {
    let f = Fixture::new("target");
    let current = record("accepted", 2, "payload\n", None);
    let mut unrelated = current.clone();
    unrelated["grant"] = json!("other-grant");
    unrelated["operation"] = json!("other-operation");
    f.reply(&json!({"items":[current, unrelated]}));
    assert_eq!(succeeded(f.run(&["pending"])), json!({"items":[current]}));
    f.reply(&json!({"items":[record("cancelled", 2, "payload\n", None)]}));
    rejected(f.run(&["pending"]));
}

#[test]
fn pending_retains_full_backlog_with_maximum_json_escape_overhead() {
    let f = Fixture::new("target");
    let payload = "\0".repeat(2048);
    let items: Vec<_> = (1..=32)
        .map(|number| {
            let mut item = record("submitted", 1, &payload, None);
            item["operation"] = json!(format!("operation-{number}"));
            item
        })
        .collect();
    let backlog = json!({"items": items});
    let encoded = serde_json::to_vec(&backlog).unwrap();
    assert!(encoded.len() >= 32 * 2048 * 6);
    f.reply(&backlog);
    let start = Instant::now();
    assert_eq!(succeeded(f.run(&["pending"])), backlog);
    eprintln!(
        "Validated 32 payloads of 2048 bytes, {} JSON bytes, in {:?}",
        encoded.len(),
        start.elapsed()
    );
}

#[test]
fn follow_uses_a_bounded_budget_and_accepts_projected_fence_loss() {
    let f = Fixture::new("target");
    let running = record("running", 3, "payload\n", None);
    f.reply(&running);
    let limited = f.run(&["follow", "operation", "--attempts", "1"]);
    assert_eq!(limited.status.code(), Some(3));
    assert_eq!(
        serde_json::from_slice::<Value>(&limited.stdout).unwrap(),
        running
    );
    assert_eq!(f.requests().lines().count(), 1);

    write_json(&f.dir.join("response-2.json"), &running);
    let projected = record("outcome_unknown", 3, "payload\n", None);
    write_json(&f.dir.join("response-3.json"), &projected);
    let terminal = f.run(&[
        "follow",
        "operation",
        "--attempts",
        "3",
        "--interval-ms",
        "250",
    ]);
    assert_eq!(succeeded(terminal), projected);
    assert_eq!(f.requests().lines().count(), 3);
}

#[test]
fn follow_accepts_rejection_after_acceptance() {
    let f = Fixture::new("target");
    let accepted = record("accepted", 2, "payload\n", None);
    let rejected = record("rejected", 3, "payload\n", Some("later declined"));
    write_json(&f.dir.join("response-1.json"), &accepted);
    write_json(&f.dir.join("response-2.json"), &rejected);
    let output = f.run(&[
        "follow",
        "operation",
        "--attempts",
        "2",
        "--interval-ms",
        "250",
    ]);
    assert_eq!(succeeded(output), rejected);
    assert_eq!(
        f.requests(),
        format!("GET {BASE}/operation\nGET {BASE}/operation\n")
    );
}

#[test]
fn synchronous_send_submits_once_and_returns_the_terminal_record() {
    let f = Fixture::new("issuer");
    let submitted = record("submitted", 1, "payload\n", None);
    let finished = record("succeeded", 4, "payload\n", Some("finished"));
    write_json(&f.dir.join("response-1.json"), &submitted);
    write_json(&f.dir.join("response-2.json"), &finished);
    let output = f.run(&[
        "send",
        "operation",
        "--payload-file",
        f.payload.to_str().unwrap(),
        "--expires-at",
        &EXPIRES.to_string(),
        "--follow",
    ]);
    assert_eq!(succeeded(output), finished);
    assert_eq!(f.requests(), format!("POST {BASE}\nGET {BASE}/operation\n"));
}

#[test]
fn denies_unpinned_reader_and_bounds_transport() {
    let f = Fixture::new("issuer");
    write(&f.dir.join("changed-key"), b"", 0o600);
    rejected(f.run(&["result", "operation"]));
    assert!(f.requests().is_empty());
    fs::remove_file(f.dir.join("changed-key")).unwrap();
    write(&f.dir.join("stall"), b"", 0o600);
    let start = Instant::now();
    rejected(f.run(&["--timeout-ms", "150", "result", "operation"]));
    assert!(start.elapsed() < Duration::from_secs(2));
    fs::remove_file(f.dir.join("stall")).unwrap();
    write(&f.dir.join("oversized"), b"", 0o600);
    rejected(f.run(&["result", "operation"]));
    assert_eq!(f.requests().lines().count(), 2);
}

#[test]
fn rejects_unsafe_policy_and_action_id_before_contacting_broker() {
    let f = Fixture::new("issuer");
    rejected(f.run(&["result", "outside/path"]));
    fs::set_permissions(&f.policy, Permissions::from_mode(0o644)).unwrap();
    rejected(f.run(&["result", "operation"]));
    assert!(f.requests().is_empty());
}
