use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_identity::{
    managed_stream::{EventKind, EventRecord, EventReference, sign_event},
    public_key,
};

const CLI: &str = env!("CARGO_BIN_EXE_tix-agent-router");

struct Fixture {
    _temporary: tempfile::TempDir,
    directory: PathBuf,
    state: PathBuf,
    key: String,
    public: String,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::var_os("HOME").unwrap())
            .unwrap();
        let directory = temporary.path().canonicalize().unwrap();
        let state = directory.join("state");
        let tix = directory.join("tix");
        let key = format!("{:064x}", 1);
        let public = public_key(&key).unwrap();
        write(
            &tix,
            format!(
                r#"#!/bin/sh
cat >/dev/null
shift 8
case "$1" in
  pubkey)
    if test -f bad-key; then printf '%064d\n' 0; else printf '%s\n' '{public}'; fi
    ;;
  request)
    printf '%s\n' "$3" >>requests
    if test -f fault; then printf 'tix: '; cat fault; exit 1; fi >&2
    if test -f gate; then touch entered; while test -f gate; do sleep 0.05; done; fi
    case "$3" in
      *'&after='*) cat tail.json ;;
      *) cat first.json ;;
    esac
    ;;
  *) exit 1 ;;
esac
"#,
            )
            .as_bytes(),
            0o700,
        );
        let selector = json!({
            "role": "worker", "project": "fleet", "workflow": null, "task": "task",
            "supervisor": null, "lifecycle": "ready"
        });
        write(
            &directory.join("context.json"),
            &serde_json::to_vec(&selector).unwrap(),
            0o600,
        );
        write(
            &directory.join("policy.json"),
            &serde_json::to_vec(&json!({
                "origin": "http://127.0.0.1:8080",
                "profile": "reader",
                "tix": tix,
                "pin": {
                    "project": "fleet", "task": "task", "publisher": public, "reader": public,
                    "generation": 1, "selector": selector
                }
            }))
            .unwrap(),
            0o600,
        );
        let f = Self {
            _temporary: temporary,
            directory,
            state,
            key,
            public,
        };
        let policy = f.directory.join("policy.json");
        f.command(&["init", "--policy", policy.to_str().unwrap()]);
        f
    }

    fn cli(&self) -> Command {
        let mut cli = Command::new(CLI);
        cli.arg("--state").arg(&self.state);
        cli
    }

    fn command(&self, arguments: &[&str]) -> Value {
        json_output(self.cli().args(arguments).output().unwrap())
    }

    fn poll(&self) -> Value {
        let path = self.directory.join("context.json");
        self.command(&["poll", "--context", path.to_str().unwrap()])
    }

    fn page(&self, sequence: u64, more: bool) -> Value {
        let expires_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60000;
        let event = sign_event(
            &self.key,
            EventRecord {
                version: 1,
                project: "fleet".into(),
                task: "task".into(),
                publisher: self.public.clone(),
                generation: 1,
                sequence,
                operation_key: format!("event-{sequence}"),
                expires_at,
                reference: EventReference {
                    kind: EventKind::Comment,
                    id: format!("comment-{sequence}"),
                },
                payload_digest: [0; 32],
            },
        )
        .unwrap();
        let hash = Sha256::new()
            .chain_update(b"tixology-managed-stream-cursor-v1\0")
            .chain_update(json!(["fleet", self.public, "task", self.public, 1]).to_string())
            .finalize();
        json!({"type":"replay","cursor":format!("v1.{sequence}.{hash:x}"),"events":[event],"more": more})
    }

    fn payload(&self, name: &str, value: Value) {
        write(
            &self.state.join(name),
            &serde_json::to_vec(&value).unwrap(),
            0o600,
        );
    }

    fn requests(&self) -> usize {
        fs::read_to_string(self.state.join("requests")).map_or(0, |log| log.lines().count())
    }
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn json_output(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn signed_batch_and_restart_raise_one_wake() {
    let f = Fixture::new();
    f.payload("first.json", f.page(1, true));
    f.payload("tail.json", f.page(2, false));
    let initial = f.poll();
    assert_eq!(initial["result"], "synced");
    assert_eq!(initial["pages"], 2);
    let wake = initial["wake"].as_u64().unwrap().to_string();
    let repeat = f.poll();
    assert_eq!(repeat["result"], "idle");
    assert!(repeat["wake"].is_null());
    assert_eq!(f.requests(), 3);

    fs::remove_file(f.directory.join("tix")).unwrap();
    let status = f.command(&["status"]);
    assert_eq!(status["sequence"], 2);
    assert_eq!(f.command(&["wake"])["wake"], initial["wake"]);
    let pending = f.command(&["pending"]);
    assert_eq!(pending.as_array().unwrap().len(), 2);
    assert_eq!(f.command(&["ack-wake", &wake])["wake"], initial["wake"]);
    for item in pending.as_array().unwrap() {
        f.command(&["ack", &item["id"].as_u64().unwrap().to_string()]);
    }
    assert!(f.command(&["ack-wake", &wake])["wake"].is_null());
}

#[test]
fn live_credential_and_transport_failures_never_move_cursor() {
    let f = Fixture::new();
    write(&f.state.join("bad-key"), b"", 0o600);
    assert_eq!(f.poll()["result"], "held");
    assert_eq!(f.command(&["status"])["held"], "unauthorized");
    assert_eq!(f.requests(), 0);
    fs::remove_file(f.state.join("bad-key")).unwrap();
    f.command(&[
        "resume",
        "--context",
        f.directory.join("context.json").to_str().unwrap(),
    ]);
    write(
        &f.state.join("fault"),
        b"request outcome unknown: HTTP 429 Too Many Requests\n",
        0o600,
    );
    assert_eq!(f.poll()["result"], "backoff");
    assert_eq!(f.poll()["result"], "backoff");
    assert_eq!(f.requests(), 1);
    assert!(f.command(&["status"])["held"].is_null());
    assert!(f.command(&["status"])["cursor"].is_null());

    fs::remove_file(f.state.join("backoff.json")).unwrap();
    write(&f.state.join("fault"), b"HTTP 404 Not Found\n", 0o600);
    assert_eq!(f.poll()["result"], "held");
    assert_eq!(f.command(&["status"])["held"], "scope");
    assert!(f.command(&["status"])["cursor"].is_null());
    assert_eq!(f.poll()["result"], "held");
    assert_eq!(f.requests(), 2);
}

#[test]
fn exhausted_generation_hold_cannot_be_resumed() {
    let f = Fixture::new();
    f.payload("first.json", f.page(4097, false));
    assert_eq!(f.poll()["result"], "held");
    let status = f.command(&["status"]);
    assert_eq!(status["held"], "generation_exhausted");
    assert_eq!(status["sequence"], 0);
    let context = f.directory.join("context.json");
    let resume = f
        .cli()
        .args(["resume", "--context", context.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!resume.status.success());
    assert_eq!(f.command(&["status"]), status);
    assert_eq!(f.requests(), 1);
}

#[test]
fn periodic_poll_is_paced_and_holds_on_forged_event() {
    let f = Fixture::new();
    f.payload("first.json", f.page(1, false));
    let mut forged = f.page(2, false);
    forged["events"][0]["record"]["reference"]["id"] = json!("different");
    f.payload("tail.json", forged);
    let path = f.directory.join("context.json");
    let start = std::time::Instant::now();
    let output = f
        .cli()
        .args([
            "run",
            "--context",
            path.to_str().unwrap(),
            "--period-ms",
            "1000",
            "--cycles",
            "3",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let results: Vec<Value> = str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(results.len(), 2);
    assert!(start.elapsed() >= std::time::Duration::from_secs(1));
    assert_eq!(results[0]["result"], "synced");
    assert_eq!(results[1]["result"], "held");
    assert_eq!(f.requests(), 2);
    let status = f.command(&["status"]);
    assert_eq!(status["sequence"], 1);
    assert!(status["wake"].is_null());
}

#[test]
fn rejects_changed_context_and_overlapping_poll() {
    let f = Fixture::new();
    f.payload("first.json", f.page(1, false));
    write(&f.state.join("gate"), b"", 0o600);
    let path = f.directory.join("context.json");
    let mut first = f
        .cli()
        .args(["poll", "--context", path.to_str().unwrap()])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let entered = f.state.join("entered");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !entered.exists() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if !entered.exists() {
        first.kill().unwrap();
        first.wait().unwrap();
        panic!("first poll did not enter request");
    }
    let second = f
        .cli()
        .args(["poll", "--context", path.to_str().unwrap()])
        .output()
        .unwrap();
    write(&path, b"{}", 0o600);
    fs::remove_file(f.state.join("gate")).unwrap();
    assert_eq!(
        json_output(first.wait_with_output().unwrap())["result"],
        "held"
    );
    assert!(!second.status.success());
    assert_eq!(f.command(&["status"])["held"], "context");
    assert!(f.command(&["status"])["cursor"].is_null());
    assert_eq!(f.requests(), 1);
}
