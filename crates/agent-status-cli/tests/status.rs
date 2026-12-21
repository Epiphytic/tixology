use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

const CLI: &str = env!("CARGO_BIN_EXE_tix-agent-status");
const REPORTER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const READER: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const NONCE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "/tasks/task/managed-status/host";

struct Fixture {
    _temp: tempfile::TempDir,
    dir: PathBuf,
    policy: PathBuf,
}

impl Fixture {
    fn new(actor: &str) -> Self {
        let temp = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::var_os("HOME").unwrap())
            .unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let policy = dir.join("policy.json");
        let tix = dir.join("tix");
        let daemon = dir.join("tix-agentd");
        let root = dir.join("daemon");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut config = json!({
            "origin": "http://127.0.0.1:8888", "project": "fleet", "task": "task",
            "profile": "status-fixture", "tix": tix, "host": "host",
            "reporter": REPORTER, "reader": READER, "actor": actor,
        });
        if actor == "reporter" {
            config["daemon"] = json!(&daemon);
            config["root"] = json!(&root);
        }
        write_json(&policy, &config);
        let key = if actor == "reporter" {
            REPORTER
        } else {
            READER
        };
        write(&tix, format!(r#"#!/bin/sh
test "$1 $2 $3 $4 $5 $6 $7" = '--origin http://127.0.0.1:8888 --project fleet --profile status-fixture --identity-file' || exit 1
test "$(cat "$8")" = '{{"profile":"status-fixture","public_key":"{key}"}}' || exit 1
test -z "$TIXOLOGY_SECRET_KEY" && test "$TIXOLOGY_RECOVERY_BUDGET_MS" = 0 || exit 1
shift 8
case "$1" in
  pubkey) printf '%s\n' '{key}' ;;
  request)
    printf '%s %s\n' "$2" "$3" >>requests
    number=$(wc -l <requests | tr -d ' ')
    if test "$2" = POST; then
      test "$4 $5" = '--json -' || exit 1
      cat >"body-$number"
    fi
    if test -f "fail-$number"; then
      printf 'tix: request outcome unknown: HTTP 503 Service Unavailable\nuntrusted diagnostics\n' >&2
      exit 3
    fi
    if test -f "refresh-$number"; then cat "body-$number"; else cat "reply-$number"; fi
    ;;
  *) exit 1 ;;
esac
"#).as_bytes(), 0o700);
        write(
            &daemon,
            br#"#!/bin/sh
test -z "$TIXOLOGY_SESSION_CAPABILITY" && test -z "$TIXOLOGY_SECRET_KEY" || exit 1
printf '%s\n' "$*" >>daemon-calls
if test "$1" = --version; then printf '%s\n' 'tixology-agentd 0.1.0'; exit 0; fi
test "$1" = --root && test "$2" = "$PWD/daemon" || exit 1
case "$3" in
  status) cat daemon-status.json ;;
  lifecycle-status) test "$4" = -- || exit 1; cat "daemon-life-$5.json" ;;
  *) exit 1 ;;
esac
"#,
            0o700,
        );
        Self {
            _temp: temp,
            dir,
            policy,
        }
    }

    fn call(&self, args: &[&str]) -> Output {
        Command::new(CLI)
            .arg("--policy")
            .arg(&self.policy)
            .args(args)
            .env("TIXOLOGY_SECRET_KEY", "input-secret")
            .env("TIXOLOGY_SESSION_CAPABILITY", "input-session")
            .output()
            .unwrap()
    }

    fn requests(&self) -> String {
        fs::read_to_string(self.dir.join("requests")).unwrap_or_default()
    }

    fn reply(&self, index: u32, reply: &Value) {
        write_json(&self.dir.join(format!("reply-{index}")), reply);
    }
}

use std::os::unix::fs::DirBuilderExt;

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn write_json(path: &Path, value: &Value) {
    write(path, &serde_json::to_vec(value).unwrap(), 0o600);
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

fn projection(status: &str, nonce: &str) -> Value {
    let at = now();
    json!({
        "host":"host", "reporter": REPORTER, "reader": READER, "status":status,
        "received_at":at, "pending_commands":2,
        "snapshot":{
            "host":"host","observed_at":at,"version":"0.1.0","paused":false,
            "agents":[],"truncated":0,"nonces":[nonce]
        }
    })
}

#[test]
fn follow_requires_current_projection_to_match_requested_nonce() {
    let f = Fixture::new("reader");
    let cached = projection("cached", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    f.reply(1, &cached);
    let out = f.call(&["follow", NONCE, "--attempts", "1"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        cached
    );
    let wrong = projection("current", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    f.reply(2, &wrong);
    let out = f.call(&["follow", NONCE, "--attempts", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let current = projection("current", NONCE);
    f.reply(3, &current);
    assert_eq!(
        success(f.call(&["follow", NONCE, "--attempts", "1"])),
        current
    );
}

#[test]
fn reporting_waits_for_pending_nonce_without_spawning_daemon() {
    let f = Fixture::new("reporter");
    f.reply(1, &json!({"nonces":[]}));
    assert_eq!(success(f.call(&["report"])), json!({"reported":false}));
    assert_eq!(f.requests(), format!("GET {BASE}/requests\n"));
    assert!(!f.dir.join("daemon-calls").exists());
}

#[test]
fn report_projects_only_status_fields_and_bounds_actual_daemon_queries() {
    let f = Fixture::new("reporter");
    let at = now().saturating_sub(100);
    f.reply(1, &json!({"nonces":[NONCE]}));
    write_json(
        &f.dir.join("daemon-status.json"),
        &json!({"pid":73,"revision":16,"paused":false,
                "agents":(0..35).rev().map(|i| json!({"id":format!("agent.{i:02}"),"events":99})).collect::<Vec<_>>()}),
    );
    write_json(
        &f.dir.join("daemon-life-agent.00.json"),
        &json!({
            "epoch":1,"control_sequence":2,"agent":{
                "agent":"agent.00","desired":"active","liveness":"fresh","lease_live":true,
                "assignment":{"runtime":"codex","lease":{"token":"sensitive-assignment"}},
                "observed":{"project":"fleet","host":"host","agent":"agent.00","state":"working",
                    "progress":27,"issued_at":at,"runtime_versions":{"codex":"1.2.3","claude":"hidden-token"}}
            }
        }),
    );
    write_json(
        &f.dir.join("daemon-life-agent.01.json"),
        &json!({
            "agent":{"agent":"agent.01","desired":"held","liveness":"late","lease_live":false,
                "observed":{"project":"fleet","host":"host","agent":"agent.01","state":"ready",
                    "progress":19,"issued_at":at,"runtime_versions":{"codex":"1.2.3"}}}
        }),
    );
    let simulated_receipt = json!({"host":"host","received_at":now()+500});
    f.reply(2, &simulated_receipt);
    assert_eq!(success(f.call(&["report"])), simulated_receipt);
    assert_eq!(
        f.requests(),
        format!("GET {BASE}/requests\nPOST {BASE}/snapshot\n")
    );
    let bytes = fs::read(f.dir.join("body-2")).unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["host"], "host");
    assert_eq!(body["version"], "0.1.0");
    assert_eq!(body["paused"], false);
    assert_eq!(body["truncated"], 3);
    assert_eq!(body["nonces"], json!([NONCE]));
    assert_eq!(body["agents"].as_array().unwrap().len(), 32);
    assert_eq!(
        body["agents"][0],
        json!({"id":"agent.00","state":"active","progress":27,"reported_at":at,"version":"1.2.3"})
    );
    assert_eq!(
        body["agents"][1],
        json!({"id":"agent.01","state":"held","progress":null,"reported_at":null,"version":null})
    );
    assert_eq!(body["agents"][2]["state"], "unknown");
    assert!(
        !str::from_utf8(&bytes)
            .unwrap()
            .contains("sensitive-assignment")
    );
    assert!(!str::from_utf8(&bytes).unwrap().contains("hidden-token"));
    assert!(bytes.len() <= 32 * 1024);
    let calls = fs::read_to_string(f.dir.join("daemon-calls")).unwrap();
    assert_eq!(calls.lines().count(), 34);
    assert!(!calls.contains("agent.32"));
}

#[test]
fn refresh_uses_fresh_nonce_and_redacts_uncertain_write() {
    let f = Fixture::new("reader");
    write(&f.dir.join("refresh-1"), b"", 0o600);
    write(&f.dir.join("refresh-2"), b"", 0o600);
    let first = success(f.call(&["refresh"]));
    let second = success(f.call(&["refresh"]));
    assert_ne!(first["nonce"], second["nonce"]);
    let nonce = first["nonce"].as_str().unwrap();
    assert_eq!(hex::decode(nonce).unwrap().len(), 16);

    write(&f.dir.join("fail-3"), b"", 0o600);
    let failed = f.call(&["refresh"]);
    assert_eq!(failed.status.code(), Some(4));
    assert!(failed.stdout.is_empty());
    let stderr = str::from_utf8(&failed.stderr).unwrap();
    let body: Value = serde_json::from_slice(&fs::read(f.dir.join("body-3")).unwrap()).unwrap();
    assert!(stderr.contains(body["nonce"].as_str().unwrap()));
    assert!(!stderr.contains("untrusted diagnostics"));
    assert_eq!(f.requests(), format!("POST {BASE}/refresh\n").repeat(3));
}

#[test]
fn list_honors_pinned_host_and_get_never_accepts_current() {
    let f = Fixture::new("reader");
    let expected = projection("cached", NONCE);
    let mut other = expected.clone();
    other["host"] = json!("other");
    other["snapshot"]["host"] = json!("other");
    f.reply(1, &json!({"items":[expected, other]}));
    assert_eq!(success(f.call(&["list"])), json!({"items":[expected]}));
    f.reply(2, &projection("current", NONCE));
    let out = f.call(&["get"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    f.reply(3, &json!({"host":"host","reporter":REPORTER,"reader":READER,"status":"unknown","received_at":null,"snapshot":null,"pending_commands":0}));
    assert_eq!(success(f.call(&["get"]))["status"], "unknown");
}

#[test]
fn unsafe_policy_and_role_fail_before_broker_or_daemon() {
    let f = Fixture::new("reader");
    assert_eq!(f.call(&["report"]).status.code(), Some(1));
    fs::set_permissions(&f.policy, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(f.call(&["get"]).status.code(), Some(1));
    assert!(f.requests().is_empty());
    assert!(!f.dir.join("daemon-calls").exists());
}

#[test]
fn placement_reads_the_pinned_provider_without_disclosing_policy() {
    use tixology_agent_provider::{
        EnvironmentCompatibility, EnvironmentSpec, EnvironmentUse, Feature, Kind, Ledger,
        PlacementLimits, PlacementProfile, PlacementRequest, PlacementResources, Policy, Provider,
    };

    let fixture = Fixture::new("reader");
    let provider = Policy {
        project: "placement-fixture".into(),
        operator: REPORTER.into(),
        generation: 1,
        providers: [(
            "private-provider".into(),
            Provider {
                kind: Kind::Managed,
                definition: [23; 32],
                features: [Feature::Create, Feature::Destroy].into(),
                capabilities: ["private-capability".into()].into(),
                max_concurrency: 1,
                max_cost: 10,
                unit_cost: 1,
            },
        )]
        .into(),
        statics: vec![],
    };
    let db = fixture.dir.join("provider-ledger");
    let config = fixture.dir.join("provider.json");
    write_json(&config, &serde_json::to_value(&provider).unwrap());
    let mut ledger = Ledger::create(&db, &provider).unwrap();
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    ledger
        .configure_placement(
            PlacementLimits {
                min_warm: 1,
                max_warm: 2,
                max_tasks: 10,
                max_age_ms: 60_000,
                max_idle_ms: 60_000,
            },
            now - 1,
        )
        .unwrap();
    let compatibility = EnvironmentCompatibility {
        project: provider.project.clone(),
        trust_domain: "private-trust".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "arm64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let warm = ledger
        .register_environment(EnvironmentSpec {
            id: "private-environment".into(),
            compatibility: compatibility.clone(),
            slots: 2,
        })
        .unwrap();
    let resources = PlacementResources {
        cpu_millis: 500,
        memory_mib: 512,
        disk_mib: 1024,
    };
    ledger
        .enroll_placement_environment(
            &warm.id,
            warm.generation,
            PlacementProfile {
                host: "private-host".into(),
                mode: EnvironmentUse::Worktree,
                resources,
                cost: 0,
                ready_ms: 1,
                cache_hit: true,
                expires_at_ms: now + 60_000,
            },
            now,
        )
        .unwrap();
    let request = PlacementRequest {
        compatibility,
        mode: EnvironmentUse::Worktree,
        resources,
        assignment: "private-assignment".into(),
        assignment_generation: [5; 32],
        queued_at_ms: now - 25,
    };
    let plan = ledger.plan_placement(&request, &[], now).unwrap();
    ledger
        .reserve_placement(&request, &plan.choice.unwrap(), now)
        .unwrap();
    drop(ledger);
    let saved = fs::read(&db).unwrap();
    let run = || {
        Command::new(CLI)
            .arg("placement")
            .arg("--ledger")
            .arg(&db)
            .arg("--provider-policy")
            .arg(&config)
            .output()
            .unwrap()
    };
    let good = run();
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    let body = String::from_utf8(good.stdout).unwrap();
    let status: Value = serde_json::from_str(&body).unwrap();
    for (key, value) in [
        ("warm", 1),
        ("idle", 0),
        ("busy_slots", 1),
        ("free_slots", 1),
        ("cleanup_pending", 0),
        ("cache_hits", 1),
    ] {
        assert_eq!(status[key], value, "wrong {key}");
    }
    assert_eq!(status["last"]["reason"], "warm_idle");
    assert_eq!(status["last"]["cache_hit"], true);
    assert_eq!(status["last"]["queue_delay_ms"], 25);
    assert!(!body.contains(REPORTER));
    assert!(!body.contains("private-"));
    assert!(!body.contains("placement-fixture"));
    assert_eq!(fs::read(&db).unwrap(), saved);

    let mut wrong = provider;
    wrong.generation += 1;
    write_json(&config, &serde_json::to_value(&wrong).unwrap());
    let denied = run();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert_eq!(fs::read(&db).unwrap(), saved);
}
