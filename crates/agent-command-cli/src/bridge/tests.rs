use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{Value, json};

use super::*;
use crate::checks::{State, digest};
use crate::policy::{Actor, Policy};
use crate::transport::OutcomeUnknown;

const TARGET: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const ISSUER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const GENERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PAYLOAD: &str = r#"{"choice":"quick"}"#;
const DEFINITION: &str = r#"{
    "commands":{
        "probe":{
            "image":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "workdir":"/app","argv":["/app/tool","fixed"],
            "choices":{"quick":["--quick"],"full":["--full"]},"env":{"LANG":"C"}
        },
        "other":{
            "image":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "workdir":"/app","argv":["/app/tool","fixed"],
            "choices":{"only-available-to-other-command":[]},"env":{}
        }
    },
    "timeout_seconds":30,"stdout_bytes":65536,"stderr_bytes":65536,
    "memory_mib":128,"cpus":1,"pids":32,"tmpfs_mib":16,"uid":65532,"gid":65532
}"#;

fn record(state: &str, version: u64, result: Option<&str>) -> Value {
    record_for(state, version, result, PAYLOAD)
}

fn record_for(state: &str, version: u64, result: Option<&str>, payload: &str) -> Value {
    json!({
        "grant": "grant", "issuer": ISSUER, "target": TARGET, "audience": "worker",
        "command": "probe", "generation": GENERATION, "operation": "operation",
        "expires_at": 4_000_000_000_000u64, "payload": payload,
        "digest": digest(payload), "version": version,
        "state": state, "result": result, "updated_at": 1_800_000_000_000u64,
    })
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

struct Fixture {
    _scratch: tempfile::TempDir,
    broker: Broker,
    prepared: Prepared,
}

impl Fixture {
    fn new(script: &str, replies: &[Value], recover: bool) -> Self {
        let scratch = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let dir = scratch.path().canonicalize().unwrap();
        let tix = dir.join("tix");
        let executable = dir.join("tix-agent-exec");
        write(
            &tix,
            format!(
                r#"#!/bin/sh
shift 8
case "$1" in
  pubkey) printf '%s\n' '{TARGET}' ;;
  request)
    printf '%s %s\n' "$2" "$3" >>requests
    count=$(wc -l <requests | tr -d ' ')
    if test "$2" = POST; then cat >"body-$count"; fi
    if test -f "lost-$count"; then exit 3; fi
    cat "reply-$count"
    ;;
  *) exit 1 ;;
esac
"#
            )
            .as_bytes(),
            0o700,
        );
        write(
            &executable,
            format!("#!/bin/sh\n{script}\n").as_bytes(),
            0o700,
        );
        for (index, reply) in replies.iter().enumerate() {
            write(
                &dir.join(format!("reply-{}", index + 1)),
                &serde_json::to_vec(reply).unwrap(),
                0o600,
            );
        }
        let policy = Policy {
            origin: "http://127.0.0.1:8000".into(),
            profile: "target".into(),
            tix,
            project: "fleet".into(),
            task: "task".into(),
            actor: Actor::Target,
            grant: "grant".into(),
            issuer: ISSUER.into(),
            target: TARGET.into(),
            audience: "worker".into(),
            command: "probe".into(),
            generation: GENERATION.into(),
            executor_definition_sha256: Some(digest(DEFINITION)),
            isolated_build: false,
        };
        let binding = executor::definition_binding(&policy, DEFINITION.as_bytes()).unwrap();
        let definition = dir.join("definition.json");
        write(&definition, DEFINITION.as_bytes(), 0o600);
        let broker = Broker::new(policy, dir.clone(), Duration::from_secs(1)).unwrap();
        let prepared = Prepared {
            executable,
            definition,
            state: dir,
            recover,
            choices: binding.choices,
            timeout: Duration::from_secs(2),
            poll: Duration::from_millis(200),
            cleanup: Duration::from_millis(500),
        };
        if recover {
            if let Some(value) = replies.first() {
                let record = serde_json::from_value(value.clone()).unwrap();
                let operation = executor::scoped_operation(&broker.policy, &record);
                write(
                    &prepared
                        .state
                        .join(format!("tix-exec-{}.json", digest(&operation))),
                    b"{}",
                    0o600,
                );
            }
        }
        Self {
            _scratch: scratch,
            broker,
            prepared,
        }
    }

    fn run(&self) -> Result<crate::checks::Record> {
        execute_prepared(&self.broker, "operation", &self.prepared)
    }

    fn requests(&self) -> String {
        fs::read_to_string(self.prepared.state.join("requests")).unwrap_or_default()
    }
}

#[test]
fn confirmed_run_fence_precedes_executor_and_latest_version_is_finished() {
    let f = Fixture::new(
        r#"read -r input
test -z "$TIXOLOGY_SECRET_KEY" && test -z "$TIXOLOGY_SESSION_CAPABILITY" || exit 1
test "$1" = --definition && test "$3" = --state && test -z "$5" || exit 1
printf '%s\n' "$input" >"$4/executor-input"
printf '%s\n' '{"event":"progress","phase":"reserved"}' '{"event":"result","outcome":"succeeded","detail":"fixture-sensitive-detail"}'
"#,
        &[
            record("submitted", 1, None),
            record("accepted", 2, None),
            record("running", 3, None),
            record("running", 3, None),
            record("running", 3, None),
            record("succeeded", 4, Some("executor succeeded")),
        ],
        false,
    );
    let receipt = f.run().unwrap();
    assert_eq!(receipt.state, State::Succeeded);
    assert_eq!(receipt.version, 4);
    let requests = f.requests();
    let sequence: Vec<_> = requests.lines().collect();
    assert_eq!(
        sequence,
        [
            "GET /tasks/task/managed-commands/operation",
            "POST /tasks/task/managed-commands/operation/accept",
            "POST /tasks/task/managed-commands/operation/run",
            "GET /tasks/task/managed-commands/operation",
            "GET /tasks/task/managed-commands/operation",
            "POST /tasks/task/managed-commands/operation/finish",
        ]
    );
    let raw = fs::read(f.prepared.state.join("executor-input")).unwrap();
    let input: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        input,
        json!({"command":"probe","operation":executor::scoped_operation(&f.broker.policy, &serde_json::from_value(record("running", 3, None)).unwrap()),"digest":digest(PAYLOAD),"payload":PAYLOAD})
    );
}

#[test]
fn unknown_run_receipt_never_launches_executor() {
    let f = Fixture::new(
        r#"/usr/bin/touch "$4/unsafe-start""#,
        &[record("accepted", 2, None)],
        false,
    );
    write(&f.prepared.state.join("lost-2"), b"", 0o600);
    assert!(f.run().unwrap_err().is::<OutcomeUnknown>());
    assert!(!f.prepared.state.join("unsafe-start").exists());
    assert_eq!(f.requests().lines().count(), 2);
}

#[test]
fn recover_from_projected_fence_loss_can_only_launch_recovery() {
    let payload = r#"{"choice":"removed-choice"}"#;
    let mut f = Fixture::new(
        r#"test "$5" = --recover || exit 1
read -r input
printf '%s\n' "$input" >"$4/recovered"
printf '%s\n' '{"event":"result","outcome":"unknown","detail":"sensitive"}'
"#,
        &[
            record_for("outcome_unknown", 3, None, payload),
            record_for("outcome_unknown", 3, None, payload),
            record_for(
                "outcome_unknown",
                4,
                Some("executor outcome unknown"),
                payload,
            ),
        ],
        true,
    );
    f.broker.policy.executor_definition_sha256 = Some(digest("rotated definition"));
    f.broker.policy.isolated_build = true;
    assert_eq!(f.run().unwrap().state, State::OutcomeUnknown);
    assert!(f.prepared.state.join("recovered").exists());
    assert!(
        f.requests()
            .lines()
            .filter(|line| line.starts_with("POST"))
            .all(|line| line.ends_with("/unknown"))
    );
}

#[test]
fn invalid_choices_are_rejected_without_accept_run_or_executor() {
    for (state, version, payload) in [
        ("submitted", 1, r#"{"choice":"test;id"}"#),
        ("accepted", 2, r#"{"choice":"quick","argv":["id"]}"#),
        ("submitted", 1, r#"{"choice":"quick","choice":"quick"}"#),
        ("accepted", 2, r#"{"choice":17}"#),
        ("submitted", 1, r#"{}"#),
        ("submitted", 1, r#"["quick"]"#),
        (
            "accepted",
            2,
            r#"{"choice":"only-available-to-other-command"}"#,
        ),
    ] {
        let f = Fixture::new(
            r#"/usr/bin/touch "$4/unsafe-start""#,
            &[
                record_for(state, version, None, payload),
                record_for(
                    "rejected",
                    version + 1,
                    Some("executor rejected invalid command choice"),
                    payload,
                ),
            ],
            false,
        );
        assert_eq!(f.run().unwrap().state, State::Rejected);
        assert_eq!(
            f.requests(),
            "GET /tasks/task/managed-commands/operation\nPOST /tasks/task/managed-commands/operation/reject\n"
        );
        let proof: Value =
            serde_json::from_slice(&fs::read(f.prepared.state.join("body-2")).unwrap()).unwrap();
        assert_eq!(proof["version"], version);
        assert_eq!(proof["digest"], digest(payload));
        assert_eq!(proof["result"], "executor rejected invalid command choice");
        assert!(!f.prepared.state.join("unsafe-start").exists());
    }
}

#[test]
fn cancellation_closes_stdin_and_finish_uses_cancel_version() {
    let f = Fixture::new(
        r#"read -r input
printf '%s\n' '{"event":"progress","phase":"created"}'
if read -r cancel; then exit 1; fi
printf '%s\n' 'cancelled' >"$4/cancelled"
printf '%s\n' '{"event":"result","outcome":"succeeded","detail":"private-child-log"}'
"#,
        &[
            record("accepted", 2, None),
            record("running", 3, None),
            record("running", 3, None),
            record("cancel_requested", 4, None),
            record("cancel_requested", 4, None),
            record("failed", 5, Some("executor failed")),
        ],
        false,
    );
    assert_eq!(f.run().unwrap().state, State::Failed);
    assert!(f.prepared.state.join("cancelled").exists());
    let proof: Value =
        serde_json::from_slice(&fs::read(f.prepared.state.join("body-6")).unwrap()).unwrap();
    assert_eq!(proof["version"], 4);
    assert_eq!(proof["success"], false);
    assert_eq!(proof["result"], "executor failed");
}

#[test]
fn lost_broker_poll_cancels_and_never_confirms_executor_success() {
    let f = Fixture::new(
        r#"read -r input
if read -r cancel; then exit 1; fi
printf '%s\n' 'closed' >"$4/closed"
printf '%s\n' '{"event":"result","outcome":"succeeded","detail":"private-child-log"}'
"#,
        &[
            record("accepted", 2, None),
            record("running", 3, None),
            record("running", 3, None),
            Value::Null,
            record("running", 3, None),
            record("outcome_unknown", 4, Some("executor outcome unknown")),
        ],
        false,
    );
    assert_eq!(f.run().unwrap().state, State::OutcomeUnknown);
    assert!(f.prepared.state.join("closed").exists());
    assert!(!f.requests().contains("/finish"));
}

#[test]
fn cancelled_before_start_never_launches_executor() {
    let f = Fixture::new(
        r#"/usr/bin/touch "$4/unsafe-start""#,
        &[
            record("accepted", 2, None),
            record("running", 3, None),
            record("cancel_requested", 4, None),
            record("failed", 5, Some("executor failed")),
        ],
        false,
    );
    assert_eq!(f.run().unwrap().state, State::Failed);
    assert!(!f.prepared.state.join("unsafe-start").exists());
}

#[test]
fn pinned_definition_requires_exact_bytes_and_available_command() {
    let mut f = Fixture::new("exit 1", &[], false);
    f.broker.policy.executor_definition_sha256 = None;
    assert!(executor::definition_binding(&f.broker.policy, DEFINITION.as_bytes()).is_err());
    f.broker.policy.executor_definition_sha256 = Some(digest(DEFINITION));
    let binding = executor::definition_binding(&f.broker.policy, DEFINITION.as_bytes()).unwrap();
    assert_eq!(binding.timeout_seconds, 30);
    assert_eq!(
        binding.choices.into_iter().collect::<Vec<_>>(),
        ["full", "quick"]
    );
    let altered = DEFINITION.replace("--quick", "--alternate");
    assert!(executor::definition_binding(&f.broker.policy, altered.as_bytes()).is_err());
    let different = DEFINITION.replace("\"probe\"", "\"renamed\"");
    f.broker.policy.executor_definition_sha256 = Some(digest(&different));
    assert!(executor::definition_binding(&f.broker.policy, different.as_bytes()).is_err());
}

#[test]
fn final_unknown_record_allows_cleanup_without_broker_mutation() {
    for (child, successful) in [
        (
            r#"printf '%s\n' '{"event":"result","outcome":"unknown","detail":"fixed"}'"#,
            true,
        ),
        ("exit 1", false),
    ] {
        let script = format!(
            r#"test "$5" = --recover || exit 1
read -r input
printf '%s\n' "$input" >"$4/cleanup-attempt"
{child}
"#
        );
        let f = Fixture::new(
            &script,
            &[record(
                "outcome_unknown",
                4,
                Some("executor outcome unknown"),
            )],
            true,
        );
        let result = f.run();
        if successful {
            let receipt = result.unwrap();
            assert_eq!(receipt.state, State::OutcomeUnknown);
            assert_eq!(receipt.version, 4);
            assert_eq!(receipt.result.as_deref(), Some("executor outcome unknown"));
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("executor recovery did not complete")
            );
        }
        assert!(f.prepared.state.join("cleanup-attempt").exists());
        assert_eq!(f.requests(), "GET /tasks/task/managed-commands/operation\n");
    }
}

#[test]
fn executor_operation_namespace_fences_project_and_lease_but_survives_definition_rotation() {
    let mut fixture = Fixture::new("exit 1", &[], false);
    let mut record: Record = serde_json::from_value(record("running", 3, None)).unwrap();
    let original = executor::scoped_operation(&fixture.broker.policy, &record);
    assert_eq!(original.len(), 64);
    fixture.broker.policy.project = "another".into();
    assert_ne!(
        executor::scoped_operation(&fixture.broker.policy, &record),
        original
    );
    fixture.broker.policy.project = "fleet".into();
    record.expires_at += 1;
    assert_ne!(
        executor::scoped_operation(&fixture.broker.policy, &record),
        original
    );
    record.expires_at -= 1;
    record.generation = "b".repeat(64);
    assert_ne!(
        executor::scoped_operation(&fixture.broker.policy, &record),
        original
    );
    record.generation = GENERATION.into();
    fixture.broker.policy.executor_definition_sha256 = Some("b".repeat(64));
    fixture.broker.policy.isolated_build = true;
    assert_eq!(
        executor::scoped_operation(&fixture.broker.policy, &record),
        original
    );
}

#[test]
fn busy_executor_does_not_change_broker_state() {
    let fixture = Fixture::new("exit 1", &[], false);
    let _admission = fixture.prepared.lock_admission().unwrap();
    let error = fixture.run().unwrap_err();
    assert!(error.to_string().contains("executor is busy"));
    assert!(fixture.requests().is_empty());
}

#[test]
fn isolated_build_requires_pinned_cargo_entrypoint_and_signed_digest() {
    let mut fixture = Fixture::new("exit 1", &[], false);
    let policy = &mut fixture.broker.policy;
    policy.isolated_build = true;
    assert!(executor::definition_binding(policy, DEFINITION.as_bytes()).is_err());
    let build = DEFINITION.replace("\"/app/tool\",\"fixed\"", "\"/usr/bin/cargo\",\"test\"");
    let pinned = digest(&build);
    policy.executor_definition_sha256 = Some(pinned.clone());
    assert!(executor::definition_binding(policy, build.as_bytes()).is_ok());
    assert!(!fixture.prepared.allows_choice(policy, PAYLOAD));
    assert!(fixture.prepared.allows_choice(
        policy,
        &json!({"choice":"quick","definition_sha256":pinned}).to_string()
    ));
    assert!(!fixture.prepared.allows_choice(
        policy,
        &json!({"choice":"quick","definition_sha256":"a".repeat(64)}).to_string()
    ));
    for binary in ["/usr/bin/env", "/usr/bin/busybox", "/usr/bin/python"] {
        let altered = build.replace("/usr/bin/cargo", binary);
        policy.executor_definition_sha256 = Some(digest(&altered));
        assert!(executor::definition_binding(policy, altered.as_bytes()).is_err());
    }
}

#[test]
fn isolated_build_child_inherits_no_subscription_environment_or_raw_result() {
    const INNER: &str = "TIX_TEST_ISOLATED_BUILD_ENV";
    if std::env::var_os(INNER).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "bridge::tests::isolated_build_child_inherits_no_subscription_environment_or_raw_result"])
            .env(INNER, "1")
            .env("CHATGPT_ACCESS_TOKEN", "synthetic-chatgpt-marker")
            .env("OPENAI_API_KEY", "synthetic-api-marker")
            .env("CODEX_HOME", "/synthetic-subscription-home")
            .env("TIXOLOGY_SESSION_SOCKET", "/synthetic-signing-endpoint")
            .output().unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }
    let mut fixture = Fixture::new(
        r#"read -r input
test -z "${CHATGPT_ACCESS_TOKEN-}${OPENAI_API_KEY-}${CODEX_HOME-}${TIXOLOGY_SESSION_SOCKET-}" || exit 1
printf '%s\n' '{"event":"progress","phase":"running"}'
printf '%s\n' '{"event":"result","outcome":"succeeded","detail":"private-child-log"}'
"#,
        &[],
        false,
    );
    let build = DEFINITION.replace("\"/app/tool\",\"fixed\"", "\"/usr/bin/cargo\",\"test\"");
    let pinned = digest(&build);
    fixture.broker.policy.isolated_build = true;
    fixture.broker.policy.executor_definition_sha256 = Some(pinned.clone());
    let payload = json!({"choice":"quick","definition_sha256":pinned}).to_string();
    for (index, (state, version, result)) in [
        ("accepted", 2, None),
        ("running", 3, None),
        ("running", 3, None),
        ("running", 3, None),
        ("succeeded", 4, Some("executor succeeded")),
    ]
    .into_iter()
    .enumerate()
    {
        write(
            &fixture.prepared.state.join(format!("reply-{}", index + 1)),
            &serde_json::to_vec(&record_for(state, version, result, &payload)).unwrap(),
            0o600,
        );
    }
    let result = fixture.run().unwrap();
    assert_eq!(result.state, State::Succeeded);
    let proof: Value =
        serde_json::from_slice(&fs::read(fixture.prepared.state.join("body-5")).unwrap()).unwrap();
    assert_eq!(proof["result"], "executor succeeded");
}

#[test]
fn missing_recovery_journal_never_changes_broker_state() {
    let fixture = Fixture::new("exit 1", &[record("running", 3, None)], true);
    let record = serde_json::from_value(record("running", 3, None)).unwrap();
    let operation = executor::scoped_operation(&fixture.broker.policy, &record);
    fs::remove_file(
        fixture
            .prepared
            .state
            .join(format!("tix-exec-{}.json", digest(&operation))),
    )
    .unwrap();
    let error = fixture.run().unwrap_err();
    assert!(
        error.to_string().contains("recovery journal is missing"),
        "{error}"
    );
    assert_eq!(
        fixture.requests(),
        "GET /tasks/task/managed-commands/operation\n"
    );
}

#[test]
fn existing_legacy_journal_blocks_start_and_recovery() {
    for recover in [false, true] {
        let state = if recover { "running" } else { "accepted" };
        let fixture = Fixture::new("exit 1", &[record(state, 3, None)], recover);
        let legacy = fixture
            .prepared
            .state
            .join(format!("tix-exec-{}.json", digest("operation")));
        write(&legacy, b"{}", 0o600);
        let error = fixture.run().unwrap_err();
        assert!(
            error.to_string().contains("legacy executor journal"),
            "{error}"
        );
        assert_eq!(
            fixture.requests(),
            "GET /tasks/task/managed-commands/operation\n"
        );
    }
}
