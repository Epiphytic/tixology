use super::*;
use std::{fs, os::unix::fs::PermissionsExt, process::Command as ProcessCommand, time::Duration};

#[test]
fn recovery_event_journals_concurrent_invocations_without_profiling() {
    const CHILD: &str = "TIXOLOGY_RECOVERY_FIXTURE";
    const ORIGIN: &str = "https://example.test";
    const PROJECT: &str = "fixture";
    const PRIVATE: &str = "/private/path?token=fixture-secret";
    const RUN: &str = "1234567890abcdef1234567890abcdef";
    const TEST: &str = "execution_trace::recovery_tests::recovery_event_journals_concurrent_invocations_without_profiling";
    let elapsed = Duration::from_millis(7);
    if let Ok(mode) = env::var(CHILD) {
        if mode == "disable" {
            let profile = checkout_store(&checkout().unwrap().unwrap(), ORIGIN, PROJECT)
                .unwrap()
                .0;
            profile.enable().unwrap();
            profile.disable().unwrap();
            return;
        }
        recovery::begin(vec!["request".into()], mode == "debug");
        recovery::bind(Some(ORIGIN), Some(PROJECT));
        recovery_event("http", "timeout", elapsed, "retry");
        recovery_event("http", "timeout", elapsed, "recovered");
        recovery_event("http", "timeout", elapsed, "retry");
        recovery_event("watch", "disconnect", elapsed, "unresolved");
        recovery_event(PRIVATE, PRIVATE, elapsed, PRIVATE);
        if mode == "interrupt" {
            std::process::exit(0);
        }
        return;
    }

    let fixture = env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("tix-recovery-fixture-{}", std::process::id()));
    fs::create_dir(&fixture).unwrap();
    let state = fixture.join("state");
    let repo = fixture.join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(
        ProcessCommand::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );
    let child = |mode: &str| {
        let mut command = ProcessCommand::new(env::current_exe().unwrap());
        command
            .current_dir(&repo)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", &fixture)
            .env("XDG_STATE_HOME", &state)
            .env(CHILD, mode)
            .args(["--exact", TEST, "--nocapture"]);
        if mode == "interrupt" {
            command.env("TIXOLOGY_RECOVERY_RUN_ID", RUN);
        }
        command
    };
    let workers: Vec<_> = (0..8)
        .map(|_| {
            child("interrupt")
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for worker in workers {
        let output = worker.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    let debug = child("debug").output().unwrap();
    assert!(debug.status.success());
    let stderr = String::from_utf8(debug.stderr).unwrap();
    assert!(stderr.contains("timeout"));
    assert!(!stderr.contains("fixture-secret"));

    let checkout = scope_config::Checkout::discover(&repo).unwrap().unwrap();
    let (checkout_id, _) = checkout.trace_ids().unwrap();
    let store = TraceStore::recovery_at(&state, &format!("{checkout_id}\0{ORIGIN}\0{PROJECT}"));
    let report = recovery::summarize(
        store.report_snapshot().unwrap(),
        "checkout_project",
        None,
        None,
    );
    assert!(!report.to_string().contains("fixture-secret"));
    let events = report["events"].as_array().unwrap();
    assert_eq!(events.len(), 45);
    assert_eq!(
        events
            .iter()
            .map(|event| event["invocation_id"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        9
    );
    assert!(events.iter().all(|event| event["elapsed_us"] == 7_000));
    assert!(events.iter().any(|event| event["operation"] == "other"
        && event["reason"] == "other"
        && event["outcome"] == "other"));
    let http = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| issue["operation"] == "http" && issue["reason"] == "timeout")
        .unwrap();
    assert_eq!(http["recovered"], 9);
    assert_eq!(http["unresolved"], 9);
    assert_eq!(http["repeated_recovered"], true);
    let invocation_id = &events[0]["invocation_id"];
    let attempts: Vec<_> = events
        .iter()
        .filter(|event| event["invocation_id"] == *invocation_id && event["operation"] == "http")
        .map(|event| {
            (
                event["episode"].as_u64().unwrap(),
                event["attempt"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(attempts, [(1, 1), (1, 2), (2, 1)]);
    let mut malformed = store.report_snapshot().unwrap();
    malformed.events[0].command = vec!["request".to_owned(), PRIVATE.to_owned()];
    let safe = recovery::summarize(malformed, "checkout_project", None, None);
    assert!(!safe.to_string().contains("fixture-secret"));
    let filtered = recovery::summarize(
        store.report_snapshot().unwrap(),
        "checkout_project",
        None,
        Some(RUN),
    );
    assert_eq!(filtered["events"].as_array().unwrap().len(), 40);
    assert_eq!(filtered["scope"]["run_filtered"], true);
    assert!(!filtered.to_string().contains(RUN));
    let report = recovery::summarize(
        store.report_snapshot().unwrap(),
        "checkout_project",
        Some(u64::MAX),
        None,
    );
    assert_eq!(report["events"], json!([]));
    assert_eq!(report["issues"], json!([]));

    let mut scopes = fs::read_dir(state.join("tixology/recovery")).unwrap();
    let scope = scopes.next().unwrap().unwrap();
    assert!(scopes.next().is_none());
    assert_eq!(
        scope.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    for entry in fs::read_dir(scope.path()).unwrap() {
        let entry = entry.unwrap();
        assert_eq!(
            entry.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        let bytes = fs::read(entry.path()).unwrap();
        let contents = String::from_utf8_lossy(&bytes);
        assert!(!contents.contains("fixture-secret"));
        assert!(!contents.contains(RUN));
    }
    assert!(!state.join("tixology/traces").exists());
    assert!(child("disable").output().unwrap().status.success());
    assert!(child("interrupt").output().unwrap().stderr.is_empty());
    let report = recovery::summarize(
        store.report_snapshot().unwrap(),
        "checkout_project",
        None,
        Some(RUN),
    );
    assert_eq!(report["events"].as_array().unwrap().len(), 45);
    fs::remove_dir_all(fixture).unwrap();
}
