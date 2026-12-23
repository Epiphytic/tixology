use tixology_agentd::ci_review::{Observed, Verdict, verify_output};

#[test]
fn parses_only_one_explicit_verdict_from_the_reserved_opus_model() {
    let observed = Observed {
        harness: "claude-code".into(),
        harness_version: "2.1.356".into(),
        model: "claude-opus-5-6".into(),
    };
    let init = r#"{"type":"system","subtype":"init","session_id":"session-1","model":"claude-opus-5-6","claude_code_version":"2.1.356","permissionMode":"dontAsk","tools":[],"mcp_servers":[],"plugins":[]}"#;
    let message = r#"{"type":"assistant","session_id":"session-1","message":{"model":"claude-opus-5-6","content":[{"type":"text","text":"{\"verdict\":\"approved\",\"blocking\":0,\"advisory\":1,\"summary\":\"Looks good\"}"}]}}"#;
    let result = r#"{"type":"result","session_id":"session-1","subtype":"success","is_error":false,"result":"{\"verdict\":\"approved\",\"blocking\":0,\"advisory\":1,\"summary\":\"Looks good\"}"}"#;
    let limit = r#"{"type":"rate_limit_event","uuid":"rate-1","session_id":"session-1","rate_limit_info":{"status":"allowed","utilization":0.12}}"#;
    let retry = r#"{"type":"system","subtype":"api_retry","uuid":"retry-1","session_id":"session-1","attempt":1,"max_retries":3,"retry_delay_ms":50,"error_status":529,"error":"overloaded"}"#;
    let progress = r#"{"type":"system","subtype":"thinking_tokens","uuid":"progress-1","session_id":"session-1","estimated_tokens":32,"estimated_tokens_delta":5}"#;
    let bytes = format!("{init}\n{limit}\n{retry}\n{progress}\n{message}\n{result}\n");
    assert_eq!(
        verify_output(bytes.as_bytes(), &observed, "unused-token")
            .unwrap()
            .verdict,
        Verdict::Approved
    );
    for invalid in [
        bytes.replace("claude-opus-5-6", "claude-neon"),
        bytes.replace("Looks good", "unused-token"),
        format!("{bytes}{result}\n"),
        bytes.replace("approved", "maybe"),
        bytes.replace("rate-1", "rate 1"),
        bytes.replace("allowed", "unknown"),
        bytes.replace("api_retry", "unknown"),
        bytes.replace("thinking_tokens", "unknown_progress"),
        bytes.replace("progress-1", ""),
        bytes.replace("estimated_tokens_delta", "missing_counter"),
        bytes.replace("\"estimated_tokens\":32", "\"estimated_tokens\":\"32\""),
        bytes.replace(
            "\"estimated_tokens_delta\":5",
            "\"estimated_tokens_delta\":-1",
        ),
        bytes.replace(
            "progress-1\",\"session_id\":\"session-1",
            "progress-1\",\"session_id\":\"other",
        ),
        format!("{progress}\n{bytes}"),
        bytes.replace("retry_delay_ms", "whatever"),
        bytes.replace(
            "retry-1\",\"session_id\":\"session-1",
            "retry-1\",\"session_id\":\"other",
        ),
        format!("{init}\n{bytes}"),
        bytes.replace("\"blocking\\\":0", "\"blocking\\\":2"),
    ] {
        assert!(
            verify_output(invalid.as_bytes(), &observed, "unused-token").is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn reserved_review_launch_deduplicates_and_rejects_substitution_and_stale_leases() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tixology_agentd::{
        ci_listener::{Assignment, Binding, reservation_is_current},
        ci_review::{Approved, Credential, Error, Input, Lease, render_prompt, run},
    };
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let journal = root.path().canonicalize().unwrap();
    let executable = journal.join("fixture");
    let script = r#"#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
assert args[args.index("--tools")+1] == ""
assert "--bare" not in args and "--restricted" in args
assert "--strict-mcp-config" in args and "--no-session-persistence" in args
assert args[args.index("--setting-sources")+1] == ""
settings = json.loads(args[args.index("--settings")+1])
assert settings["disableAllHooks"] and settings["disableClaudeAiConnectors"]
assert not settings["autoMemoryEnabled"] and not settings["syncClaudeAiPlugins"]
assert "GITHUB_TOKEN" not in os.environ and "ANTHROPIC_API_KEY" not in os.environ
assert os.environ["CLAUDE_CODE_OAUTH_TOKEN"] == "synthetic-review-credential"
assert "synthetic-review-credential" not in " ".join(args)
assert os.listdir(".") == []
prompt = sys.stdin.read()
assert "synthetic-review-credential" not in prompt and "test addition" in prompt
decision = json.dumps({"verdict":"approved","blocking":0,"advisory":1,"summary":"Reviewed!"})
frames = [
    {"type":"system","subtype":"init","model":"claude-opus-5-6","claude_code_version":"2.1.356","permissionMode":"dontAsk","tools":[],"mcp_servers":[],"plugins":[]},
    {"type":"system","subtype":"thinking_tokens","uuid":"progress-1","estimated_tokens":32,"estimated_tokens_delta":5,"private":"internal-progress-marker"},
    {"type":"assistant","message":{"model":"claude-opus-5-6","content":[{"type":"thinking","thinking":"private reasoning"},{"type":"text","text":decision}]}},
    {"type":"result","subtype":"success","is_error":False,"result":decision},
]
for frame in frames:
    if frame.get("subtype") == "thinking_tokens":
        if os.path.exists("../../simulate-malformed-progress"):
            frame["estimated_tokens_delta"] = "five"
        if os.path.exists("../../simulate-unknown-progress"):
            frame["subtype"] = "unknown_progress"
    if frame["type"] == "result" and os.path.exists("../../simulate-long-turn"):
        time.sleep(30)
    print(json.dumps(dict(frame,session_id="fixture-session")), flush=True)
if os.path.exists("../../simulate-exit"):
    print("synthetic-private-stderr", file=sys.stderr)
    sys.exit(7)
"#;
    fs::write(&executable, script).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let binary_sha = digest(script.as_bytes());
    let request_head = "a".repeat(40);
    let request_base = "b".repeat(40);
    let tree = "c".repeat(40);
    let policy = "d".repeat(64);
    let diff = b"diff --git a/fixture b/fixture\n+test addition\n";
    let evidence = serde_json::to_vec(&json!({"head":request_head,"tree":tree,
        "checks":[{"check_id":"unit","outcome":"passed","manifest_sha256":"e".repeat(64)}]}))
    .unwrap();
    let evidence_sha = digest(&evidence);
    let instructions = "Use only the supplied diff and verification results.";
    let prompt = render_prompt(instructions, diff, &evidence).unwrap();
    let author = "npub1ccz8l9zpa47k6vz9gphftsrumpw80rjt3nhnefat4symjhrsnmjs38mnyd";
    let reviewer = "npub10xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqpkge6d";
    let request = serde_json::to_vec(&json!({
        "version":1,"state":"ready_for_ci","project":"fixture","ticket":"ticket","revision":1,"request_id":"request",
        "repository":"example/repo","head":request_head,"tree":tree,"policy_sha256":policy,"plan_sha256":"0".repeat(64),
        "checks":[{"kind":"pr_review","check_id":"review","version":"1","pr":7,"base":request_base,"author":author,
        "reviewer":reviewer,"diff_sha256":digest(diff),"prompt_sha256":digest(prompt.as_bytes()),
        "harness":"claude-code","harness_version":"2.1.356","model":"claude-opus-5-6"}],
    })).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut assignment = Assignment {
        listener: "reviewer".into(),
        actor: reviewer.into(),
        audience: "fixture-host".into(),
        generation: 1,
        sequence: 1,
        run: "run-one".into(),
        request_sha256: digest(&request),
        binding: Binding {
            project: "fixture".into(),
            policy_sha256: policy,
            check: "review".into(),
            platform: "fixture".into(),
            image: format!("sha256:{}", "f".repeat(64)),
        },
        issued_at: now,
        expires_at: now + 60_000,
    };
    let mut approved = Approved {
        author_npub: author,
        reviewer_npub: reviewer,
        author_account: "github/1",
        reviewer_account: "github/2",
        head: &request_head,
        base: &request_base,
        attempt: 1,
        native_executable: &executable,
        executable_sha256: &binary_sha,
        test_evidence_sha256: &evidence_sha,
    };
    let credential = Credential {
        account: "github/2",
        oauth_token: "synthetic-review-credential",
    };
    let mut input = Input {
        request: &request,
        diff,
        instructions,
        test_evidence: &evidence,
    };
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Stale,
            |_| {}
        )
        .unwrap_err(),
        Error::Stale
    );
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Cancelled,
            |_| {}
        )
        .unwrap_err(),
        Error::Cancelled
    );
    input.diff = b"substituted";
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Current,
            |_| {}
        )
        .unwrap_err(),
        Error::Scope
    );
    input.diff = diff;
    approved.author_account = "GITHUB/2";
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Current,
            |_| {}
        )
        .unwrap_err(),
        Error::Scope
    );
    approved.author_account = "github/1";
    let checkpoint = journal.join("ci-listeners.json");
    fs::write(&checkpoint, serde_json::to_vec(&json!({
        "generation":1,
        "listeners":{"reviewer":{
            "listener":{"npub":reviewer,"issuer_npub":author,"audience":"fixture-host","capacity":1,
                "bindings":[assignment.binding]},
            "state":{"generation":1,"mode":"ready","sequence":1,"operations":{"run-one":assignment}}
        }}
    })).unwrap()).unwrap();
    fs::set_permissions(&checkpoint, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(reservation_is_current(&journal, &assignment).unwrap());
    let mut substituted = assignment.clone();
    substituted.run = "replaced".into();
    assert!(!reservation_is_current(&journal, &substituted).unwrap());
    let mut events = Vec::new();
    let review = run(
        &assignment,
        &approved,
        &credential,
        &input,
        &journal,
        |_| {
            if reservation_is_current(&journal, &assignment).unwrap() {
                Lease::Current
            } else {
                Lease::Stale
            }
        },
        |event| {
            events.push(serde_json::to_string(&event).unwrap());
        },
    )
    .unwrap();
    assert_eq!(review.decision.verdict, Verdict::Approved);
    assert_eq!(events.len(), 3);
    assert!(!events.join("\n").contains("private reasoning"));
    assert!(!events.join("\n").contains("internal-progress-marker"));
    assert!(!events.join("\n").contains("synthetic-review-credential"));
    approved.attempt = 2;
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Current,
            |_| {}
        )
        .unwrap_err(),
        Error::Duplicate
    );
    approved.attempt = 1;
    assignment.run = "run-two".into();
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Current,
            |_| {}
        )
        .unwrap_err(),
        Error::Duplicate
    );
    approved.attempt = 2;
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Current,
            |_| {}
        )
        .unwrap()
        .attempt
        .number,
        2
    );
    fs::write(journal.join("simulate-long-turn"), []).unwrap();
    assignment.run = "run-three".into();
    approved.attempt = 3;
    let observed = std::cell::Cell::new(false);
    let started = std::time::Instant::now();
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| if observed.get() {
                Lease::Cancelled
            } else {
                Lease::Current
            },
            |event| match event {
                tixology_agentd::ci_review::PublicEvent::Observed { .. } => observed.set(true),
                tixology_agentd::ci_review::PublicEvent::Completed { .. } =>
                    panic!("published cancelled review"),
                _ => {}
            },
        )
        .unwrap_err(),
        Error::Cancelled
    );
    assert!(observed.get());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    fs::remove_file(journal.join("simulate-long-turn")).unwrap();
    for (attempt, flag) in [
        (4, "simulate-malformed-progress"),
        (5, "simulate-unknown-progress"),
    ] {
        let marker = journal.join(flag);
        fs::write(&marker, []).unwrap();
        assignment.run = format!("run-{attempt}");
        approved.attempt = attempt;
        assert_eq!(
            run(
                &assignment,
                &approved,
                &credential,
                &input,
                &journal,
                |_| Lease::Current,
                |event| {
                    assert!(matches!(
                        event,
                        tixology_agentd::ci_review::PublicEvent::Started { .. }
                    ));
                }
            )
            .unwrap_err(),
            Error::Output,
        );
        fs::remove_file(marker).unwrap();
    }
    let enrolled = json!({"npub":reviewer,"issuer_npub":author,"audience":"fixture-host",
        "capacity":1,"bindings":[assignment.binding]});
    let config = journal.join("config.json");
    fs::write(
        &config,
        json!({"agents":[{"id":"reviewer","ci":enrolled}]}).to_string(),
    )
    .unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let live_path = journal.join("live.json");
    for (number, failure) in [(6, false), (7, true)] {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        use tixology_identity::{managed_authority::sign_request, public_key};

        assignment.run = format!("supervised-{number}");
        let checkpoint_value = json!({"generation":1,"listeners":{"reviewer":{
            "listener":enrolled, "state":{"generation":1,"mode":"ready","sequence":1,
            "operations":{(assignment.run.clone()):assignment}}}}});
        fs::write(&checkpoint, checkpoint_value.to_string()).unwrap();
        let until = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 5000;
        fs::write(
            &live_path,
            json!({
                "run_id":assignment.run,"request_sha256":assignment.request_sha256,
                "check_id":"review","attempt":number,"generation":1,"head":request_head,
                "base":request_base,"state":"current","valid_until_ms":until
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&live_path, fs::Permissions::from_mode(0o600)).unwrap();
        if failure {
            fs::write(journal.join("simulate-exit"), []).unwrap();
        }
        let sign = |n| {
            let secret = format!("{n:064x}");
            sign_request(
                &secret,
                assignment
                    .signing_request(&public_key(&secret).unwrap())
                    .unwrap(),
            )
            .unwrap()
        };
        let frame = json!({
            "signed":{"assignment":assignment,"listener":sign(1),"issuer":sign(2)},
            "approved":{"author_npub":author,"reviewer_npub":reviewer,"author_account":"github/1",
                "reviewer_account":"github/2","head":request_head,"base":request_base,"attempt":number,
                "native_executable":executable,"executable_sha256":binary_sha,"test_evidence_sha256":evidence_sha},
            "credential":{"account":credential.account,"oauth_token":credential.oauth_token},
            "input":{"request":std::str::from_utf8(&request).unwrap(),"diff":std::str::from_utf8(diff).unwrap(),
                "instructions":instructions,"test_evidence":std::str::from_utf8(&evidence).unwrap()},
            "admitted_tests":[{"check_id":"unit","head":request_head,"tree":tree,"manifest_sha256":"e".repeat(64),
                "receipt_sha256":"9".repeat(64)}],
            "journal":journal,"live_state":live_path,
        });
        let invoke = |frame: serde_json::Value| {
            let mut child = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
                .arg("--root")
                .arg(&journal)
                .arg("review-run")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(frame.to_string().as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        };
        let mut wrong_signature = frame.clone();
        wrong_signature["signed"]["issuer"] = json!(sign(3));
        let rejected = invoke(wrong_signature);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        let result = invoke(frame);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stderr.is_empty());
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(!output.contains("synthetic-private-stderr"));
        assert!(!output.contains("synthetic-review-credential"));
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events[0]["kind"], "verified_test");
        assert_eq!(events[1]["kind"], "started");
        assert_eq!(events[2]["kind"], "observed");
        assert_eq!(
            events[3]["kind"],
            if failure { "diagnostic" } else { "completed" }
        );
        assert_eq!(events[4]["kind"], "outcome");
        assert_eq!(
            events[4]["result_code"],
            if failure {
                "infrastructure_error"
            } else {
                "passed"
            }
        );
        assert_eq!(events[4]["exit_code"], if failure { 7 } else { 0 });
        assert_eq!(events[4]["decision"].is_null(), failure);
    }
    assignment.expires_at = now;
    assert_eq!(
        run(
            &assignment,
            &approved,
            &credential,
            &input,
            &journal,
            |_| Lease::Current,
            |_| {}
        )
        .unwrap_err(),
        Error::Timeout
    );
}
