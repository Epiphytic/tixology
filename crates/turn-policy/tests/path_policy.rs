use std::collections::BTreeSet;

use serde_json::{Value, json};
use tixology_turn_policy::{
    AccessKind, LedgerState, PolicyRule, ToolAccess, classify_tool_event, default_harness_mapping,
    default_harness_mappings, evaluate_acknowledge, evaluate_handoff_policy, evaluate_restore,
    evaluate_tool_check, git_paths, is_tix_read, normalize_pure_paths, parse_ack_token,
    patch_paths, resolve_hook_event, seed_rules, shell_access, shell_words,
    validate_policy_response,
};

fn policy_reply(rules: Vec<Value>, paths: &[&str], ready: bool, unresolved: bool) -> Value {
    let mut requirements = Vec::new();
    for rule in &rules {
        if let Some(reqs) = rule.get("requirements").and_then(Value::as_array) {
            requirements.extend(reqs.iter().cloned());
        }
    }
    json!({
        "format": "path-policy-v1",
        "project": "proj",
        "ticket": "task-1",
        "revision": 2,
        "ready": ready,
        "unresolved_paths": unresolved,
        "paths": paths,
        "requirements": requirements,
        "rules": rules,
    })
}

#[test]
fn loads_all_four_external_harness_mappings() {
    let mappings = default_harness_mappings().unwrap();
    assert_eq!(mappings.len(), 4);
    let ids: BTreeSet<&str> = mappings.iter().map(|m| m.harness_id.as_str()).collect();
    assert_eq!(ids, BTreeSet::from(["agy", "claude", "codex", "opencode"]));
}

#[test]
fn resolves_events_and_classifies_tools_per_harness() {
    let agy = default_harness_mapping("agy").unwrap();
    let claude = default_harness_mapping("claude").unwrap();
    let codex = default_harness_mapping("codex").unwrap();
    let opencode = default_harness_mapping("opencode").unwrap();

    let agy_evt = resolve_hook_event(&agy, &json!({"hookEventName": "PreToolUse"})).unwrap();
    assert_eq!(agy_evt.canonical_event, "PreToolUse");
    let claude_evt =
        resolve_hook_event(&claude, &json!({"hook_event_name": "SessionStart"})).unwrap();
    assert_eq!(claude_evt.canonical_event, "SessionStart");
    let oc_evt =
        resolve_hook_event(&opencode, &json!({"type": "/api/session/{session}/abort"})).unwrap();
    assert_eq!(oc_evt.canonical_event, "Stop");

    let agy_edit = classify_tool_event(
        &json!({"toolCall": {"name": "edit_file", "args": {"Path": "src/lib.rs"}}}),
        &agy,
    )
    .unwrap();
    assert_eq!(agy_edit.kind, AccessKind::Edit);
    assert_eq!(agy_edit.paths, vec!["src/lib.rs"]);
    assert!(!agy_edit.unknown);

    assert!(
        classify_tool_event(
            &json!({"toolCall": {"name": "update_steps", "args": {}}}),
            &agy
        )
        .is_none()
    );
    assert!(
        classify_tool_event(
            &json!({"toolCall": {"name": "manage_task", "args": {"Action": "list"}}}),
            &agy
        )
        .is_none()
    );
    assert!(
        classify_tool_event(
            &json!({"toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "x"}}}),
            &agy
        )
        .unwrap()
        .unknown
    );

    let cross_key = classify_tool_event(
        &json!({"tool_name": "Read", "tool_input": {"file_path": "a.rs", "Path": "b.rs"}}),
        &claude,
    )
    .unwrap();
    assert!(cross_key.unknown);

    let patch_body = "*** Begin Patch\n*** Update File: a.rs\n*** Move to: b.rs\n*** Add File: c.rs\n*** End Patch\n";
    let codex_patch = classify_tool_event(
        &json!({"tool_name": "apply_patch", "tool_input": patch_body}),
        &codex,
    )
    .unwrap();
    assert_eq!(codex_patch.kind, AccessKind::Edit);
    assert_eq!(codex_patch.paths, vec!["a.rs", "b.rs", "c.rs"]);
    assert_eq!(patch_paths(patch_body), vec!["a.rs", "b.rs", "c.rs"]);

    let oc_read = classify_tool_event(
        &json!({"tool_name": "read", "tool_input": {"filePath": "src/main.rs"}}),
        &opencode,
    )
    .unwrap();
    assert_eq!(oc_read.kind, AccessKind::Read);
    assert_eq!(oc_read.paths, vec!["src/main.rs"]);
    assert!(!oc_read.unknown);
}

#[test]
fn shell_parsing_and_pure_path_normalization_fail_closed() {
    assert_eq!(shell_words("cat a.txt"), vec!["cat", "a.txt"]);
    assert!(shell_words("cat a.txt > out.txt").is_empty());
    assert!(shell_words("echo \"$HOME\"").is_empty());
    assert_eq!(
        shell_access("cargo test --locked"),
        (AccessKind::Test, vec![], true)
    );
    assert_eq!(
        shell_access("mv -- a.txt b.txt"),
        (
            AccessKind::Edit,
            vec!["a.txt".into(), "b.txt".into()],
            false
        )
    );
    assert_eq!(
        git_paths(&["status".into(), "-s".into(), "--".into(), "src/a.rs".into()]),
        Some((AccessKind::Read, vec!["src/a.rs".into()], false))
    );
    assert!(is_tix_read(
        &["tix".into(), "status".into(), "task-1".into()],
        "/usr/local/bin/tix"
    ));
    assert!(!is_tix_read(
        &["tix".into(), "complete".into(), "task-1".into()],
        "/usr/local/bin/tix"
    ));

    let (paths, unknown) = normalize_pure_paths("repo", &["src/../src/a.rs".into()]);
    assert!(!unknown);
    assert_eq!(paths, BTreeSet::from(["repo/src/a.rs".into()]));

    let (_, escaped) = normalize_pure_paths("", &["../outside".into()]);
    assert!(escaped);
}

#[test]
fn obligation_acknowledge_restore_and_handoff_lifecycle() {
    let mut ledger = LedgerState::new("11111111-2222-3333-4444-555555555555");
    let access = ToolAccess {
        kind: AccessKind::Edit,
        paths: BTreeSet::from(["src/output.rs".into()]),
        unknown: false,
    };
    let rule = json!({
        "id": "restriction",
        "revision": 1,
        "requirements": [{"kind": "test", "effect": "require", "test": "check-output"}],
    });
    let reply = validate_policy_response(
        &policy_reply(vec![rule.clone()], &["src/output.rs"], true, false),
        "proj",
        "task-1",
        2,
        &access.paths,
        false,
    )
    .unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    let first =
        evaluate_tool_check(&mut ledger, &access, Some("evt-1"), &reply, token, None).unwrap();
    assert_eq!(first["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = first["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("check-output"));
    let ack_cmd = reason.lines().last().unwrap();
    assert_eq!(parse_ack_token(ack_cmd), Some(token));

    // Retrying before ack is denied.
    let before_ack =
        evaluate_tool_check(&mut ledger, &access, Some("evt-2"), &reply, token, None).unwrap();
    assert_eq!(
        before_ack["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    // Acknowledge clears pending obligation.
    assert_eq!(
        evaluate_acknowledge(&mut ledger, ack_cmd, None),
        Some(json!({}))
    );
    assert_eq!(
        evaluate_tool_check(&mut ledger, &access, Some("evt-3"), &reply, token, None).unwrap(),
        json!({})
    );

    // Agy host format returns top-level decision=deny.
    let forbid = validate_policy_response(
        &policy_reply(
            vec![json!({
                "id": "deny-rule",
                "revision": 1,
                "requirements": [{"kind": "permission", "effect": "forbid", "action": "read"}],
            })],
            &["src/output.rs"],
            true,
            false,
        ),
        "proj",
        "task-1",
        2,
        &access.paths,
        false,
    )
    .unwrap();
    let agy_denied = evaluate_tool_check(
        &mut ledger,
        &access,
        Some("evt-4"),
        &forbid,
        token,
        Some("agy"),
    )
    .unwrap();
    assert_eq!(agy_denied["decision"], "deny");

    // Restore re-announces rules cleanly.
    let restored = evaluate_restore(&mut ledger, json!(["compact", "s1"]), &reply).unwrap();
    assert!(
        restored["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("check-output")
    );
    // Duplicate restore is silent.
    assert_eq!(
        evaluate_restore(&mut ledger, json!(["compact", "s1"]), &reply).unwrap(),
        json!({})
    );

    // Seed rules and check paired_file_edit handoff gate.
    let mut fresh = LedgerState::new("11111111-2222-3333-4444-555555555555");
    seed_rules(
        &mut fresh,
        &[PolicyRule {
            id: "pair".into(),
            revision: 1,
            requirements: vec![],
        }],
    )
    .unwrap();
    let paired = validate_policy_response(
        &policy_reply(
            vec![json!({
                "id": "pair",
                "revision": 1,
                "requirements": [{"kind": "paired_file_edit", "effect": "require", "file": "docs/spec.md"}],
            })],
            &["src/output.rs"],
            true,
            true,
        ),
        "proj",
        "task-1",
        2,
        &BTreeSet::from(["src/output.rs".into()]),
        false,
    );
    assert!(paired.is_ok());
    let paired_ok = validate_policy_response(
        &policy_reply(
            vec![json!({
                "id": "pair",
                "revision": 1,
                "requirements": [{"kind": "paired_file_edit", "effect": "require", "file": "docs/spec.md"}],
            })],
            &["src/output.rs"],
            true,
            false,
        ),
        "proj",
        "task-1",
        2,
        &BTreeSet::from(["src/output.rs".into()]),
        false,
    )
    .unwrap();
    assert!(
        evaluate_handoff_policy(
            &fresh,
            &BTreeSet::from(["src/output.rs".into()]),
            &paired_ok
        )
        .is_err()
    );
    assert!(
        evaluate_handoff_policy(
            &fresh,
            &BTreeSet::from(["src/output.rs".into(), "docs/spec.md".into()]),
            &paired_ok
        )
        .is_ok()
    );
}
