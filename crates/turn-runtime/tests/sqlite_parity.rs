use std::{collections::HashMap, fs, os::unix::fs::PermissionsExt};

use serde_json::json;
use tempfile::tempdir;
use tixology_turn_policy::default_harness_mapping;
use tixology_turn_runtime::{
    binding::TurnBinding,
    turn_update::{
        TurnUpdateRequest, accept_agy_exit, agy_can_deliver, bind_outbox, enqueue_turn, host_turn,
        open_outbox, prepare_handoff, record_agy_stop, request_completion, run_turn_update,
    },
};

#[test]
fn agy_stop_gate_blocks_continuation_override_and_requires_exit() {
    let tmp = tempdir().unwrap();
    let bp = tmp.path().join("binding.json");
    let conn = open_outbox(&bp).unwrap();
    record_agy_stop(&conn, "awaiting_exit").unwrap();
    assert!(!agy_can_deliver(&conn).unwrap());
    record_agy_stop(&conn, "held").unwrap();
    record_agy_stop(&conn, "awaiting_exit").unwrap();
    assert!(accept_agy_exit(&conn).is_err());
    assert!(!agy_can_deliver(&conn).unwrap());

    let bp2 = tmp.path().join("binding2.json");
    let conn2 = open_outbox(&bp2).unwrap();
    record_agy_stop(&conn2, "awaiting_exit").unwrap();
    accept_agy_exit(&conn2).unwrap();
    assert!(agy_can_deliver(&conn2).unwrap());
}

#[test]
fn host_turn_covers_all_four_harnesses() {
    let (_, codex) = host_turn(&json!({"hook_event_name": "Stop", "turn_id": "t-1"}), false)
        .unwrap()
        .unwrap();
    assert_eq!(codex, "codex:t-1");

    let (_, claude) = host_turn(
        &json!({"hook_event_name": "Stop", "session_id": "s-1", "prompt_id": "p-1"}),
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(claude, "claude:s-1:p-1");

    let (_, oc) = host_turn(
        &json!({"hook_event_name": "Stop", "opencode_message_id": "msg-9"}),
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(oc, "opencode:msg-9");

    // Managed agy rejects incomplete legacy event.
    assert!(
        host_turn(
            &json!({"hookEventName": "Stop", "fullyIdle": true, "conversationId": "c-1"}),
            true
        )
        .unwrap()
        .is_none()
    );

    let tmp = tempdir().unwrap();
    let transcript = tmp.path().join("transcript.jsonl");
    fs::write(
        &transcript,
        r#"{"type":"USER_INPUT","step_index":3,"created_at":"2026-12-25T00:00:00Z"}
"#,
    )
    .unwrap();
    let (_, agy) = host_turn(
        &json!({
            "hookEventName": "Stop",
            "fullyIdle": true,
            "executionNum": 0,
            "continuationActive": false,
            "terminationReason": "NO_TOOL_CALL",
            "conversationId": "c-1",
            "rootConversationId": "c-1",
            "transcriptPath": transcript.to_string_lossy(),
        }),
        true,
    )
    .unwrap()
    .unwrap();
    assert_eq!(agy, "antigravity:c-1:3:2026-12-25T00:00:00Z");
}

#[test]
fn outbox_status_completion_and_handoff_round_trip() {
    let tmp = tempdir().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let binding_path = state.join("binding.json");
    let binding = TurnBinding {
        project: "tixology".into(),
        ticket: "task-7".into(),
        claim: "a".repeat(64),
        origin: Some("http://127.0.0.1:9".into()),
        signer: Some("b".repeat(64)),
        generation: Some("c".repeat(64)),
    };
    fs::write(&binding_path, serde_json::to_vec(&binding).unwrap()).unwrap();
    fs::set_permissions(&binding_path, fs::Permissions::from_mode(0o600)).unwrap();

    let selection = json!(["profile", "dev"]);
    let conn = open_outbox(&binding_path).unwrap();
    bind_outbox(&conn, &binding, &selection).unwrap();

    let env_map = HashMap::new();
    enqueue_turn(&conn, &binding, "Codex", "codex:t-1", &env_map, None).unwrap();
    request_completion(&conn, "Done").unwrap();
    assert!(request_completion(&conn, "Other").is_err());

    let mut run_env = HashMap::new();
    run_env.insert(
        "TIXOLOGY_TURN_BINDING".into(),
        binding_path.to_string_lossy().into(),
    );
    run_env.insert("TIXOLOGY_PROFILE".into(), "dev".into());
    let codex = default_harness_mapping("codex").unwrap();
    let (status_out, code) = run_turn_update(
        &TurnUpdateRequest {
            mode: "status",
            comment: None,
            evidence: None,
            assigned_hook: false,
            stdin_bytes: &[],
        },
        &mut run_env,
        &codex,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert!(status_out.contains("codex:t-1"));

    // Separate binding verifies prepare_handoff conflicts cleanly with completion.
    let bp2 = state.join("binding2.json");
    let ctx = json!({"task": {"id": "task-7"}, "revision": 2});
    let op_id = prepare_handoff(
        &bp2,
        &binding,
        &ctx,
        "prepare-review-handoff",
        Some(&"d".repeat(40)),
        Some("All tests pass"),
    )
    .unwrap();
    assert_eq!(op_id.len(), 64);
    assert!(
        prepare_handoff(
            &bp2,
            &binding,
            &ctx,
            "prepare-review-handoff",
            Some(&"e".repeat(40)),
            Some("Different"),
        )
        .is_err()
    );
}
