use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_turn_policy::{
    MAX_WASM_PAYLOAD_BYTES, canonical_json_bytes,
    wasm_api::{
        classify_tool_access_json, evaluate_path_policy_json, project_role_guidance_json,
        resolve_hook_event_json, verify_execution_brief_json,
    },
};

#[test]
fn wasm_envelopes_enforce_64kib_and_round_trip() {
    let oversized = "x".repeat(MAX_WASM_PAYLOAD_BYTES + 1);
    let err: Value = serde_json::from_str(&project_role_guidance_json(&oversized)).unwrap();
    assert_eq!(err["ok"], false);
    assert_eq!(err["error"]["code"], "payload_too_large");

    let role_resp: Value = serde_json::from_str(&project_role_guidance_json(
        &json!({"role": "integrator", "task": "task-9"}).to_string(),
    ))
    .unwrap();
    assert_eq!(role_resp["ok"], true);
    assert!(
        role_resp["data"]["guidance"]
            .as_str()
            .unwrap()
            .contains("tix request GET /tasks/task-9/detached-review")
    );

    let event_resp: Value = serde_json::from_str(&resolve_hook_event_json(
        &json!({"harness_id": "agy", "event": {"hookEventName": "Stop"}}).to_string(),
    ))
    .unwrap();
    assert_eq!(event_resp["ok"], true);
    assert_eq!(event_resp["data"]["canonical_event"], "Stop");

    let access_resp: Value = serde_json::from_str(&classify_tool_access_json(
        &json!({
            "harness_id": "claude",
            "cwd": "workspace",
            "event": {"tool_name": "Edit", "tool_input": {"file_path": "src/lib.rs"}},
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(access_resp["ok"], true);
    assert_eq!(access_resp["data"]["access"]["kind"], "edit");
    assert_eq!(
        access_resp["data"]["access"]["paths"],
        json!(["src/lib.rs"])
    );
    assert_eq!(access_resp["data"]["access"]["unknown"], false);

    let escape_resp: Value = serde_json::from_str(&classify_tool_access_json(
        &json!({
            "harness_id": "claude",
            "cwd": "/w/repo",
            "event": {"tool_name": "Read", "tool_input": {"file_path": "../../etc/passwd"}},
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(escape_resp["ok"], true);
    assert_eq!(escape_resp["data"]["access"]["unknown"], true);
    assert_eq!(escape_resp["data"]["access"]["paths"], json!([]));

    let generation = "c".repeat(64);
    let payload = json!({
        "format": "execution-brief-v1",
        "project": "p",
        "generation": generation,
        "revision": 1,
        "task": {"id": "t", "document": {}},
        "progress": {},
        "policy": {"ready": true, "requirements": [], "conflicts": [], "missing_permissions": []},
        "input_revisions": {"pinned": 1},
        "rules": [],
        "references": [],
        "dependencies": [],
        "pending_changes": [],
        "workflow": {},
        "state": null,
        "review": "pending",
        "blockers": null,
        "verification": null,
    });
    let sha = hex::encode(Sha256::digest(canonical_json_bytes(&payload).unwrap()));
    let brief_resp: Value = serde_json::from_str(&verify_execution_brief_json(
        &json!({
            "envelope": {"payload": payload, "sha256": sha},
            "project": "p",
            "ticket": "t",
            "generation": generation,
            "revision": 1,
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(brief_resp["ok"], true);
    assert_eq!(brief_resp["data"]["sha256"], sha);

    let eval_resp: Value = serde_json::from_str(&evaluate_path_policy_json(
        &json!({
            "ledger": {"session": "s1", "tracked": [], "announced": [], "pending": [], "reset": null},
            "access": {"kind": "edit", "paths": ["src/a.rs"], "unknown": false},
            "policy_response": {
                "format": "path-policy-v1",
                "project": "p",
                "ticket": "t",
                "revision": 1,
                "ready": true,
                "unresolved_paths": false,
                "paths": ["src/a.rs"],
                "requirements": [],
                "rules": [],
            },
            "project": "p",
            "ticket": "t",
            "revision": 1,
            "ack_token": "0123456789abcdef0123456789abcdef",
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(eval_resp["ok"], true);
    assert_eq!(eval_resp["data"]["output"], json!({}));
}

#[test]
fn unknown_harness_errors_do_not_echo_raw_harness_id() {
    use tixology_turn_policy::{
        default_harness_mapping_json,
        wasm_api::{classify_tool_access_json, resolve_hook_event_json},
    };

    let canary = "sk-CANARY_HARNESS_ID_987654";
    let direct = default_harness_mapping_json(canary).unwrap_err();
    assert_eq!(direct.code, "unknown_harness");
    assert!(
        !direct.message.contains(canary),
        "raw harness_id leaked: {}",
        direct.message
    );

    let hook_resp = resolve_hook_event_json(
        &json!({ "harness_id": canary, "event": { "hook_event_name": "Stop" } }).to_string(),
    );
    assert!(
        !hook_resp.contains(canary),
        "raw harness_id leaked from resolve_hook_event: {hook_resp}"
    );

    let tool_resp = classify_tool_access_json(
        &json!({
            "harness_id": canary,
            "cwd": "workspace",
            "event": { "tool_name": "Edit", "tool_input": { "file_path": "src/a.rs" } }
        })
        .to_string(),
    );
    assert!(
        !tool_resp.contains(canary),
        "raw harness_id leaked from classify_tool_access: {tool_resp}"
    );
}

#[test]
fn project_role_guidance_returns_unknown_workflow_role_error() {
    use tixology_turn_policy::wasm_api::project_role_guidance_json;
    let resp: Value = serde_json::from_str(&project_role_guidance_json(
        &json!({ "role": "invalid-role" }).to_string(),
    ))
    .unwrap();
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["error"]["code"], "invalid_role");
    assert_eq!(resp["error"]["message"], "unknown workflow role");
}
