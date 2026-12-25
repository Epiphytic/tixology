use std::{collections::HashMap, fs, os::unix::fs::PermissionsExt};

use serde_json::json;
use tempfile::tempdir;
use tixology_turn_runtime::{
    agent_launch::verify_enrolled_signer,
    pool_rollout::{
        RestartMode, is_managed_loop, is_valid_operation_id, pool_status, read_taint,
        request_taint, scope_digest, write_record,
    },
};

#[test]
fn pool_rollout_taint_precedence_and_status() {
    let tmp = tempdir().unwrap();
    let loop_dir = tmp.path().join("build-pool/slot-1/loop");
    fs::create_dir_all(&loop_dir).unwrap();
    fs::set_permissions(&loop_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(is_managed_loop(&loop_dir));
    assert!(!is_managed_loop(tmp.path()));

    request_taint(&loop_dir, RestartMode::Drain).unwrap();
    assert_eq!(read_taint(&loop_dir).unwrap(), Some(RestartMode::Drain));
    request_taint(&loop_dir, RestartMode::Immediate).unwrap();
    assert_eq!(read_taint(&loop_dir).unwrap(), Some(RestartMode::Immediate));
    // Drain cannot downgrade immediate.
    request_taint(&loop_dir, RestartMode::Drain).unwrap();
    assert_eq!(read_taint(&loop_dir).unwrap(), Some(RestartMode::Immediate));

    let op = format!("12345-{}", "a".repeat(32));
    assert!(is_valid_operation_id(&op));
    assert!(!is_valid_operation_id("0-bad"));

    let digest = scope_digest(&json!({"b": 1, "a": 2})).unwrap();
    assert_eq!(digest.len(), 64);

    write_record(&loop_dir, ".pool-claiming", &json!([1, 1])).unwrap();
    let status = pool_status(&loop_dir).unwrap();
    assert_eq!(status["taint"], "immediate");
    assert_eq!(status["managed"], true);
}

#[test]
fn verify_enrolled_signer_accepts_match_and_rejects_mismatch() {
    let tmp = tempdir().unwrap();
    let good_key = "f".repeat(64);
    let mock = tmp.path().join("tix");
    fs::write(
        &mock,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"pubkey\" ]; then printf '%s\\n' '{good_key}'; fi\nexit 0\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();

    let env_map = HashMap::new();
    assert!(verify_enrolled_signer(mock.to_str().unwrap(), &good_key, &env_map).is_ok());
    assert!(verify_enrolled_signer(mock.to_str().unwrap(), &"0".repeat(64), &env_map).is_err());
    assert!(verify_enrolled_signer(mock.to_str().unwrap(), "not-a-key", &env_map).is_err());
}
