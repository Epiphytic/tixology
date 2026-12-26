use serde_json::json;
use tixology_config_core::{
    model::{AgentDoctorListenerConfig, CentralConfig, CliOverrides},
    resolve_central_config,
};
use tixology_pool_ops::agent_doctor::{
    DoctorConfigOverrides, extract_supervision_doctor_signals, resolve_agent_doctor_config,
};

#[test]
fn resolves_enabled_agent_doctor_config_and_rejects_disabled_or_invalid() {
    let mut cfg = CentralConfig::default();
    assert!(
        resolve_agent_doctor_config(&cfg, &DoctorConfigOverrides::default())
            .is_err_and(|e| e.code == "agent_doctor_unconfigured")
    );

    cfg.listeners.agent_doctor = Some(AgentDoctorListenerConfig::default());
    assert!(
        resolve_agent_doctor_config(&cfg, &DoctorConfigOverrides::default())
            .is_err_and(|e| e.code == "agent_doctor_disabled")
    );

    let toml = r#"
schema_version = 1

[listeners.agent_doctor]
enabled = true
placement = "local"
signer_ref = "secret://roles/agent-doctor"
interval_seconds = 3600
stuck_dwell_sla_seconds = 1800
max_recovery_attempts = 3
investigation_branch = "/task/investigations/"
auto_file_harness_bugs = true
safe_worktree_prune = false
dedup_cooldown_seconds = 21600
managed_permissions = ["observe", "transcript", "screen"]
"#;
    let resolved = resolve_central_config(Some(toml), None, &CliOverrides::default()).unwrap();
    let doc_cfg = resolve_agent_doctor_config(&resolved.config, &DoctorConfigOverrides::default())
        .expect("enabled config resolves cleanly");
    assert_eq!(doc_cfg.interval_seconds, 3600);
    assert_eq!(doc_cfg.config_digest.len(), 64);

    let bad_override = DoctorConfigOverrides {
        interval_seconds: Some(30),
        ..Default::default()
    };
    assert!(resolve_agent_doctor_config(&resolved.config, &bad_override).is_err());

    let bad_branch = DoctorConfigOverrides {
        investigation_branch: Some("/task/delivery/".into()),
        ..Default::default()
    };
    assert!(resolve_agent_doctor_config(&resolved.config, &bad_branch).is_err());
}

#[test]
fn extracts_supervision_signals_cleanly() {
    let assessment = json!({
        "slots": [
            { "slot_id": "slot-1", "classification": "eligible_work_without_host" },
            { "slot_id": "slot-2", "classification": "lease_not_fresh" },
            { "slot_id": "slot-3", "classification": "human_blocked" },
            { "slot_id": "slot-4", "classification": "productive" },
        ],
        "role_issues": ["reviewer_queue_stale"],
    });
    let signals = extract_supervision_doctor_signals(&assessment);
    assert_eq!(signals["human_hold_active"], true);
    assert_eq!(signals["ready_not_ingested"], true);
    assert_eq!(signals["wedged_slots"], json!(["slot-2"]));
    assert_eq!(signals["symptoms"].as_array().unwrap().len(), 4);
}
