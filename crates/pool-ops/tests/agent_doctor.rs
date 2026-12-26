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
fn extracts_supervision_signals_from_real_supervision_assess_output() {
    // B3: Use REAL `supervision::assess` output (`issues[]` + `slot_states`),
    // NOT an invented `slots[]` / `classification` shape!
    let snapshot = json!({
        "configured_slots": ["slot-1", "slot-2", "slot-3", "slot-4"],
        "sampled_at": 1_800_000_000.0,
        "slots": [
            {
                "slot": "slot-1",
                "host_state": "idle",
                "scope_verified": true,
                "active_claim": false,
                "ready": ["t-100"]
            },
            {
                "slot": "slot-2",
                "host_state": "live",
                "scope_verified": true,
                "active_claim": true,
                "owner": "pk2",
                "binding": {
                    "origin": "https://tix.dev.epiphytic.org",
                    "project": "tixology",
                    "ticket": "t-200",
                    "signer": "pk2",
                    "generation": "g1",
                    "claim": "c1"
                },
                "signed": {
                    "id": "t-200",
                    "claimant": "pk2",
                    "generation": "g1",
                    "status": "claimed",
                    "expires_at": 1_799_999_900
                }
            },
            {
                "slot": "slot-3",
                "host_state": "idle",
                "scope_verified": true,
                "human_block": true,
                "active_claim": false
            },
            {
                "slot": "slot-4",
                "host_state": "live",
                "host": { "pid": 4242, "birth": 1_799_999_000.0 },
                "scope_verified": true,
                "active_claim": true,
                "owner": "pk4",
                "operation": "build",
                "command_at": 1_799_999_990.0,
                "ready": [],
                "binding": {
                    "origin": "https://tix.dev.epiphytic.org",
                    "project": "tixology",
                    "ticket": "t-400",
                    "signer": "pk4",
                    "generation": "g4",
                    "claim": "c4"
                },
                "signed": {
                    "id": "t-400",
                    "claimant": "pk4",
                    "generation": "g4",
                    "status": "claimed",
                    "expires_at": 1_800_000_900
                }
            }
        ],
        "role_issues": ["reviewer"]
    });
    let assessment =
        tixology_pool_ops::supervision::assess(&snapshot, Some(1_800_000_000.0)).unwrap();
    let signals = extract_supervision_doctor_signals(&assessment);
    assert_eq!(signals["human_hold_active"], true);
    assert_eq!(signals["ready_not_ingested"], true);
    assert_eq!(signals["wedged_slots"], json!(["slot-2"]));
    let syms = signals["symptoms"].as_array().unwrap();
    assert!(
        syms.iter()
            .any(|s| s["code"] == "eligible_work_without_host")
    );
    assert!(syms.iter().any(|s| s["code"] == "lease_not_fresh"));
    assert!(syms.iter().any(|s| s["code"] == "human_blocked"));
    assert!(syms.iter().any(|s| s["code"] == "role_unverified"));
    assert!(!syms.iter().any(|s| s["code"] == "productive"));
}
