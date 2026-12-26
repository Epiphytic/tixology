use tixology_config_core::{
    model::{CentralConfig, FleetOrchestratorListenerConfig, ModelArgPreset},
    resolve_central_config,
};
use tixology_pool_ops::fleet_orchestrator::{
    FleetConfigOverrides, FleetWorkItem, OrchestratorTickInput, PluginReadinessSummary,
    plan_orchestrator_tick, resolve_fleet_orchestrator_config,
};

#[test]
fn resolves_fleet_config_and_plans_multi_role_fallback_and_drain() {
    let mut cfg = CentralConfig::default();
    cfg.agents.presets.insert(
        "builder-default".into(),
        ModelArgPreset {
            harness: "codex".into(),
            model: "default".into(),
            args: vec![],
            description: None,
        },
    );
    cfg.agents.presets.insert(
        "builder-alt".into(),
        ModelArgPreset {
            harness: "claude".into(),
            model: "opus".into(),
            args: vec![],
            description: None,
        },
    );
    cfg.listeners.fleet_orchestrator = Some(FleetOrchestratorListenerConfig {
        enabled: true,
        fallback_presets: vec!["builder-alt".into()],
        builder_slots: 1,
        ..FleetOrchestratorListenerConfig::default()
    });

    let resolved = resolve_fleet_orchestrator_config(
        &cfg,
        &FleetConfigOverrides {
            builder_slots: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(resolved.builder_slots, 1);
    assert_eq!(resolved.config_digest.len(), 64);

    // Checked-in .tixology/config.toml resolves cleanly.
    let repo_toml = include_str!("../../../.tixology/config.toml");
    let loaded = resolve_central_config(Some(repo_toml), None, &Default::default()).unwrap();
    assert!(resolve_fleet_orchestrator_config(&loaded.config, &FleetConfigOverrides::default()).is_ok());

    let input = OrchestratorTickInput {
        observed_at: 1000,
        draining: false,
        idle_builder_slots: 2,
        integrator_pubkey: Some("4".repeat(64)),
        plugin_readiness: vec![PluginReadinessSummary {
            harness: "codex".into(),
            placement: "local".into(),
            ready: true,
            detail: None,
        }],
        work_items: vec![
            FleetWorkItem {
                task_id: "t-ready-1".into(),
                status: "ready".into(),
                requeue_reason: None,
                owner: None,
                reviewer: None,
                dwell_secs: 10,
                uncertain_write: false,
                worker_crashed: false,
                lease_expired: false,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
            FleetWorkItem {
                task_id: "t-ready-2".into(),
                status: "ready".into(),
                requeue_reason: None,
                owner: None,
                reviewer: None,
                dwell_secs: 10,
                uncertain_write: false,
                worker_crashed: false,
                lease_expired: false,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
            FleetWorkItem {
                task_id: "t-rf".into(),
                status: "requeued".into(),
                requeue_reason: Some("changes_requested".into()),
                owner: None,
                reviewer: Some("3".repeat(64)),
                dwell_secs: 10,
                uncertain_write: false,
                worker_crashed: false,
                lease_expired: false,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
            FleetWorkItem {
                task_id: "t-crash".into(),
                status: "claimed".into(),
                requeue_reason: None,
                owner: None,
                reviewer: None,
                dwell_secs: 10,
                uncertain_write: false,
                worker_crashed: true,
                lease_expired: false,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
        ],
        pending_revocations: vec!["2".repeat(64)],
        worktrees_needing_reset: vec!["slot-1".into()],
    };
    let out = plan_orchestrator_tick(&resolved, &input);
    assert!(out.plugins_ready);
    assert_eq!(out.actions.len(), 4);
    assert_eq!(out.actions[0].action, "dispatch");
    assert_eq!(out.actions[0].role.as_deref(), Some("builder"));
    assert_eq!(out.actions[1].action, "deferred_capacity");
    assert_eq!(out.actions[2].action, "dispatch");
    assert_eq!(out.actions[2].role.as_deref(), Some("review_fixer"));
    assert_eq!(out.actions[3].action, "switch_fallback_preset");
    assert_eq!(out.actions[3].preset.as_deref(), Some("builder-alt"));
}
