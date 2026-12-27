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

    // Checked-in .tixology/config.toml ships with enabled = true; explicit disabled config fails closed.
    let repo_toml = include_str!("../../../.tixology/config.toml");
    let loaded = resolve_central_config(Some(repo_toml), None, &Default::default()).unwrap();
    assert!(
        resolve_fleet_orchestrator_config(&loaded.config, &FleetConfigOverrides::default())
            .unwrap()
            .enabled
    );
    let disabled_toml = repo_toml.replace(
        "[listeners.fleet_orchestrator]\nenabled = true",
        "[listeners.fleet_orchestrator]\nenabled = false",
    );
    let disabled_loaded =
        resolve_central_config(Some(&disabled_toml), None, &Default::default()).unwrap();
    assert_eq!(
        resolve_fleet_orchestrator_config(
            &disabled_loaded.config,
            &FleetConfigOverrides::default()
        )
        .unwrap_err()
        .code,
        "fleet_orchestrator_disabled"
    );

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

    // B8: Stale lease flags on non-claimed statuses must NOT route to Builder fallback.
    let b8_input = OrchestratorTickInput {
        observed_at: 2000,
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
                task_id: "b8-done".into(),
                status: "completed".into(),
                requeue_reason: None,
                owner: None,
                reviewer: None,
                dwell_secs: 9999,
                uncertain_write: false,
                worker_crashed: true,
                lease_expired: true,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
            FleetWorkItem {
                task_id: "b8-accepted".into(),
                status: "accepted".into(),
                requeue_reason: None,
                owner: Some("2".repeat(64)),
                reviewer: Some("3".repeat(64)),
                dwell_secs: 9999,
                uncertain_write: false,
                worker_crashed: false,
                lease_expired: true,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
            FleetWorkItem {
                task_id: "b8-rf".into(),
                status: "requeued".into(),
                requeue_reason: Some("changes_requested".into()),
                owner: None,
                reviewer: Some("3".repeat(64)),
                dwell_secs: 9999,
                uncertain_write: false,
                worker_crashed: false,
                lease_expired: true,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
            FleetWorkItem {
                task_id: "b8-open".into(),
                status: "requeued".into(),
                requeue_reason: Some("open".into()),
                owner: None,
                reviewer: None,
                dwell_secs: 0,
                uncertain_write: false,
                worker_crashed: false,
                lease_expired: true,
                is_release_notes_pr: false,
                pr_review_accepted: false,
                pr_number: None,
                head_sha: None,
                phase_release_ready: false,
            },
        ],
        pending_revocations: vec![],
        worktrees_needing_reset: vec![],
    };
    let b8_out = plan_orchestrator_tick(&resolved, &b8_input);
    assert_eq!(b8_out.actions.len(), 3);
    assert_eq!(b8_out.actions[0].task_id, "b8-accepted");
    assert_eq!(
        b8_out.actions[0].role.as_deref(),
        Some("detached_integrator")
    );
    assert_eq!(b8_out.actions[1].task_id, "b8-rf");
    assert_eq!(b8_out.actions[1].role.as_deref(), Some("review_fixer"));
    assert_eq!(b8_out.actions[2].task_id, "b8-open");
    assert_eq!(b8_out.actions[2].role.as_deref(), Some("builder"));
}
