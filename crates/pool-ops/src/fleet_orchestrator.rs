//! Config-driven Fleet Orchestrator resolution and deterministic tick planning
//! (`AAF-05`).
//!
//! Layer 2 (`tixology-pool-ops`) stays independent of Layer 3 plugin crates:
//! Layer 4 (`crates/cli`) performs harness, cloud, and sandbox preflight
//! checks and supplies `PluginReadinessSummary` into `plan_orchestrator_tick`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::{
    model::CentralConfig,
    validate::{has_errors, validate_central_config, validate_secret_ref},
};

use crate::error::{PoolOpsError, PoolResult};

pub const DEFAULT_DWELL_SLA_SECS: u64 = 1800;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetConfigOverrides {
    pub placement: Option<String>,
    pub builder_slots: Option<u32>,
    pub slot_lease_seconds: Option<u64>,
    pub poll_interval_seconds: Option<u64>,
    pub drain_timeout_seconds: Option<u64>,
    pub max_recovery_attempts: Option<u32>,
    pub base_branch: Option<String>,
    pub broker_bind: Option<String>,
    pub github_repository: Option<String>,
    pub fallback_presets: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedFleetConfig {
    pub enabled: bool,
    pub placement: String,
    pub signer_ref: String,
    pub base_branch: String,
    pub builder_slots: u32,
    pub slot_lease_seconds: u64,
    pub poll_interval_seconds: u64,
    pub drain_timeout_seconds: u64,
    pub max_recovery_attempts: u32,
    pub fallback_presets: Vec<String>,
    pub broker_bind: Option<String>,
    pub github_repository: Option<String>,
    pub enforce_github_rulesets: bool,
    pub release_notes_delegated_ci_approval: bool,
    pub config_digest: String,
}

fn canonical_sha256(value: &Value) -> PoolResult<String> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| PoolOpsError::new("serialization_error", "failed to encode config digest"))?;
    Ok(Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Resolve `[listeners.fleet_orchestrator]` strictly from `CentralConfig` plus
/// optional CLI overrides.
pub fn resolve_fleet_orchestrator_config(
    central: &CentralConfig,
    overrides: &FleetConfigOverrides,
) -> PoolResult<ResolvedFleetConfig> {
    let diags = validate_central_config(central);
    if has_errors(&diags) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "central configuration failed validation",
        ));
    }
    let fo = central
        .listeners
        .fleet_orchestrator
        .as_ref()
        .ok_or_else(|| {
            PoolOpsError::new(
                "fleet_orchestrator_unconfigured",
                "listeners.fleet_orchestrator section is missing from central configuration",
            )
        })?;
    if !fo.enabled {
        return Err(PoolOpsError::new(
            "fleet_orchestrator_disabled",
            "listeners.fleet_orchestrator.enabled is false",
        ));
    }

    let placement = overrides
        .placement
        .clone()
        .unwrap_or_else(|| fo.placement.clone());
    if !central.placement.allowed.iter().any(|p| p == &placement) {
        return Err(PoolOpsError::new(
            "disallowed_placement",
            format!("placement '{placement}' is not in placement.allowed"),
        ));
    }
    if !validate_secret_ref(&fo.signer_ref) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "listeners.fleet_orchestrator.signer_ref must be a valid secret:// reference",
        ));
    }
    let builder_slots = overrides.builder_slots.unwrap_or(fo.builder_slots);
    let slot_lease_seconds = overrides
        .slot_lease_seconds
        .unwrap_or(fo.slot_lease_seconds);
    let poll_interval_seconds = overrides
        .poll_interval_seconds
        .unwrap_or(fo.poll_interval_seconds);
    let drain_timeout_seconds = overrides
        .drain_timeout_seconds
        .unwrap_or(fo.drain_timeout_seconds);
    let max_recovery_attempts = overrides
        .max_recovery_attempts
        .unwrap_or(fo.max_recovery_attempts);
    let base_branch = overrides
        .base_branch
        .clone()
        .unwrap_or_else(|| fo.base_branch.clone());
    let broker_bind = overrides
        .broker_bind
        .clone()
        .or_else(|| fo.broker_bind.clone());
    let github_repository = overrides
        .github_repository
        .clone()
        .or_else(|| fo.github_repository.clone());
    let fallback_presets = overrides
        .fallback_presets
        .clone()
        .unwrap_or_else(|| fo.fallback_presets.clone());

    if !(1..=64).contains(&builder_slots) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "builder_slots must be within 1..=64",
        ));
    }
    if !(60..=3600).contains(&slot_lease_seconds) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "slot_lease_seconds must be within 60..=3600",
        ));
    }
    if !(1..=300).contains(&poll_interval_seconds) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "poll_interval_seconds must be within 1..=300",
        ));
    }
    if !(10..=3600).contains(&drain_timeout_seconds) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "drain_timeout_seconds must be within 10..=3600",
        ));
    }
    if !(1..=16).contains(&max_recovery_attempts) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "max_recovery_attempts must be within 1..=16",
        ));
    }
    let mut seen = BTreeSet::new();
    for preset in &fallback_presets {
        if !seen.insert(preset.as_str()) {
            return Err(PoolOpsError::new(
                "invalid_config",
                format!("duplicate fallback preset '{preset}'"),
            ));
        }
        if !central.agents.presets.contains_key(preset) {
            return Err(PoolOpsError::new(
                "unknown_preset",
                format!("fallback preset '{preset}' is not defined in agents.presets"),
            ));
        }
    }

    let digest_doc = json!({
        "base_branch": base_branch,
        "broker_bind": broker_bind,
        "builder_slots": builder_slots,
        "drain_timeout_seconds": drain_timeout_seconds,
        "enabled": true,
        "enforce_github_rulesets": fo.enforce_github_rulesets,
        "fallback_presets": fallback_presets,
        "github_repository": github_repository,
        "max_recovery_attempts": max_recovery_attempts,
        "placement": placement,
        "poll_interval_seconds": poll_interval_seconds,
        "release_notes_delegated_ci_approval": fo.release_notes_delegated_ci_approval,
        "signer_ref": fo.signer_ref,
        "slot_lease_seconds": slot_lease_seconds,
    });
    let config_digest = canonical_sha256(&digest_doc)?;

    Ok(ResolvedFleetConfig {
        enabled: true,
        placement,
        signer_ref: fo.signer_ref.clone(),
        base_branch,
        builder_slots,
        slot_lease_seconds,
        poll_interval_seconds,
        drain_timeout_seconds,
        max_recovery_attempts,
        fallback_presets,
        broker_bind,
        github_repository,
        enforce_github_rulesets: fo.enforce_github_rulesets,
        release_notes_delegated_ci_approval: fo.release_notes_delegated_ci_approval,
        config_digest,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginReadinessSummary {
    pub harness: String,
    pub placement: String,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetWorkItem {
    pub task_id: String,
    pub status: String,
    #[serde(default)]
    pub requeue_reason: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub reviewer: Option<String>,
    #[serde(default)]
    pub dwell_secs: u64,
    #[serde(default)]
    pub uncertain_write: bool,
    #[serde(default)]
    pub worker_crashed: bool,
    #[serde(default)]
    pub lease_expired: bool,
    #[serde(default)]
    pub is_release_notes_pr: bool,
    #[serde(default)]
    pub pr_review_accepted: bool,
    #[serde(default)]
    pub pr_number: Option<u32>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub phase_release_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedAction {
    pub task_id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    pub exact_id: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestratorTickInput {
    pub observed_at: u64,
    pub draining: bool,
    pub idle_builder_slots: u32,
    #[serde(default)]
    pub integrator_pubkey: Option<String>,
    #[serde(default)]
    pub plugin_readiness: Vec<PluginReadinessSummary>,
    #[serde(default)]
    pub work_items: Vec<FleetWorkItem>,
    #[serde(default)]
    pub pending_revocations: Vec<String>,
    #[serde(default)]
    pub worktrees_needing_reset: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestratorTickOutcome {
    pub config_digest: String,
    pub observed_at: u64,
    pub draining: bool,
    pub plugins_ready: bool,
    pub actions: Vec<PlannedAction>,
    pub pending_revocations: Vec<String>,
    pub worktrees_needing_reset: Vec<String>,
}

/// Deterministic orchestrator tick planner combining central config, Layer 3
/// plugin readiness, drain gating, exact-ID multi-role routing, and fallback
/// routing without spawning subprocesses.
pub fn plan_orchestrator_tick(
    config: &ResolvedFleetConfig,
    input: &OrchestratorTickInput,
) -> OrchestratorTickOutcome {
    let plugins_ready = input.plugin_readiness.iter().all(|p| p.ready);
    let mut builder_slots_left = if input.draining || !plugins_ready {
        0
    } else {
        input.idle_builder_slots.min(config.builder_slots)
    };
    let mut actions = Vec::new();

    for item in &input.work_items {
        if item.uncertain_write {
            actions.push(PlannedAction {
                task_id: item.task_id.clone(),
                action: "reconcile_uncertain_receipt".into(),
                role: None,
                preset: None,
                exact_id: true,
                reason: "uncertain write requires receipt reconciliation before retry".into(),
            });
            continue;
        }
        // B8: Route terminal / in-flight statuses FIRST. Stale-lease, crash,
        // and dwell SLA recovery apply ONLY to `status == "claimed"`.
        match item.status.as_str() {
            "completed" | "resolved" | "closed" | "retired" => continue,
            "claimed" => {
                if item.worker_crashed
                    || item.lease_expired
                    || item.dwell_secs > DEFAULT_DWELL_SLA_SECS
                {
                    let preset = config.fallback_presets.first().cloned();
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: if preset.is_some() {
                            "switch_fallback_preset".into()
                        } else {
                            "quarantine_and_redispatch".into()
                        },
                        role: Some("builder".into()),
                        preset,
                        exact_id: true,
                        reason: if item.worker_crashed {
                            "worker crashed".into()
                        } else if item.lease_expired {
                            "lease expired".into()
                        } else {
                            "dwell SLA exceeded".into()
                        },
                    });
                }
                continue;
            }
            "reviewing" => continue,
            _ => {}
        }
        if input.draining {
            actions.push(PlannedAction {
                task_id: item.task_id.clone(),
                action: "deferred_drain".into(),
                role: None,
                preset: None,
                exact_id: true,
                reason: "fleet orchestrator is draining".into(),
            });
            continue;
        }
        if !plugins_ready {
            actions.push(PlannedAction {
                task_id: item.task_id.clone(),
                action: "deferred_plugin_not_ready".into(),
                role: None,
                preset: None,
                exact_id: true,
                reason: "required plugin preflight failed".into(),
            });
            continue;
        }
        if item.is_release_notes_pr && item.pr_review_accepted {
            actions.push(PlannedAction {
                task_id: item.task_id.clone(),
                action: "dispatch_release_notes_integration".into(),
                role: Some("detached_integrator".into()),
                preset: None,
                exact_id: true,
                reason: "accepted release-notes PR ready for integration".into(),
            });
            continue;
        }
        if item.phase_release_ready {
            actions.push(PlannedAction {
                task_id: item.task_id.clone(),
                action: "dispatch".into(),
                role: Some("release_agent".into()),
                preset: None,
                exact_id: true,
                reason: "phase_release_ready".into(),
            });
            continue;
        }
        match item.status.as_str() {
            "ready" => {
                if builder_slots_left > 0 {
                    builder_slots_left -= 1;
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "dispatch".into(),
                        role: Some("builder".into()),
                        preset: None,
                        exact_id: true,
                        reason: "fresh ready ticket".into(),
                    });
                } else {
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "deferred_capacity".into(),
                        role: Some("builder".into()),
                        preset: None,
                        exact_id: true,
                        reason: "no idle builder slot available".into(),
                    });
                }
            }
            "requeued" => match item.requeue_reason.as_deref() {
                Some("resumed") | Some("open") => {
                    if builder_slots_left > 0 {
                        builder_slots_left -= 1;
                        actions.push(PlannedAction {
                            task_id: item.task_id.clone(),
                            action: "dispatch".into(),
                            role: Some("builder".into()),
                            preset: None,
                            exact_id: true,
                            reason: format!(
                                "requeue_reason={}",
                                item.requeue_reason.as_deref().unwrap_or("resumed")
                            ),
                        });
                    } else {
                        actions.push(PlannedAction {
                            task_id: item.task_id.clone(),
                            action: "deferred_capacity".into(),
                            role: Some("builder".into()),
                            preset: None,
                            exact_id: true,
                            reason: "no idle builder slot available".into(),
                        });
                    }
                }
                Some("changes_requested") | Some("acceptance_invalidated") => {
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "dispatch".into(),
                        role: Some("review_fixer".into()),
                        preset: None,
                        exact_id: true,
                        reason: format!(
                            "requeue_reason={}",
                            item.requeue_reason.as_deref().unwrap_or("")
                        ),
                    });
                }
                None if item.reviewer.is_some() => {
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "dispatch".into(),
                        role: Some("review_fixer".into()),
                        preset: None,
                        exact_id: true,
                        reason: "interim signal: requeued with reviewer populated".into(),
                    });
                }
                _ => {
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "escalate_agent_doctor".into(),
                        role: Some("agent_doctor".into()),
                        preset: None,
                        exact_id: true,
                        reason: "unhandled requeue_reason".into(),
                    });
                }
            },
            "awaiting-review" | "awaiting_review" => {
                actions.push(PlannedAction {
                    task_id: item.task_id.clone(),
                    action: "dispatch".into(),
                    role: Some("reviewer".into()),
                    preset: None,
                    exact_id: true,
                    reason: "awaiting independent review".into(),
                });
            }
            "accepted" => {
                let collides = input.integrator_pubkey.as_deref().is_some_and(|ig| {
                    item.owner.as_deref() == Some(ig) || item.reviewer.as_deref() == Some(ig)
                });
                if collides {
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "escalate_operator".into(),
                        role: None,
                        preset: None,
                        exact_id: true,
                        reason: "integrator principal collides with owner or reviewer".into(),
                    });
                } else {
                    actions.push(PlannedAction {
                        task_id: item.task_id.clone(),
                        action: "dispatch".into(),
                        role: Some("detached_integrator".into()),
                        preset: None,
                        exact_id: true,
                        reason: "accepted review ready for integration".into(),
                    });
                }
            }
            "held" => {
                actions.push(PlannedAction {
                    task_id: item.task_id.clone(),
                    action: "escalate_agent_doctor".into(),
                    role: Some("agent_doctor".into()),
                    preset: None,
                    exact_id: true,
                    reason: "ticket is held".into(),
                });
            }
            other => {
                actions.push(PlannedAction {
                    task_id: item.task_id.clone(),
                    action: "escalate_agent_doctor".into(),
                    role: Some("agent_doctor".into()),
                    preset: None,
                    exact_id: true,
                    reason: format!("unhandled status '{other}'"),
                });
            }
        }
    }

    OrchestratorTickOutcome {
        config_digest: config.config_digest.clone(),
        observed_at: input.observed_at,
        draining: input.draining,
        plugins_ready,
        actions,
        pending_revocations: input.pending_revocations.clone(),
        worktrees_needing_reset: input.worktrees_needing_reset.clone(),
    }
}
