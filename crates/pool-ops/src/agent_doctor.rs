//! Config-driven Agent Doctor resolution and supervision signal bridge (`AAF-06`).
//!
//! Bridges `tixology-config-core` (`[listeners.agent_doctor]`) and
//! `crate::supervision::assess` output without modifying `hourly_watchdog.rs`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::{
    model::CentralConfig,
    validate::{
        VALID_DOCTOR_MANAGED_PERMISSIONS, has_errors, is_valid_doctor_investigation_branch,
        validate_central_config, validate_secret_ref,
    },
};

use crate::error::{PoolOpsError, PoolResult};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorConfigOverrides {
    pub placement: Option<String>,
    pub interval_seconds: Option<u64>,
    pub stuck_dwell_sla_seconds: Option<u64>,
    pub max_recovery_attempts: Option<u32>,
    pub investigation_parent_id: Option<String>,
    pub investigation_branch: Option<String>,
    pub auto_file_harness_bugs: Option<bool>,
    pub safe_worktree_prune: Option<bool>,
    pub dedup_cooldown_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDoctorConfig {
    pub enabled: bool,
    pub placement: String,
    pub signer_ref: String,
    pub interval_seconds: u64,
    pub stuck_dwell_sla_seconds: u64,
    pub max_recovery_attempts: u32,
    pub investigation_parent_id: Option<String>,
    pub investigation_branch: String,
    pub auto_file_harness_bugs: bool,
    pub safe_worktree_prune: bool,
    pub dedup_cooldown_seconds: u64,
    pub managed_permissions: Vec<String>,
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

/// Resolve `[listeners.agent_doctor]` strictly from `CentralConfig` plus
/// optional CLI overrides, enforcing read-only `managed_permissions`.
pub fn resolve_agent_doctor_config(
    central: &CentralConfig,
    overrides: &DoctorConfigOverrides,
) -> PoolResult<ResolvedDoctorConfig> {
    let diags = validate_central_config(central);
    if has_errors(&diags) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "central configuration failed validation",
        ));
    }
    let ad = central.listeners.agent_doctor.as_ref().ok_or_else(|| {
        PoolOpsError::new(
            "agent_doctor_unconfigured",
            "listeners.agent_doctor section is missing from central configuration",
        )
    })?;
    if !ad.enabled {
        return Err(PoolOpsError::new(
            "agent_doctor_disabled",
            "listeners.agent_doctor.enabled is false",
        ));
    }
    let placement = overrides
        .placement
        .clone()
        .unwrap_or_else(|| ad.placement.clone());
    if !central.placement.allowed.iter().any(|p| p == &placement) {
        return Err(PoolOpsError::new(
            "disallowed_placement",
            format!("placement '{placement}' is not in placement.allowed"),
        ));
    }
    if !validate_secret_ref(&ad.signer_ref) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "listeners.agent_doctor.signer_ref must be a valid secret:// reference",
        ));
    }
    let interval_seconds = overrides.interval_seconds.unwrap_or(ad.interval_seconds);
    let stuck_dwell_sla_seconds = overrides
        .stuck_dwell_sla_seconds
        .unwrap_or(ad.stuck_dwell_sla_seconds);
    let max_recovery_attempts = overrides
        .max_recovery_attempts
        .unwrap_or(ad.max_recovery_attempts);
    let investigation_parent_id = overrides
        .investigation_parent_id
        .clone()
        .or_else(|| ad.investigation_parent_id.clone());
    let investigation_branch = overrides
        .investigation_branch
        .clone()
        .unwrap_or_else(|| ad.investigation_branch.clone());
    let auto_file_harness_bugs = overrides
        .auto_file_harness_bugs
        .unwrap_or(ad.auto_file_harness_bugs);
    let safe_worktree_prune = overrides
        .safe_worktree_prune
        .unwrap_or(ad.safe_worktree_prune);
    let dedup_cooldown_seconds = overrides
        .dedup_cooldown_seconds
        .unwrap_or(ad.dedup_cooldown_seconds);

    if !(300..=86_400).contains(&interval_seconds) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "interval_seconds must be within 300..=86400",
        ));
    }
    if !(60..=86_400).contains(&stuck_dwell_sla_seconds) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "stuck_dwell_sla_seconds must be within 60..=86400",
        ));
    }
    if !(1..=16).contains(&max_recovery_attempts) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "max_recovery_attempts must be within 1..=16",
        ));
    }
    if !(60..=604_800).contains(&dedup_cooldown_seconds) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "dedup_cooldown_seconds must be within 60..=604800",
        ));
    }
    if !is_valid_doctor_investigation_branch(&investigation_branch) {
        return Err(PoolOpsError::new(
            "invalid_config",
            "investigation_branch must be a canonical diagnostic root under /task/",
        ));
    }
    let mut seen_perms = BTreeSet::new();
    for p in &ad.managed_permissions {
        if !VALID_DOCTOR_MANAGED_PERMISSIONS.contains(&p.as_str()) || !seen_perms.insert(p.as_str())
        {
            return Err(PoolOpsError::new(
                "invalid_config",
                format!("managed_permissions entry '{p}' is invalid or exceeds read-only ceiling"),
            ));
        }
    }
    if seen_perms.is_empty() {
        return Err(PoolOpsError::new(
            "invalid_config",
            "managed_permissions must not be empty",
        ));
    }

    let digest_doc = json!({
        "auto_file_harness_bugs": auto_file_harness_bugs,
        "dedup_cooldown_seconds": dedup_cooldown_seconds,
        "enabled": true,
        "interval_seconds": interval_seconds,
        "investigation_branch": investigation_branch,
        "investigation_parent_id": investigation_parent_id,
        "managed_permissions": ad.managed_permissions,
        "max_recovery_attempts": max_recovery_attempts,
        "placement": placement,
        "safe_worktree_prune": safe_worktree_prune,
        "signer_ref": ad.signer_ref,
        "stuck_dwell_sla_seconds": stuck_dwell_sla_seconds,
    });
    let config_digest = canonical_sha256(&digest_doc)?;

    Ok(ResolvedDoctorConfig {
        enabled: true,
        placement,
        signer_ref: ad.signer_ref.clone(),
        interval_seconds,
        stuck_dwell_sla_seconds,
        max_recovery_attempts,
        investigation_parent_id,
        investigation_branch,
        auto_file_harness_bugs,
        safe_worktree_prune,
        dedup_cooldown_seconds,
        managed_permissions: ad.managed_permissions.clone(),
        config_digest,
    })
}

/// Extract deterministic Agent Doctor symptom signals and flags from a
/// `crate::supervision::assess` JSON report (`issues[]` and `slot_states`),
/// without duplicating `supervision.rs`.
pub fn extract_supervision_doctor_signals(assessment: &Value) -> Value {
    let mut symptoms = Vec::new();
    let mut human_hold_active = false;
    let mut ready_not_ingested = false;
    let mut wedged_slots = Vec::new();
    let mut seen_wedged = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();

    let mut push_issue = |slot_id: &str, reason: &str| {
        if reason.is_empty() || matches!(reason, "productive" | "idle") {
            return;
        }
        if !seen_keys.insert((slot_id.to_owned(), reason.to_owned())) {
            return;
        }
        match reason {
            "human_blocked" => {
                human_hold_active = true;
                symptoms.push(json!({
                    "component": "supervision",
                    "code": "human_blocked",
                    "message": format!("Slot {slot_id} is human blocked."),
                }));
            }
            "eligible_work_without_host" => {
                ready_not_ingested = true;
                symptoms.push(json!({
                    "component": "orchestrator",
                    "code": "eligible_work_without_host",
                    "message": format!("Slot {slot_id} is idle while eligible work waits."),
                }));
            }
            "lease_not_fresh"
            | "claimed_without_host"
            | "claim_mismatch"
            | "claim_unverified"
            | "duplicate_claim"
            | "duplicate_process"
            | "duplicate_slot"
            | "no_recent_command" => {
                if seen_wedged.insert(slot_id.to_owned()) {
                    wedged_slots.push(slot_id.to_owned());
                }
                symptoms.push(json!({
                    "component": "supervision",
                    "code": reason,
                    "message": format!("Slot {slot_id} reported supervision issue '{reason}'."),
                }));
            }
            "role_unverified" | "role_queue_pending" => {
                symptoms.push(json!({
                    "component": "roles",
                    "code": reason,
                    "message": format!("Role '{slot_id}' reported supervision issue '{reason}'."),
                }));
            }
            _ => {
                symptoms.push(json!({
                    "component": "supervision",
                    "code": reason,
                    "message": format!("Slot {slot_id} reported supervision issue '{reason}'."),
                }));
            }
        }
    };

    if let Some(issues) = assessment.get("issues").and_then(Value::as_array) {
        for issue in issues {
            let slot_id = issue
                .get("slot")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let reason = issue.get("reason").and_then(Value::as_str).unwrap_or("");
            push_issue(slot_id, reason);
        }
    }

    if let Some(slot_states) = assessment.get("slot_states").and_then(Value::as_object) {
        for (slot_id, state_val) in slot_states {
            if let Some(state) = state_val.as_str() {
                push_issue(slot_id, state);
            }
        }
    }

    json!({
        "human_hold_active": human_hold_active,
        "ready_not_ingested": ready_not_ingested,
        "wedged_slots": wedged_slots,
        "symptoms": symptoms,
    })
}
