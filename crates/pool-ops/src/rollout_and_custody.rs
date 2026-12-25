//! Custody installer preflight/status planner and rollout/standby helpers
//! covering `deploy/native-pool/*.py` and `integrations/agent-turn/scripts/{pool_rollout,role_standby}.py`.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub use tixology_turn_runtime::pool_rollout;

use crate::{
    builder_roster,
    error::{PoolOpsError, PoolResult},
    fs_and_proc::ensure_private_dir,
    held_alias_policy, scheduler_guard,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyInstallCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyPreflightReport {
    pub ready: bool,
    pub builder_capacity: u32,
    pub checks: Vec<CustodyInstallCheck>,
}

/// Run read-only custody preflight checks across a native pool directory.
pub fn preflight_pool(pool: &Path) -> PoolResult<CustodyPreflightReport> {
    let mut checks = Vec::new();
    let priv_ok = ensure_private_dir(pool).is_ok();
    checks.push(CustodyInstallCheck {
        name: "private_pool_dir".into(),
        passed: priv_ok,
        detail: if priv_ok {
            "pool directory is private (0700)".into()
        } else {
            "pool directory missing or not private (0700)".into()
        },
    });
    let capacity = builder_roster::builder_count(pool).unwrap_or(0);
    let cap_ok =
        capacity == builder_roster::LEGACY_COUNT || capacity == builder_roster::EXPANDED_COUNT;
    checks.push(CustodyInstallCheck {
        name: "builder_roster".into(),
        passed: cap_ok,
        detail: format!("builder_capacity={capacity}"),
    });
    let slots = builder_roster::builder_slots(pool).unwrap_or_default();
    let mut guardian_count = 0usize;
    for slot in &slots {
        if scheduler_guard::guardian_owns(slot) {
            guardian_count += 1;
        }
    }
    let anchors_ok = !slots.is_empty() && guardian_count == slots.len();
    checks.push(CustodyInstallCheck {
        name: "scheduler_anchors".into(),
        passed: anchors_ok,
        detail: format!("{guardian_count}/{} slots guardian-owned", slots.len()),
    });
    let ledger_path = pool.join(held_alias_policy::LEDGER_FILE);
    let alias_present = ledger_path.exists();
    let any_alias_auth = slots
        .iter()
        .any(|s| s.join(held_alias_policy::AUTHORIZATION_FILE).exists());
    let (ledger_ok, ledger_detail) = if alias_present {
        match crate::fs_and_proc::read_private_json(&ledger_path, Some(0o600), false, 65_536) {
            Ok(doc) => {
                let phase_ok = doc.get("phase").and_then(Value::as_str) == Some("installed");
                let digest_ok = doc
                    .get("approval")
                    .and_then(Value::as_str)
                    .is_some_and(crate::fs_and_proc::is_sha256_hex);
                if phase_ok && digest_ok {
                    (true, "present and valid".into())
                } else {
                    (false, "present but invalid or incomplete phase".into())
                }
            }
            Err(_) => (
                false,
                "present but unreadable or insecure permissions".into(),
            ),
        }
    } else if any_alias_auth {
        (
            false,
            "held-alias authorization present without rollback ledger".into(),
        )
    } else {
        (true, "absent (no held-alias authorizations)".into())
    };
    checks.push(CustodyInstallCheck {
        name: "held_alias_ledger".into(),
        passed: ledger_ok,
        detail: ledger_detail,
    });
    let ready = checks.iter().all(|c| c.passed);
    Ok(CustodyPreflightReport {
        ready,
        builder_capacity: capacity,
        checks,
    })
}

pub fn summarize_pool_status(pool: &Path) -> PoolResult<Value> {
    let preflight = preflight_pool(pool)?;
    let slots = builder_roster::builder_slots(pool).unwrap_or_default();
    let mut slot_rows = Vec::new();
    for slot in slots {
        let name = slot
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        slot_rows.push(json!({
            "slot": name,
            "exists": slot.is_dir(),
            "active_claim": slot.join("active.json").exists(),
            "guardian_owned": scheduler_guard::guardian_owns(&slot),
        }));
    }
    Ok(json!({
        "ready": preflight.ready,
        "builder_capacity": preflight.builder_capacity,
        "slots": slot_rows,
        "checks": preflight.checks,
    }))
}

pub fn validate_standby_target(target_role: &str) -> PoolResult<&'static str> {
    match target_role {
        "builder" => Ok("builder"),
        "reviewer" => Ok("reviewer"),
        "approver" => Ok("approver"),
        "coordinator" => Ok("coordinator"),
        _ => Err(PoolOpsError::new(
            "invalid_input",
            "unsupported standby role",
        )),
    }
}
