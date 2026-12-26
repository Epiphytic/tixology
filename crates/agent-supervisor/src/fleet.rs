//! Deterministic multi-role routing, fallback policy, graceful drain, and
//! telemetry sanitization for the unified autonomous Fleet Orchestrator
//! (`AAF-05`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_DWELL_SLA_SECS: u64 = 1800;
pub const DEFAULT_MAX_RECOVERY_ATTEMPTS: u32 = 3;
pub const MAX_FALLBACK_EVENTS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetRole {
    Builder,
    IndependentReviewer,
    ReviewFix,
    DetachedIntegrator,
    ReleaseAgent,
    AgentDoctor,
}

impl FleetRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builder => "builder",
            Self::IndependentReviewer => "reviewer",
            Self::ReviewFix => "review_fixer",
            Self::DetachedIntegrator => "detached_integrator",
            Self::ReleaseAgent => "release_agent",
            Self::AgentDoctor => "agent_doctor",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DrainState {
    #[default]
    Active,
    Draining {
        requested_at: u64,
        deadline: u64,
        reason: String,
    },
    Drained {
        completed_at: u64,
        reason: String,
    },
}

impl DrainState {
    pub fn request_drain(&mut self, reason: &str, timeout_secs: u64, now: u64) {
        let sanitized = sanitize_text(reason, 256);
        match self {
            Self::Draining { .. } => {}
            _ => {
                *self = Self::Draining {
                    requested_at: now,
                    deadline: now.saturating_add(timeout_secs.max(1)),
                    reason: sanitized,
                };
            }
        }
    }

    pub fn try_finish(&mut self, active_slots: usize, now: u64) -> bool {
        if let Self::Draining { reason, .. } = self
            && active_slots == 0
        {
            *self = Self::Drained {
                completed_at: now,
                reason: reason.clone(),
            };
            return true;
        }
        false
    }

    pub fn resume(&mut self) {
        *self = Self::Active;
    }

    pub fn admits_new_work(&self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn is_deadline_exceeded(&self, now: u64) -> bool {
        matches!(self, Self::Draining { deadline, .. } if now >= *deadline)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct FallbackPolicy {
    pub max_recovery_attempts: u32,
    pub dwell_sla_secs: u64,
    #[serde(default)]
    pub fallback_presets: Vec<String>,
    #[serde(default)]
    pub integrator_pubkey: Option<String>,
}

impl Default for FallbackPolicy {
    fn default() -> Self {
        Self {
            max_recovery_attempts: DEFAULT_MAX_RECOVERY_ATTEMPTS,
            dwell_sla_secs: DEFAULT_DWELL_SLA_SECS,
            fallback_presets: Vec::new(),
            integrator_pubkey: None,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct WorkItemInput {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackAction {
    ReconcileUncertainReceipt,
    SwitchFallbackPreset,
    QuarantineAndRedispatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationTarget {
    AgentDoctor,
    Operator,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RoutingDecision {
    Dispatch {
        task_id: String,
        role: FleetRole,
        exact_id: bool,
        reason: String,
    },
    DispatchReleaseNotesIntegration {
        task_id: String,
        pr_number: u32,
        head_sha: String,
    },
    Fallback {
        task_id: String,
        action: FallbackAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preset: Option<String>,
        reason: String,
    },
    HoldAndEscalate {
        task_id: String,
        target: EscalationTarget,
        reason: String,
    },
    DeferredDrain {
        task_id: String,
        reason: String,
    },
    NoOp {
        task_id: String,
        reason: String,
    },
}

fn route_anomaly(
    task_id: &str,
    policy: &FallbackPolicy,
    active_recovery_attempts: u32,
    current_preset_index: usize,
    reason: &str,
) -> RoutingDecision {
    let reason = sanitize_text(reason, 256);
    if active_recovery_attempts < policy.max_recovery_attempts {
        if let Some(next_preset) = policy.fallback_presets.get(current_preset_index + 1) {
            return RoutingDecision::Fallback {
                task_id: task_id.to_owned(),
                action: FallbackAction::SwitchFallbackPreset,
                preset: Some(next_preset.clone()),
                reason,
            };
        }
        return RoutingDecision::Fallback {
            task_id: task_id.to_owned(),
            action: FallbackAction::QuarantineAndRedispatch,
            preset: None,
            reason,
        };
    }
    RoutingDecision::HoldAndEscalate {
        task_id: task_id.to_owned(),
        target: EscalationTarget::AgentDoctor,
        reason: format!("recovery attempts exhausted ({active_recovery_attempts}): {reason}"),
    }
}

/// Deterministically route one signed work item to its fleet role or fallback
/// handler (`AAF-01` Section 3.6 exact-ID routing rules).
pub fn route_work_item(
    item: &WorkItemInput,
    policy: &FallbackPolicy,
    active_recovery_attempts: u32,
    current_preset_index: usize,
    drain_state: &DrainState,
) -> RoutingDecision {
    // Uncertain writes always reconcile against signed server receipts before retrying,
    // even while draining.
    if item.uncertain_write {
        return RoutingDecision::Fallback {
            task_id: item.task_id.clone(),
            action: FallbackAction::ReconcileUncertainReceipt,
            preset: None,
            reason: "uncertain write requires receipt reconciliation before retry".into(),
        };
    }

    // Explicit failure / crash / lease expiry / SLA breach handling runs before new dispatch.
    if item.worker_crashed {
        return route_anomaly(
            &item.task_id,
            policy,
            active_recovery_attempts,
            current_preset_index,
            "worker process crashed",
        );
    }
    if item.lease_expired {
        return route_anomaly(
            &item.task_id,
            policy,
            active_recovery_attempts,
            current_preset_index,
            "worker lease expired",
        );
    }
    if policy.dwell_sla_secs > 0 && item.dwell_secs > policy.dwell_sla_secs {
        return route_anomaly(
            &item.task_id,
            policy,
            active_recovery_attempts,
            current_preset_index,
            &format!(
                "dwell {}s exceeded SLA {}s",
                item.dwell_secs, policy.dwell_sla_secs
            ),
        );
    }

    // Respect graceful drain gate for all new work admissions.
    if !drain_state.admits_new_work() {
        return RoutingDecision::DeferredDrain {
            task_id: item.task_id.clone(),
            reason: "fleet orchestrator is draining; new work deferred".into(),
        };
    }

    // Release-notes PR integration item takes precedence when pr_review is accepted.
    if item.is_release_notes_pr && item.pr_review_accepted {
        if let (Some(pr_number), Some(head_sha)) = (item.pr_number, item.head_sha.as_deref()) {
            return RoutingDecision::DispatchReleaseNotesIntegration {
                task_id: item.task_id.clone(),
                pr_number,
                head_sha: head_sha.to_owned(),
            };
        }
        return RoutingDecision::HoldAndEscalate {
            task_id: item.task_id.clone(),
            target: EscalationTarget::AgentDoctor,
            reason: "accepted release-notes PR missing pr_number or head_sha".into(),
        };
    }

    // Phase-release boundary triggers the Isolated Release Agent.
    if item.phase_release_ready {
        return RoutingDecision::Dispatch {
            task_id: item.task_id.clone(),
            role: FleetRole::ReleaseAgent,
            exact_id: true,
            reason: "phase_release_ready".into(),
        };
    }

    match item.status.as_str() {
        "ready" => RoutingDecision::Dispatch {
            task_id: item.task_id.clone(),
            role: FleetRole::Builder,
            exact_id: true,
            reason: "fresh ready ticket".into(),
        },
        "requeued" => match item.requeue_reason.as_deref() {
            Some("resumed") => RoutingDecision::Dispatch {
                task_id: item.task_id.clone(),
                role: FleetRole::Builder,
                exact_id: true,
                reason: "requeue_reason=resumed".into(),
            },
            Some("changes_requested") => RoutingDecision::Dispatch {
                task_id: item.task_id.clone(),
                role: FleetRole::ReviewFix,
                exact_id: true,
                reason: "requeue_reason=changes_requested".into(),
            },
            Some("acceptance_invalidated") => RoutingDecision::Dispatch {
                task_id: item.task_id.clone(),
                role: FleetRole::ReviewFix,
                exact_id: true,
                reason: "requeue_reason=acceptance_invalidated".into(),
            },
            None if item.reviewer.is_some() => RoutingDecision::Dispatch {
                task_id: item.task_id.clone(),
                role: FleetRole::ReviewFix,
                exact_id: true,
                reason: "interim signal: requeued with reviewer populated".into(),
            },
            other => route_anomaly(
                &item.task_id,
                policy,
                active_recovery_attempts,
                current_preset_index,
                &format!("unhandled requeue_reason: {}", other.unwrap_or("none")),
            ),
        },
        "awaiting-review" | "awaiting_review" => RoutingDecision::Dispatch {
            task_id: item.task_id.clone(),
            role: FleetRole::IndependentReviewer,
            exact_id: true,
            reason: "awaiting independent review".into(),
        },
        "accepted" => {
            if let Some(integrator) = policy.integrator_pubkey.as_deref()
                && (item.owner.as_deref() == Some(integrator)
                    || item.reviewer.as_deref() == Some(integrator))
            {
                return RoutingDecision::HoldAndEscalate {
                    task_id: item.task_id.clone(),
                    target: EscalationTarget::Operator,
                    reason: "integrator principal collides with owner or reviewer".into(),
                };
            }
            RoutingDecision::Dispatch {
                task_id: item.task_id.clone(),
                role: FleetRole::DetachedIntegrator,
                exact_id: true,
                reason: "accepted review ready for integration".into(),
            }
        }
        "completed" | "resolved" | "closed" | "retired" => RoutingDecision::NoOp {
            task_id: item.task_id.clone(),
            reason: format!("terminal status {}", item.status),
        },
        "held" => RoutingDecision::HoldAndEscalate {
            task_id: item.task_id.clone(),
            target: EscalationTarget::AgentDoctor,
            reason: "ticket is held pending supervisor or operator action".into(),
        },
        "claimed" | "reviewing" => RoutingDecision::NoOp {
            task_id: item.task_id.clone(),
            reason: format!("in-flight status {}", item.status),
        },
        other => route_anomaly(
            &item.task_id,
            policy,
            active_recovery_attempts,
            current_preset_index,
            &format!("unhandled task status '{other}'"),
        ),
    }
}

const SECRET_MARKERS: [&str; 6] = [
    "nsec1",
    "ghp_",
    "github_pat_",
    "sk-",
    "Bearer ",
    "-----BEGIN ",
];

/// Scrub control characters and redact common inline secret tokens before
/// emitting telemetry strings to CLI or dashboard-web WASM.
pub fn sanitize_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let redacted = if SECRET_MARKERS
        .iter()
        .any(|m| lower.contains(&m.to_ascii_lowercase()))
        || contains_labeled_hex_secret(&lower)
    {
        "[REDACTED]".to_owned()
    } else {
        cleaned
    };
    redacted.chars().take(max_chars).collect()
}

fn contains_labeled_hex_secret(lower: &str) -> bool {
    for label in ["secret=", "secret:", "token=", "token:", "key=", "key:"] {
        if let Some(pos) = lower.find(label) {
            let after = lower[pos + label.len()..].trim_start();
            let hex_len = after
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if hex_len >= 32 {
                return true;
            }
        }
    }
    false
}

/// Sanitized queue metrics shared between CLI and `dashboard-web` WASM.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct FleetQueueMetrics {
    pub ready: u64,
    pub claimed: u64,
    pub requeued_builder: u64,
    pub requeued_review_fix: u64,
    pub awaiting_review: u64,
    pub accepted: u64,
    pub held: u64,
    pub pending_revocations: u64,
    pub pending_release_notes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct FleetTelemetrySnapshot {
    pub version: u64,
    pub observed_at: u64,
    pub reconcile_epoch: u64,
    pub drain: DrainState,
    pub queue_metrics: FleetQueueMetrics,
}

impl FleetTelemetrySnapshot {
    pub fn to_sanitized_json(&self) -> Value {
        json!({
            "version": self.version,
            "observed_at": self.observed_at,
            "reconcile_epoch": self.reconcile_epoch,
            "drain": self.drain,
            "queue_metrics": self.queue_metrics,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_policy() -> FallbackPolicy {
        FallbackPolicy {
            max_recovery_attempts: 2,
            dwell_sla_secs: 600,
            fallback_presets: vec!["builder-default".into(), "builder-alt".into()],
            integrator_pubkey: Some("4".repeat(64)),
        }
    }

    #[test]
    fn routes_all_standard_states_by_exact_id() {
        let p = default_policy();
        let active = DrainState::Active;

        let ready = WorkItemInput {
            task_id: "t1".into(),
            status: "ready".into(),
            ..Default::default()
        };
        assert_eq!(
            route_work_item(&ready, &p, 0, 0, &active),
            RoutingDecision::Dispatch {
                task_id: "t1".into(),
                role: FleetRole::Builder,
                exact_id: true,
                reason: "fresh ready ticket".into(),
            }
        );

        let resumed = WorkItemInput {
            task_id: "t2".into(),
            status: "requeued".into(),
            requeue_reason: Some("resumed".into()),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&resumed, &p, 0, 0, &active),
            RoutingDecision::Dispatch {
                role: FleetRole::Builder,
                exact_id: true,
                ..
            }
        ));

        for reason in ["changes_requested", "acceptance_invalidated"] {
            let rf = WorkItemInput {
                task_id: "t3".into(),
                status: "requeued".into(),
                requeue_reason: Some(reason.into()),
                ..Default::default()
            };
            assert!(matches!(
                route_work_item(&rf, &p, 0, 0, &active),
                RoutingDecision::Dispatch {
                    role: FleetRole::ReviewFix,
                    exact_id: true,
                    ..
                }
            ));
        }

        // Interim signal when requeue_reason is absent but reviewer is populated.
        let interim = WorkItemInput {
            task_id: "t3b".into(),
            status: "requeued".into(),
            reviewer: Some("3".repeat(64)),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&interim, &p, 0, 0, &active),
            RoutingDecision::Dispatch {
                role: FleetRole::ReviewFix,
                ..
            }
        ));

        let rev = WorkItemInput {
            task_id: "t4".into(),
            status: "awaiting_review".into(),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&rev, &p, 0, 0, &active),
            RoutingDecision::Dispatch {
                role: FleetRole::IndependentReviewer,
                ..
            }
        ));

        let acc = WorkItemInput {
            task_id: "t5".into(),
            status: "accepted".into(),
            owner: Some("2".repeat(64)),
            reviewer: Some("3".repeat(64)),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&acc, &p, 0, 0, &active),
            RoutingDecision::Dispatch {
                role: FleetRole::DetachedIntegrator,
                ..
            }
        ));

        // Integrator principal collision escalates to operator.
        let collide = WorkItemInput {
            task_id: "t5b".into(),
            status: "accepted".into(),
            owner: Some("4".repeat(64)),
            reviewer: Some("3".repeat(64)),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&collide, &p, 0, 0, &active),
            RoutingDecision::HoldAndEscalate {
                target: EscalationTarget::Operator,
                ..
            }
        ));

        let rel_notes = WorkItemInput {
            task_id: "t6".into(),
            status: "ready".into(),
            is_release_notes_pr: true,
            pr_review_accepted: true,
            pr_number: Some(901),
            head_sha: Some("a".repeat(40)),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&rel_notes, &p, 0, 0, &active),
            RoutingDecision::DispatchReleaseNotesIntegration {
                pr_number: 901,
                ..
            }
        ));

        let rel = WorkItemInput {
            task_id: "t7".into(),
            status: "ready".into(),
            phase_release_ready: true,
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&rel, &p, 0, 0, &active),
            RoutingDecision::Dispatch {
                role: FleetRole::ReleaseAgent,
                ..
            }
        ));
    }

    #[test]
    fn handles_unhandled_states_fallbacks_uncertain_writes_and_drain() {
        let p = default_policy();
        let active = DrainState::Active;

        // Uncertain write always reconciles first even when draining.
        let mut draining = DrainState::Active;
        draining.request_drain("maintenance", 60, 100);
        assert!(!draining.admits_new_work());
        assert!(!draining.is_deadline_exceeded(159));
        assert!(draining.is_deadline_exceeded(160));
        let uncertain = WorkItemInput {
            task_id: "u1".into(),
            status: "claimed".into(),
            uncertain_write: true,
            ..Default::default()
        };
        assert_eq!(
            route_work_item(&uncertain, &p, 0, 0, &draining),
            RoutingDecision::Fallback {
                task_id: "u1".into(),
                action: FallbackAction::ReconcileUncertainReceipt,
                preset: None,
                reason: "uncertain write requires receipt reconciliation before retry".into(),
            }
        );

        // New ready work deferred while draining.
        let ready = WorkItemInput {
            task_id: "d1".into(),
            status: "ready".into(),
            ..Default::default()
        };
        assert!(matches!(
            route_work_item(&ready, &p, 0, 0, &draining),
            RoutingDecision::DeferredDrain { .. }
        ));

        // Unknown status switches fallback preset first, then quarantines, then escalates.
        let unknown = WorkItemInput {
            task_id: "x1".into(),
            status: "mystery_state".into(),
            ..Default::default()
        };
        assert_eq!(
            route_work_item(&unknown, &p, 0, 0, &active),
            RoutingDecision::Fallback {
                task_id: "x1".into(),
                action: FallbackAction::SwitchFallbackPreset,
                preset: Some("builder-alt".into()),
                reason: "unhandled task status 'mystery_state'".into(),
            }
        );
        assert_eq!(
            route_work_item(&unknown, &p, 1, 1, &active),
            RoutingDecision::Fallback {
                task_id: "x1".into(),
                action: FallbackAction::QuarantineAndRedispatch,
                preset: None,
                reason: "unhandled task status 'mystery_state'".into(),
            }
        );
        assert!(matches!(
            route_work_item(&unknown, &p, 2, 1, &active),
            RoutingDecision::HoldAndEscalate {
                target: EscalationTarget::AgentDoctor,
                ..
            }
        ));

        // Drain completes only when active_slots == 0.
        assert!(!draining.try_finish(1, 120));
        assert!(draining.try_finish(0, 130));
        assert!(matches!(draining, DrainState::Drained { completed_at: 130, .. }));
        draining.resume();
        assert!(draining.admits_new_work());
    }

    #[test]
    fn sanitizes_control_chars_and_redacts_secrets() {
        assert_eq!(sanitize_text("ok\nline\t2", 64), "ok line 2");
        assert_eq!(sanitize_text("nsec1supersecretkey", 64), "[REDACTED]");
        assert_eq!(sanitize_text("ghp_abc123", 64), "[REDACTED]");
        assert_eq!(sanitize_text("Bearer eyJhbGciOi", 64), "[REDACTED]");
        assert_eq!(
            sanitize_text(&format!("token={}", "a".repeat(64)), 64),
            "[REDACTED]"
        );
    }
}
