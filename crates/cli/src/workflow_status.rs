use std::{collections::HashSet, io::Write};

use serde_json::Value;

use crate::{validate_id, workflow_review::WORKFLOW};
#[cfg(feature = "workflow-role-preview")]
use crate::{
    workflow_build, workflow_hold, workflow_integration, workflow_review,
    workflow_task_authorization,
};

pub(super) fn explain(task: &str, body: &[u8]) {
    let Ok(status) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    let Some(steps) = status["steps"].as_array() else {
        return;
    };
    let digest = status["workflow"]["digest"].as_str().unwrap_or_default();
    let mut seen = HashSet::new();
    let mut stderr = std::io::stderr().lock();
    for transition in steps
        .iter()
        .filter_map(|step| missing_adapter(task, digest, step))
        .filter(|transition| seen.insert(*transition))
    {
        let _ = writeln!(
            stderr,
            "This CLI build cannot run workflow transition \"{}\" because an adapter is missing.",
            display_transition(transition),
        );
    }
}

fn missing_adapter<'a>(task: &str, digest: &str, step: &'a Value) -> Option<&'a str> {
    let transition = step["transition"]
        .as_str()
        .filter(|value| !value.trim().is_empty())?;
    let event = step["event"]
        .as_str()
        .filter(|value| !value.trim().is_empty())?;
    // The legacy working readback does not flag every automatic event.
    if matches!(
        event.strip_prefix(WORKFLOW),
        Some("expire-builder-claim" | "expire-working-role")
    ) || !matches!(step.get("automatic"), None | Some(Value::Bool(false)))
        || !matches!(step.get("signed"), None | Some(Value::Bool(true)))
        || step.get("method").is_some_and(|method| method != "POST")
    {
        return None;
    }
    // In the legacy readback, a route on an available manual step is a signed POST.
    let route = match step.get("route") {
        None | Some(Value::Null) => None,
        Some(route) => Some(workflow_route(task, route.as_str()?)?),
    };
    match step.get("unavailable") {
        Some(Value::String(reason)) if reason == "missing_adapter" => Some(transition),
        Some(Value::Null) if route.is_some_and(|route| !supports(&route, transition, digest)) => {
            Some(transition)
        }
        _ => None,
    }
}

fn workflow_route<'a>(task: &str, route: &'a str) -> Option<Vec<&'a str>> {
    let mut segments = route.strip_prefix("/tasks/")?.split('/');
    if segments.next()? != task || segments.next()? != "workflow" {
        return None;
    }
    let segments: Vec<_> = segments.collect();
    if segments.is_empty() || segments.iter().any(|part| validate_id(part).is_err()) {
        return None;
    }
    match segments.as_slice() {
        ["attempts", attempt, "holds", sequence, _, ..]
            if !positive_number(attempt) || !positive_number(sequence) =>
        {
            None
        }
        ["attempts", attempt, _, ..] if positive_number(attempt) => Some(segments),
        ["attempts", ..] => None,
        ["authorization-requests", generation, "decision"] if !positive_number(generation) => None,
        _ => Some(segments),
    }
}

fn positive_number(part: &str) -> bool {
    !part.starts_with('0')
        && part.bytes().all(|byte| byte.is_ascii_digit())
        && part.parse::<i64>().is_ok_and(|value| value > 0)
}

// See docs/ontology/specification/delivery-operations.ttl for workflow status.
// Only exact POST routes with a matching transition and supported pin count.
fn supports(route: &[&str], transition: &str, _digest: &str) -> bool {
    match (route, transition.strip_prefix(WORKFLOW)) {
        (["events"], Some("approve-ontology-transition" | "approve-tix-transition")) => {
            #[cfg(feature = "workflow-role-preview")]
            if workflow_review::uses_preview_review(_digest) {
                return false;
            }
            true
        }
        #[cfg(feature = "workflow-role-preview")]
        (["attempts", _, "start"], Some("start-build-transition"))
        | (["attempts", _, "dispatch"], Some("dispatch-artifact-transition")) => {
            workflow_build::SUPPORTED_DIGESTS.contains(&_digest)
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            ["attempts", _, "reviews"],
            Some("approve-ontology-transition" | "approve-technical-transition"),
        ) => workflow_review::uses_preview_review(_digest),
        #[cfg(feature = "workflow-role-preview")]
        (
            ["attempts", _, "reviews"],
            Some("request-ontology-changes-transition" | "request-technical-changes-transition"),
        ) => workflow_review::supports_review_changes(_digest),
        #[cfg(feature = "workflow-role-preview")]
        (["attempts", "1", "holds"], Some("request-builder-hold-transition"))
        | (["attempts", "1", "holds", _, "ack"], Some("acknowledge-builder-hold-transition"))
        | (["attempts", "1", "holds", _, "resume"], Some("resume-builder-hold-transition")) => {
            _digest == workflow_hold::DIGEST
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            ["working-role-resume"],
            Some(
                "ontology-in-review-hold-resume-unconfirmed-transition"
                | "technical-in-review-hold-resume-unconfirmed-transition",
            ),
        ) => _digest == workflow_hold::WORKING_DIGEST,
        #[cfg(feature = "workflow-role-preview")]
        (["authorization-requests"], Some("request-task-authorization-transition"))
        | (
            ["authorization-requests", _, "decision"],
            Some("approve-task-authorization-transition" | "reject-task-authorization-transition"),
        ) => _digest == workflow_task_authorization::DIGEST,
        #[cfg(feature = "workflow-role-preview")]
        (["attempts", _, "integrations"], Some("integrate-transition")) => {
            workflow_integration::supports_record_digest(_digest)
        }
        #[cfg(feature = "workflow-role-preview")]
        (
            ["attempts", _, "integration-invalidations"],
            Some("invalidate-integration-head-transition"),
        ) => workflow_integration::supports_observation(_digest),
        #[cfg(feature = "workflow-role-preview")]
        (["attempts", _, "closeout"], Some("closeout-transition")) => {
            workflow_integration::CLOSEOUT_DIGESTS.contains(&_digest)
        }
        (
            [
                "working-integration-hold",
                "request" | "ack" | "force" | "expire" | "resume" | "invalidate",
            ],
            _,
        ) => false,
        _ => false,
    }
}

fn display_transition(transition: &str) -> String {
    const LIMIT: usize = 128;
    let label = transition.split('?').next().unwrap_or_default();
    let mut chars = label.chars();
    let mut escaped: String = chars
        .by_ref()
        .take(LIMIT)
        .flat_map(char::escape_default)
        .collect();
    if chars.next().is_some() || label.len() < transition.len() {
        escaped.push_str("...");
    }
    escaped
}
