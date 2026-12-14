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
    for (transition, subject) in steps
        .iter()
        .filter_map(|step| missing_adapter(task, digest, step))
        .filter(|(transition, _)| seen.insert(*transition))
    {
        let _ = writeln!(
            stderr,
            "{subject} cannot run workflow transition \"{}\" because an adapter is missing.",
            display_transition(transition),
        );
    }
}

fn missing_adapter<'a>(
    task: &str,
    digest: &str,
    step: &'a Value,
) -> Option<(&'a str, &'static str)> {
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
        Some(Value::String(reason)) if reason == "missing_adapter" => {
            Some((transition, "The workflow service"))
        }
        Some(Value::Null) => {
            let supported = match route {
                Some(route) => supports(&route, transition, digest),
                None => {
                    if !matches!(step.get("authorized"), None | Some(Value::Bool(true))) {
                        return None;
                    }
                    supports_routeless(digest, transition, event, step["role"].as_str()?)?
                }
            };
            (!supported).then_some((transition, "This CLI build"))
        }
        _ => None,
    }
}

const STABLE_PHASE: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const STABLE_SUGGESTION: &str = "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36";
const STAGED_PHASE: &str = "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13";
const STAGED_CLAIM: &str = "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63";
const STAGED_WORKING: &str = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91";
const HELD_SUCCESSOR: &str = "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805";
const SUGGESTION_SUCCESSOR: &str =
    "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73";
const GATED_SUCCESSOR: &str = "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71";

// Immutable server pins in role-lease-preview version order, starting with .1.
// Both builds recognize these server declarations. The route registry below
// determines what the current build can run.
const ROLE_LEASE_PREVIEWS: [&str; 11] = [
    "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd",
    "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79",
    "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8",
    "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524",
    "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582",
    "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91",
    "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254",
    "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32",
    "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311",
    "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c",
    "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984",
];

// With no transport hint, a null blocker is only usable for a known signed
// declaration on an exact pin. These templates only query local support.
fn supports_routeless(digest: &str, transition: &str, event: &str, role: &str) -> Option<bool> {
    let name = transition
        .strip_prefix(WORKFLOW)?
        .strip_suffix("-transition")?;
    let event = event.strip_prefix(WORKFLOW)?;
    let role = role.strip_prefix(WORKFLOW)?;
    let stable = matches!(digest, STABLE_PHASE | STABLE_SUGGESTION);
    let ungated_working = matches!(
        digest,
        STAGED_WORKING | HELD_SUCCESSOR | SUGGESTION_SUCCESSOR
    );
    let working = ungated_working || digest == GATED_SUCCESSOR;
    let staged = working || matches!(digest, STAGED_PHASE | STAGED_CLAIM);
    let preview = ROLE_LEASE_PREVIEWS
        .iter()
        .position(|known| *known == digest)
        .map_or(0, |index| index + 1);

    let route: &[&str] = match (name, event, role) {
        ("accept-phase", "accept-phase", "phase-reviewer")
            if digest == STABLE_PHASE
                || (staged && digest != SUGGESTION_SUCCESSOR)
                || preview > 0 =>
        {
            return Some(false);
        }
        ("accept-suggestion", "accept-suggestion", "tix-reviewer")
            if matches!(digest, STABLE_SUGGESTION | SUGGESTION_SUCCESSOR) =>
        {
            return Some(false);
        }
        ("enroll", "enroll", "builder") | ("submit", "submit", "builder")
            if stable || staged || preview > 0 =>
        {
            return Some(false);
        }
        ("claim-build", "claim-build", "builder") if working || digest == STAGED_CLAIM => {
            return Some(false);
        }
        ("approve-ontology", "approve-ontology", "ontology-reviewer")
        | ("approve-tix", "approve-tix", "tix-reviewer")
            if stable =>
        {
            &["events"]
        }
        ("approve-ontology", "approve-ontology", "ontology-reviewer")
            if working || preview >= 2 =>
        {
            &["attempts", "1", "reviews"]
        }
        ("approve-technical", "approve-technical", "technical-reviewer")
            if ungated_working || preview >= 2 =>
        {
            &["attempts", "1", "reviews"]
        }
        ("request-ontology-changes", "request-ontology-changes", "ontology-reviewer")
        | ("request-technical-changes", "request-technical-changes", "technical-reviewer")
            if working || preview >= 3 =>
        {
            &["attempts", "1", "reviews"]
        }
        ("start-build", "start-build", "builder")
            if working || digest == STAGED_CLAIM || preview >= 7 =>
        {
            &["attempts", "1", "start"]
        }
        ("dispatch-artifact", "dispatch-artifact", "phase-reviewer") if working || preview >= 7 => {
            &["attempts", "1", "dispatch"]
        }
        ("request-builder-hold", "request-builder-hold", "hold-controller") if preview == 5 => {
            &["attempts", "1", "holds"]
        }
        ("acknowledge-builder-hold", "acknowledge-builder-hold", "builder") if preview == 5 => {
            &["attempts", "1", "holds", "1", "ack"]
        }
        ("resume-builder-hold", "resume-builder-hold", "hold-controller") if preview == 5 => {
            &["attempts", "1", "holds", "1", "resume"]
        }
        (
            "request-task-authorization",
            "request-task-authorization",
            "task-authorization-owner",
        ) if preview == 6 => &["authorization-requests"],
        ("approve-task-authorization", "approve-task-authorization", "task-authorizer")
        | ("reject-task-authorization", "reject-task-authorization", "task-authorizer")
            if preview == 6 =>
        {
            &["authorization-requests", "1", "decision"]
        }
        ("integrate", "integrate", "integrator") if working || preview == 4 || preview >= 8 => {
            &["attempts", "1", "integrations"]
        }
        ("closeout", "closeout", "integrator") if working || preview >= 9 => {
            &["attempts", "1", "closeout"]
        }
        ("invalidate-integration-head", "integration-head-changed", "maintainer")
            if working || preview >= 10 =>
        {
            &["attempts", "1", "integration-invalidations"]
        }
        (
            "ontology-in-review-hold-resume-unconfirmed"
            | "technical-in-review-hold-resume-unconfirmed",
            "resume-role-hold",
            "hold-controller",
        ) if working => &["working-role-resume"],
        _ => return None,
    };
    Some(supports(route, transition, digest))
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
            {
                !workflow_review::uses_preview_review(_digest)
            }
            #[cfg(not(feature = "workflow-role-preview"))]
            {
                true
            }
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
