use std::collections::BTreeSet;

use serde_json::Value;

use crate::{
    Db, Failure, Operation, Request,
    graph_solvability::{Outcome, classify},
};

use super::snapshot::{WRITE_LIMITS, load, task_goal};

/// Apply one complete graph edit in the caller's write transaction. On any
/// error, roll back that transaction, including receipts and replay records.
/// The transaction must isolate this read/write/read sequence from other
/// writers. Do not call this on a connection that commits each statement.
pub fn guard_graph_mutation<T>(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    apply: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    let operation = Operation::new(db, req, project, now_micros);
    check(&operation, false, apply, |result, _| Ok(result))
}

pub(crate) fn guard_request<T>(
    operation: &Operation<'_>,
    parts: &[&str],
    apply: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    check(
        operation,
        verified_completion(operation.req, parts),
        apply,
        |result, _| Ok(result),
    )
}

pub(crate) fn guard_verified_integration<T>(
    operation: &Operation<'_>,
    apply: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    check(operation, true, apply, |result, _| Ok(result))
}

/// Validate policies against the same final classification used by the graph guard.
pub(crate) fn guard_planned_graph<T, R>(
    operation: &Operation<'_>,
    apply: impl FnOnce() -> Result<T, Failure>,
    admit: impl FnOnce(T, &dyn Fn(&str) -> bool) -> Result<R, Failure>,
) -> Result<R, Failure> {
    check(operation, false, apply, admit)
}

fn check<T, R>(
    operation: &Operation<'_>,
    completes_successfully: bool,
    apply: impl FnOnce() -> Result<T, Failure>,
    admit: impl FnOnce(T, &dyn Fn(&str) -> bool) -> Result<R, Failure>,
) -> Result<R, Failure> {
    let before = infeasible(operation)?;
    let result = apply()?;
    // A successful completion only adds completion evidence. The exact
    // operation still enforces its lease, authority, revision, and proof.
    // Allow it even while the project remains over a snapshot bound.
    if before.is_none() && completes_successfully {
        return admit(result, &|_| false);
    }
    if let (Some(before), Some(after)) = (before, write_projection(operation)?) {
        let outcomes = classify(&after.graph);
        if outcomes
            .iter()
            .all(|(goal, outcome)| *outcome != Outcome::Infeasible || before.contains(*goal))
        {
            return admit(result, &|id| {
                matches!(
                    outcomes.get(task_goal(id).as_str()),
                    Some(Outcome::Feasible | Outcome::Conditional)
                )
            });
        }
    }
    // A scoped writer may not be able to read every dependent. Do not
    // include hidden identifiers, paths, verdicts or work counts.
    Err(Failure::new(
        409,
        "cannot establish graph solvability for this change",
    ))
}

pub(crate) fn task_admissible(operation: &Operation<'_>, id: &str) -> Result<bool, Failure> {
    let Some(projection) = write_projection(operation)? else {
        return Ok(false);
    };
    Ok(matches!(
        classify(&projection.graph).get(task_goal(id).as_str()),
        Some(Outcome::Feasible | Outcome::Conditional)
    ))
}

fn write_projection(
    operation: &Operation<'_>,
) -> Result<Option<super::snapshot::Projection>, Failure> {
    let Some(snapshot) = load(operation, &[], WRITE_LIMITS)? else {
        return Ok(None);
    };
    Ok(snapshot.project(&snapshot.edges, operation.req.now, WRITE_LIMITS))
}

fn infeasible(operation: &Operation<'_>) -> Result<Option<BTreeSet<String>>, Failure> {
    let Some(projection) = write_projection(operation)? else {
        return Ok(None);
    };
    Ok(Some(
        classify(&projection.graph)
            .into_iter()
            .filter(|(_, outcome)| *outcome == Outcome::Infeasible)
            .map(|(goal, _)| goal.to_owned())
            .collect(),
    ))
}

fn verified_completion(request: &Request, parts: &[&str]) -> bool {
    match (request.method.as_str(), parts) {
        (
            "POST",
            ["tasks", _, "complete"]
            | ["tasks", _, "detached-review", "closeout"]
            | ["tasks", _, "workflow", "attempts", _, "closeout"],
        ) => true,
        ("POST", ["tasks", _, "resolve"]) => serde_json::from_slice::<Value>(&request.body)
            .is_ok_and(|body| body["outcome"] == "fixed"),
        ("POST", ["tasks", _, "turn"]) => completes_turn(request),
        _ => false,
    }
}

fn completes_turn(request: &Request) -> bool {
    serde_json::from_slice::<Value>(&request.body).is_ok_and(|body| body["state"] == "completed")
}

pub(crate) fn route(request: &Request, parts: &[&str]) -> bool {
    if request.is_read_only() {
        return false;
    }
    match (request.method.as_str(), parts) {
        ("POST", ["nodes"] | ["edges"] | ["imports"]) => {
            // Keep metadata-only operations off the graph path.
            let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                return false;
            };
            match parts {
                ["nodes"] => body["path"]
                    .as_str()
                    .is_some_and(|path| path.starts_with("/task/")),
                ["edges"] => body["kind"] == "depends_on",
                ["imports"] => body["format"] == "beads",
                _ => unreachable!(),
            }
        }
        ("POST", ["tasks", _, "turn"]) => completes_turn(request),
        ("PUT" | "PATCH", ["nodes", _]) => serde_json::from_slice::<Value>(&request.body)
            .is_ok_and(|body| body.get("document").is_some()),
        (
            "POST",
            ["phases"]
            | [
                "phases",
                _,
                "accept" | "progress" | "prerequisites" | "coverage",
            ]
            | ["phases", _, "prerequisites", _, "override"]
            | ["proposals", _, "approve" | "advance"]
            | ["proposals", _, "staged", "approve"]
            | ["tasks", "add" | "handoff" | "provision"]
            | [
                "tasks",
                _,
                "accept" | "ack" | "withdraw" | "complete" | "resolve" | "coverage",
            ]
            | ["tasks", _, "detached-review", "closeout"]
            | ["tasks", _, "workflow", "events" | "migrate" | "budget"]
            | ["tasks", _, "workflow", "attempts", _, "closeout"],
        ) => true,
        _ => false,
    }
}
