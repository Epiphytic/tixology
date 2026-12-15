use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::graph_solvability::{Outcome, classify};

use super::{snapshot::Projection, unknown};

const MAX_FINDINGS: usize = 64;
const MAX_WITNESS_FACTS: usize = 16;

fn rank(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Feasible => 0,
        Outcome::Conditional => 1,
        Outcome::Unknown => 2,
        Outcome::Infeasible => 3,
    }
}

fn name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Feasible => "feasible",
        Outcome::Conditional => "conditional",
        Outcome::Unknown => "unknown",
        Outcome::Infeasible => "infeasible",
    }
}

pub(super) fn evaluate(projection: Option<Projection>) -> Value {
    let Some(mut projection) = projection else {
        return unknown("complete", "snapshot_limit");
    };
    // Diagnose any prerequisite reached by a goal, not just the public milestones.
    let milestones = std::mem::take(&mut projection.graph.goals);
    projection.graph.goals.extend(milestones.iter().cloned());
    for rule in &projection.graph.rules {
        projection.graph.goals.extend(rule.requires.iter().cloned());
    }
    let outcomes = classify(&projection.graph);
    let mut findings: Vec<_> = milestones
        .iter()
        .map(|goal| (goal.as_str(), outcomes[goal.as_str()]))
        .filter(|(_, outcome)| *outcome != Outcome::Feasible)
        .collect();
    findings.sort_unstable_by_key(|(goal, outcome)| (std::cmp::Reverse(rank(*outcome)), *goal));
    let overall = findings
        .first()
        .map_or(Outcome::Feasible, |(_, outcome)| *outcome);
    let truncated = findings.len() > MAX_FINDINGS;

    let mut links: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for rule in &projection.graph.rules {
        let outcome = outcomes[rule.produces.as_str()];
        if outcome != Outcome::Infeasible
            && rule
                .requires
                .iter()
                .any(|fact| rank(outcomes[fact.as_str()]) > rank(outcome))
        {
            continue;
        }
        let children = links.entry(&rule.produces).or_default();
        children.extend(rule.requires.iter().map(String::as_str).filter(|fact| {
            if outcome == Outcome::Infeasible {
                outcomes[fact] == Outcome::Infeasible
            } else {
                outcomes[fact] != Outcome::Feasible
            }
        }));
    }
    let findings: Vec<_> = findings
        .into_iter()
        .take(MAX_FINDINGS)
        .map(|(goal, outcome)| describe(goal, outcome, &links, &projection.assumptions))
        .collect();
    json!({
        "outcome":name(overall), "visibility":"complete",
        "findings":findings, "findings_truncated":truncated
    })
}

type Links<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

fn describe(
    goal: &str,
    outcome: Outcome,
    links: &Links<'_>,
    assumptions: &BTreeMap<String, &'static str>,
) -> Value {
    let mut seen = BTreeSet::new();
    let mut pending = vec![goal];
    let mut waits = BTreeMap::new();
    let mut terminal = BTreeSet::new();
    while let Some(fact) = pending.pop() {
        if !seen.insert(fact) {
            continue;
        }
        if let Some(kind) = assumptions.get(fact) {
            waits.insert(fact, *kind);
        }
        if let Some(children) = links.get(fact).filter(|children| !children.is_empty()) {
            pending.extend(children.iter().copied());
        } else if outcome == Outcome::Infeasible {
            terminal.insert(fact);
        }
    }
    let mut cycle = Vec::new();
    if outcome == Outcome::Infeasible {
        cycle = first_cycle(goal, links);
    }
    let truncated = cycle.len() > MAX_WITNESS_FACTS
        || waits.len() > MAX_WITNESS_FACTS
        || terminal.len() > MAX_WITNESS_FACTS;
    let options: &[&str] = match outcome {
        Outcome::Infeasible if cycle.is_empty() => &["review_missing_completion_route"],
        Outcome::Infeasible => &["review_cycle_requirements", "provide_valid_alternative"],
        Outcome::Unknown => &["obtain_missing_evidence"],
        Outcome::Conditional => &["satisfy_recorded_wait"],
        Outcome::Feasible => &[],
    };
    let waits: Vec<_> = waits
        .into_iter()
        .take(MAX_WITNESS_FACTS)
        .map(|(fact, kind)| json!({"fact":fact,"kind":kind}))
        .collect();
    json!({
        "milestone":goal, "outcome":name(outcome),
        "witness":{
            "cycle":cycle.into_iter().take(MAX_WITNESS_FACTS).collect::<Vec<_>>(),
            "unreachable":terminal.into_iter().take(MAX_WITNESS_FACTS).collect::<Vec<_>>(),
            "assumptions":waits, "truncated":truncated
        },
        "repair_options":options
    })
}

fn first_cycle<'a>(goal: &'a str, links: &Links<'a>) -> Vec<&'a str> {
    // Exit markers delimit the active path while keeping the search iterative.
    let mut pending = vec![(goal, false)];
    let mut visited = BTreeSet::new();
    let mut active = BTreeMap::new();
    let mut path = Vec::new();
    while let Some((fact, exit)) = pending.pop() {
        if exit {
            path.pop();
            active.remove(fact);
        } else if let Some(&start) = active.get(fact) {
            let mut cycle: Vec<_> = path[start..].to_vec();
            cycle.push(fact);
            return cycle;
        } else if visited.insert(fact) {
            active.insert(fact, path.len());
            path.push(fact);
            pending.push((fact, true));
            pending.extend(
                links
                    .get(fact)
                    .into_iter()
                    .flatten()
                    .rev()
                    .map(|&child| (child, false)),
            );
        }
    }
    Vec::new()
}
