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

#[cfg(test)]
fn evaluate(projection: Option<Projection>) -> Value {
    evaluate_page(0, projection)
}

pub(super) fn evaluate_page(offset: u32, projection: Option<Projection>) -> Value {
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
    let truncated = findings.len().saturating_sub(offset as usize) > MAX_FINDINGS;

    let mut links: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for rule in &projection.graph.rules {
        let outcome = outcomes[rule.produces.as_str()];
        if rule.opaque && matches!(outcome, Outcome::Feasible | Outcome::Conditional) {
            continue;
        }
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
        .skip(offset as usize)
        .take(MAX_FINDINGS)
        .map(|(goal, outcome)| describe(goal, outcome, &links, &projection.assumptions))
        .collect();
    let mut result = json!({
        "outcome":name(overall), "visibility":"complete",
        "findings":findings, "findings_truncated":truncated
    });
    if truncated {
        result["next_findings_offset"] = json!(offset as usize + MAX_FINDINGS);
    }
    result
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_solvability::{Graph, Rule};

    #[test]
    fn conditional_explanation_excludes_waits_only_on_opaque_routes() {
        let report = evaluate(Some(Projection {
            graph: Graph {
                goals: vec!["goal".into()],
                external: vec!["supported-wait".into(), "opaque-wait".into()],
                rules: [("supported-wait", false), ("opaque-wait", true)]
                    .into_iter()
                    .map(|(fact, opaque)| Rule {
                        produces: "goal".into(),
                        requires: vec![fact.into()],
                        opaque,
                    })
                    .collect(),
                ..Graph::default()
            },
            assumptions: [
                ("supported-wait".into(), "external"),
                ("opaque-wait".into(), "external"),
            ]
            .into(),
        }));
        assert_eq!(report["outcome"], "conditional");
        assert_eq!(
            report["findings"][0]["witness"]["assumptions"],
            json!([{"fact":"supported-wait","kind":"external"}])
        );
    }
    #[test]
    fn bounded_cycle_and_wait_explanations_survive_one_hundred_shuffles() {
        let rules = [
            ("a", vec!["b", "c"], false),
            ("b", vec!["a"], false),
            ("c", vec!["b"], false),
            ("wait", vec!["external-a"], false),
            ("wait", vec!["external-b"], false),
            ("wait", vec!["external-c"], true),
            ("opaque", vec!["wait", "unread"], true),
        ]
        .into_iter()
        .map(|(produces, requires, opaque)| Rule {
            produces: produces.into(),
            requires: requires.into_iter().map(String::from).collect(),
            opaque,
        })
        .collect();
        let mut graph = Graph {
            goals: ["a", "b", "c", "wait", "opaque"].map(String::from).into(),
            external: ["external-a", "external-b", "external-c"]
                .map(String::from)
                .into(),
            unknown: vec!["unread".into()],
            rules,
            ..Graph::default()
        };
        let verdict = |graph| {
            evaluate(Some(Projection {
                graph,
                assumptions: [
                    ("external-a".into(), "external"),
                    ("external-b".into(), "external"),
                    ("external-c".into(), "external"),
                    ("unread".into(), "workflow_evidence"),
                ]
                .into(),
            }))
        };
        let expected = verdict(graph.clone());
        let findings = expected["findings"].as_array().unwrap();
        assert!(findings.iter().any(|finding| finding["repair_options"]
            == json!(["review_cycle_requirements", "provide_valid_alternative"])));
        let mut seed = 0x0803_2026_u32;
        fn shuffle<T>(items: &mut [T], seed: &mut u32) {
            for index in (1..items.len()).rev() {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 17;
                *seed ^= *seed << 5;
                items.swap(index, *seed as usize % (index + 1));
            }
        }
        for round in 0..100 {
            shuffle(&mut graph.goals, &mut seed);
            shuffle(&mut graph.external, &mut seed);
            shuffle(&mut graph.rules, &mut seed);
            for rule in &mut graph.rules {
                shuffle(&mut rule.requires, &mut seed);
            }
            assert_eq!(verdict(graph.clone()), expected, "shuffle {round}");
        }
    }
}
