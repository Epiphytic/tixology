//! Classify completion goals in a normalized task and workflow snapshot.

use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Feasible,
    Conditional,
    Unknown,
    Infeasible,
}

/// An alternative way to produce one fact. Every prerequisite is required.
#[derive(Clone, Debug)]
pub struct Rule {
    pub produces: String,
    pub requires: Vec<String>,
    /// If true, the rule is an upper bound for an unsupported route. Include
    /// only prerequisites known to be necessary for that route.
    pub opaque: bool,
}

/// A consistent snapshot. Fact names must identify the exact scope of the
/// evidence, including its revision, attempt, or target when applicable.
#[derive(Clone, Debug, Default)]
pub struct Graph {
    pub goals: Vec<String>,
    pub initial: Vec<String>,
    pub external: Vec<String>,
    pub unknown: Vec<String>,
    pub rules: Vec<Rule>,
}

/// Classify each goal by the weakest evidence that can reach it. An opaque
/// rule may make a result unknown but cannot supply a proven completion path.
pub fn classify(graph: &Graph) -> BTreeMap<&str, Outcome> {
    let mut dependents: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, rule) in graph.rules.iter().enumerate() {
        for fact in &rule.requires {
            dependents.entry(fact).or_default().push(index);
        }
    }

    let mut results: BTreeMap<_, _> = graph
        .goals
        .iter()
        .map(|goal| (goal.as_str(), Outcome::Infeasible))
        .collect();
    let mut assumptions = Vec::new();
    for (additional, outcome) in [
        (&graph.initial, Outcome::Feasible),
        (&graph.external, Outcome::Conditional),
        (&graph.unknown, Outcome::Unknown),
    ] {
        assumptions.extend(additional.iter().map(String::as_str));
        let attainable = fixed_point(&graph.rules, &dependents, &assumptions, outcome);
        for (goal, result) in &mut results {
            if *result == Outcome::Infeasible && attainable.contains(goal) {
                *result = outcome;
            }
        }
    }
    results
}

fn fixed_point<'a>(
    rules: &'a [Rule],
    dependents: &HashMap<&str, Vec<usize>>,
    assumptions: &[&'a str],
    outcome: Outcome,
) -> HashSet<&'a str> {
    let mut attainable: HashSet<_> = assumptions.iter().copied().collect();
    let mut pending: Vec<_> = attainable.iter().copied().collect();
    let mut unmet: Vec<_> = rules.iter().map(|rule| rule.requires.len()).collect();
    let allow_opaque = outcome == Outcome::Unknown;
    for rule in rules {
        if rule.requires.is_empty()
            && (!rule.opaque || allow_opaque)
            && attainable.insert(&rule.produces)
        {
            pending.push(&rule.produces);
        }
    }

    while let Some(fact) = pending.pop() {
        for &index in dependents.get(fact).into_iter().flatten() {
            unmet[index] -= 1;
            let rule = &rules[index];
            if unmet[index] == 0
                && (!rule.opaque || allow_opaque)
                && attainable.insert(&rule.produces)
            {
                pending.push(&rule.produces);
            }
        }
    }
    attainable
}
