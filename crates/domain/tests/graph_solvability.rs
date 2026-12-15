use tixology_domain::graph_solvability::{
    Graph,
    Outcome::{Conditional, Feasible, Infeasible, Unknown},
    Rule, classify,
};

fn facts(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn rule(produces: &str, requires: &[&str]) -> Rule {
    Rule {
        produces: produces.to_owned(),
        requires: facts(requires),
        opaque: false,
    }
}

#[test]
fn runnable_island_does_not_hide_self_indirect_and_mixed_nested_cycles() {
    let graph = Graph {
        goals: facts(&[
            "island",
            "self",
            "a",
            "b",
            "c",
            "nested-member",
            "outer:verified",
            "after",
        ]),
        external: facts(&["merge-proof"]),
        rules: vec![
            rule("island", &[]),
            rule("self", &["self"]),
            rule("a", &["b"]),
            rule("b", &["c"]),
            rule("c", &["a"]),
            rule("nested-member", &["producer:released"]),
            rule("producer:released", &["outer:verified"]),
            rule("outer:verified", &["inner:verified", "merge-proof"]),
            rule("inner:verified", &["nested-member"]),
            rule("after", &["outer:verified", "island"]),
        ],
        ..Graph::default()
    };
    let result = classify(&graph);
    assert_eq!(result["island"], Feasible);
    for goal in [
        "self",
        "a",
        "b",
        "c",
        "nested-member",
        "outer:verified",
        "after",
    ] {
        assert_eq!(result[goal], Infeasible, "{goal}");
    }
}

#[test]
fn alternate_review_override_releases_the_consuming_phase() {
    let mut graph = Graph {
        goals: facts(&["consumer:complete", "producer:verified", "edge:released"]),
        initial: facts(&["current-review"]),
        external: facts(&["matching-override", "merge-proof"]),
        rules: vec![
            rule("consumer:complete", &["edge:released"]),
            rule("producer:verified", &["consumer:complete", "merge-proof"]),
            rule("edge:released", &["producer:verified"]),
            rule("edge:released", &["current-review", "matching-override"]),
        ],
        ..Graph::default()
    };
    for outcome in classify(&graph).values() {
        assert_eq!(*outcome, Conditional);
    }
    graph.initial.push("matching-override".to_owned());
    let result = classify(&graph);
    assert_eq!(result["consumer:complete"], Feasible);
    assert_eq!(result["edge:released"], Feasible);
    assert_eq!(result["producer:verified"], Conditional);
}

#[test]
fn exclusive_routes_are_unknown_and_cannot_hide_impossible_terminal_states() {
    let opaque = |produces, requires| Rule {
        opaque: true,
        ..rule(produces, requires)
    };
    let graph = Graph {
        goals: facts(&[
            "ambiguous",
            "local",
            "external",
            "missing-grant",
            "blocked",
            "completed",
        ]),
        initial: facts(&["completed"]),
        external: facts(&["independent-reviewer"]),
        unknown: facts(&["unread-package"]),
        rules: vec![
            opaque("left", &[]),
            opaque("right", &[]),
            rule("ambiguous", &["left", "right"]),
            rule("local", &["left"]),
            rule("local", &["completed"]),
            rule("external", &["right"]),
            rule("external", &["independent-reviewer"]),
            rule("missing-grant", &["unread-package"]),
            rule("blocked", &["ambiguous", "cancelled:completed"]),
            opaque("blocked", &["cancelled:completed"]),
        ],
        ..Graph::default()
    };
    assert_eq!(
        classify(&graph),
        [
            ("ambiguous", Unknown),
            ("local", Feasible),
            ("external", Conditional),
            ("missing-grant", Unknown),
            ("blocked", Infeasible),
            ("completed", Feasible),
        ]
        .into(),
    );
}

fn subset(facts: &[&str], mask: usize) -> Vec<String> {
    facts
        .iter()
        .enumerate()
        .filter(|(bit, _)| mask & (1 << bit) != 0)
        .map(|(_, fact)| (*fact).to_owned())
        .collect()
}

fn check_permutation(graph: &mut Graph) -> Vec<u8> {
    let expected = classify(graph)
        .into_iter()
        .map(|(goal, outcome)| (goal.to_owned(), outcome))
        .collect::<Vec<_>>();
    graph.goals.reverse();
    graph.initial.reverse();
    graph.external.reverse();
    graph.unknown.reverse();
    graph.rules.reverse();
    for rule in &mut graph.rules {
        rule.requires.reverse();
    }
    assert!(
        classify(graph).into_iter().eq(expected
            .iter()
            .map(|(goal, outcome)| (goal.as_str(), *outcome)))
    );
    expected
        .into_iter()
        .map(|(_, outcome)| match outcome {
            Feasible => 0,
            Conditional => 1,
            Unknown => 2,
            Infeasible => 3,
        })
        .collect()
}

#[test]
fn directed_dependency_graphs_match_the_independent_oracle() {
    use sha2::{Digest, Sha256};

    let names = ["a", "b", "c"];
    let mut digest = Sha256::new();
    for mask in 0..512 {
        let rules: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, fact)| Rule {
                produces: (*fact).to_owned(),
                requires: subset(&names, mask >> (3 * i)),
                opaque: false,
            })
            .collect();
        for encoded in 0..64 {
            let assumptions = |tier| {
                names
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| (encoded >> (2 * i)) & 3 == tier)
                    .map(|(_, fact)| (*fact).to_owned())
                    .collect()
            };
            let mut graph = Graph {
                goals: facts(&names),
                initial: assumptions(0),
                external: assumptions(1),
                unknown: assumptions(2),
                rules: rules.clone(),
            };
            digest.update(check_permutation(&mut graph));
        }
    }
    assert_eq!(
        format!("{:x}", digest.finalize()),
        "6d174595d0a73a8a17bcf06030f82c63258e53d5f3289283f9aee2591dd048e6",
    );
}

#[test]
fn alternative_rules_match_the_independent_oracle() {
    use sha2::{Digest, Sha256};

    let names = ["a", "b"];
    let rules: Vec<_> = names
        .iter()
        .flat_map(|fact| {
            (0..4).map(|mask| Rule {
                produces: (*fact).to_owned(),
                requires: subset(&names, mask),
                opaque: false,
            })
        })
        .collect();
    let mut digest = Sha256::new();
    for mask in 0..256 {
        let selected: Vec<_> = rules
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, rule)| rule.clone())
            .collect();
        for external in 0..4 {
            for unknown in 0..4 {
                let mut graph = Graph {
                    goals: facts(&names),
                    external: subset(&names, external),
                    unknown: subset(&names, unknown),
                    rules: selected.clone(),
                    ..Graph::default()
                };
                digest.update(check_permutation(&mut graph));
            }
        }
    }
    assert_eq!(
        format!("{:x}", digest.finalize()),
        "71562af662cb1f3a861ede1a77553df655f13e61acc56f4e04516f72e7bfea71",
    );
}
