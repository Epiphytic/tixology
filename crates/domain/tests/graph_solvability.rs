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

fn oracle_digest(name: &str) -> &'static str {
    include_str!("../../../qa/fixtures/graph-oracle-digests.tsv")
        .lines()
        .find_map(|row| {
            let (key, digest) = row.split_once('\t')?;
            (key == name).then_some(digest)
        })
        .expect("checked-in oracle digest")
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
        oracle_digest("dependencies"),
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
        oracle_digest("alternatives"),
    );
}

#[test]
fn shared_lean_vectors_match_the_production_solver() {
    fn parse_facts(field: &str) -> Vec<String> {
        match field {
            "-" => Vec::new(),
            _ => field.split(',').map(str::to_owned).collect(),
        }
    }

    let mut checked = 0;
    for (index, line) in include_str!("../../../qa/fixtures/graph-safety.tsv")
        .lines()
        .enumerate()
    {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let columns = line.split('\t').collect::<Vec<_>>();
        let [goal, initial, external, unknown, rules, expected] = columns.as_slice() else {
            panic!("invalid vector at line {}", index + 1);
        };
        let graph = Graph {
            goals: facts(&[goal]),
            initial: parse_facts(initial),
            external: parse_facts(external),
            unknown: parse_facts(unknown),
            rules: if *rules == "-" {
                Vec::new()
            } else {
                rules
                    .split(';')
                    .map(|row| {
                        let (produces, requires) = row.split_once(':').expect("valid shared rule");
                        let opaque = produces.starts_with('!');
                        Rule {
                            produces: produces.strip_prefix('!').unwrap_or(produces).to_owned(),
                            requires: parse_facts(requires),
                            opaque,
                        }
                    })
                    .collect()
            },
        };
        let want = match *expected {
            "feasible" => Feasible,
            "conditional" => Conditional,
            "unknown" => Unknown,
            "infeasible" => Infeasible,
            _ => panic!("invalid outcome at line {}", index + 1),
        };
        assert_eq!(
            classify(&graph)[*goal],
            want,
            "vector at line {}",
            index + 1
        );
        checked += 1;
    }
    assert!(checked > 0);
}

// This generator matches qa/graph_solvability_oracle_digest.py. The Python
// oracle enumerates reachable states independently of Rust's agenda.
struct Stream(u32);

impl Stream {
    fn draw(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0 as usize % bound
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            values.swap(index, self.draw(index + 1));
        }
    }
}

#[test]
fn random_graphs_match_an_independent_opaque_route_oracle() {
    use sha2::{Digest, Sha256};

    let names = ["a", "b", "c", "d", "e", "f"];
    let mut generator = Stream(0x6d2b79f5);
    let mut permutations = Stream(0x175acb23);
    let mut result = Sha256::new();
    for case in 0..512 {
        let initial = subset(&names, generator.draw(1 << names.len()));
        let external = subset(&names, generator.draw(1 << names.len()));
        let unknown = subset(&names, generator.draw(1 << names.len()));
        let rules = (0..generator.draw(19))
            .map(|_| {
                let produces = names[generator.draw(names.len())].to_owned();
                let opaque = generator.draw(4) == 0;
                let requires = (0..generator.draw(6))
                    .map(|_| names[generator.draw(names.len())].to_owned())
                    .collect();
                Rule {
                    produces,
                    opaque,
                    requires,
                }
            })
            .collect();
        let mut graph = Graph {
            goals: facts(&names),
            initial,
            external,
            unknown,
            rules,
        };
        let outcomes: Vec<_> = classify(&graph).into_values().collect();
        for outcome in &outcomes {
            result.update([match outcome {
                Feasible => 0,
                Conditional => 1,
                Unknown => 2,
                Infeasible => 3,
            }]);
        }
        for shuffle in 0..100 {
            permutations.shuffle(&mut graph.goals);
            permutations.shuffle(&mut graph.initial);
            permutations.shuffle(&mut graph.external);
            permutations.shuffle(&mut graph.unknown);
            permutations.shuffle(&mut graph.rules);
            for rule in &mut graph.rules {
                permutations.shuffle(&mut rule.requires);
            }
            assert!(
                classify(&graph).into_values().eq(outcomes.iter().copied()),
                "case {case}, shuffle {shuffle}"
            );
        }
    }
    assert_eq!(
        format!("{:x}", result.finalize()),
        oracle_digest("randomized")
    );
}
