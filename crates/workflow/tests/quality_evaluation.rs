use tixology_workflow::quality::{
    Assessment, Comparison, Dimension, EvidenceGate, GateId, GateState, Measurement, Mode, Outcome,
    Policy, Reason, Review, ReviewVerdict, Sample, Snapshot, evaluate,
};

fn sha(n: u8) -> [u8; 32] {
    [n; 32]
}

fn snapshot(revision: u8) -> Snapshot {
    Snapshot {
        artifact: sha(revision),
        head: sha(revision),
        base: sha(1),
        scope: sha(2),
        rubric: sha(3),
        provider: sha(4),
        measurement_plan: sha(5),
    }
}

fn sample(revision: u8, value: u16) -> Sample {
    let pin = snapshot(revision);
    Sample {
        expected: pin,
        observed: pin,
        reviews: vec![
            Review {
                principal: sha(20),
                signer: sha(10),
                evidence: sha(30),
                independent: true,
                verdict: ReviewVerdict::Approve(value),
            },
            Review {
                principal: sha(21),
                signer: sha(11),
                evidence: sha(31),
                independent: true,
                verdict: ReviewVerdict::Approve(value + 1),
            },
        ],
        measurements: [Some(Measurement {
            score: value,
            evidence: sha(33),
        }); 4],
        fallbacks: [None; 4],
    }
}

fn policy(mode: Mode) -> Policy {
    Policy {
        digest: sha(80),
        mode,
        weights: [50, 20, 20, 10],
        review_quorum: 2,
        floor: 400,
        protected: [None; 5],
        fallbacks: [None; 4],
        required_gates: vec![GateId::Configured(sha(84))],
    }
}

fn run(
    policy: &Policy,
    baseline: Option<&Sample>,
    candidate: &Sample,
    comparison: Comparison,
    gate: GateState,
) -> Assessment {
    evaluate(
        policy,
        baseline,
        candidate,
        comparison,
        &[
            EvidenceGate {
                id: GateId::Artifact,
                state: GateState::Passed,
                evidence: Some(sha(90)),
            },
            EvidenceGate {
                id: GateId::Grants,
                state: GateState::Passed,
                evidence: Some(sha(91)),
            },
            EvidenceGate {
                id: GateId::Participation,
                state: GateState::Passed,
                evidence: Some(sha(92)),
            },
            EvidenceGate {
                id: GateId::Configured(sha(84)),
                state: gate,
                evidence: Some(sha(93)),
            },
        ],
    )
}

#[test]
fn exact_independent_review_average_controls_the_decision() {
    let candidate = sample(6, 799);
    // Mean review 799.5, weighted total 799.25. The example threshold is 8/10.
    let result = run(
        &policy(Mode::Absolute { target: 800 }),
        None,
        &candidate,
        Comparison::Conclusive,
        GateState::Passed,
    );
    assert_eq!(
        (result.outcome, result.reason),
        (Outcome::Reject, Reason::Score)
    );
    assert_eq!(
        result.candidate.unwrap().components[Dimension::Review as usize]
            .unwrap()
            .parts(),
        (1599, 2)
    );
    assert_eq!(result.candidate.unwrap().score.parts(), (3197, 4));
}

#[test]
fn a_failed_gate_precedes_conflicting_review_and_invalid_weights() {
    let mut policy = policy(Mode::Absolute { target: 0 });
    policy.weights[0] = 0;
    let mut candidate = sample(6, 800);
    candidate.reviews[1].verdict = ReviewVerdict::Reject;
    let result = run(
        &policy,
        None,
        &candidate,
        Comparison::Conclusive,
        GateState::Failed,
    );
    assert_eq!(
        result.reason,
        Reason::Gate(GateId::Configured(sha(84)), GateState::Failed)
    );
    assert!(result.candidate.is_none());
}

#[test]
fn every_mode_checks_its_exact_boundary() {
    let baseline = sample(1, 749);
    let candidate = sample(6, 799);
    let cases = [
        (Mode::Absolute { target: 799 }, Reason::Absolute),
        (Mode::Absolute { target: 800 }, Reason::Score),
        (Mode::Improvement { minimum: 50 }, Reason::Improvement),
        (Mode::Improvement { minimum: 51 }, Reason::Score),
        (Mode::NonRegression { tolerance: 0 }, Reason::NonRegression),
        (
            Mode::AbsoluteOrImprovement {
                target: 900,
                minimum: 50,
            },
            Reason::Improvement,
        ),
        (
            Mode::AbsoluteAndNonRegression {
                target: 799,
                tolerance: 0,
            },
            Reason::AbsoluteAndNonRegression,
        ),
        (
            Mode::AbsoluteAndNonRegression {
                target: 800,
                tolerance: 0,
            },
            Reason::Score,
        ),
        (
            Mode::Ratcheting {
                confirmed_minimum: 799,
            },
            Reason::Ratcheting,
        ),
        (
            Mode::Ratcheting {
                confirmed_minimum: 800,
            },
            Reason::Score,
        ),
    ];
    for (mode, reason) in cases {
        let result = run(
            &policy(mode),
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed,
        );
        assert_eq!(result.reason, reason, "{mode:?}");
        assert_eq!(result.change.unwrap().parts(), (50, 1));
        assert_eq!(
            result.dimension_changes[Dimension::Correctness as usize]
                .unwrap()
                .parts(),
            (50, 1)
        );
    }

    for (tolerance, expected) in [(50, Reason::NonRegression), (49, Reason::Score)] {
        let result = run(
            &policy(Mode::NonRegression { tolerance }),
            Some(&candidate),
            &baseline,
            Comparison::Conclusive,
            GateState::Passed,
        );
        assert_eq!(result.reason, expected);
        assert_eq!(result.change.unwrap().parts(), (-50, 1));
    }
}

#[test]
fn modes_never_override_a_floor_or_protected_regression() {
    let baseline = sample(1, 900);
    let mut candidate = sample(6, 950);
    candidate.measurements[3].as_mut().unwrap().score = 899;
    let modes = [
        Mode::Absolute { target: 0 },
        Mode::Improvement { minimum: 1 },
        Mode::NonRegression { tolerance: 0 },
        Mode::AbsoluteOrImprovement {
            target: 0,
            minimum: 1,
        },
        Mode::AbsoluteAndNonRegression {
            target: 0,
            tolerance: 0,
        },
        Mode::Ratcheting {
            confirmed_minimum: 0,
        },
    ];
    for mode in modes {
        let mut rules = policy(mode);
        rules.protected[Dimension::Correctness as usize] = Some(0);
        let result = run(
            &rules,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed,
        );
        assert_eq!(
            result.reason,
            Reason::ProtectedRegression(Dimension::Correctness)
        );
        assert_eq!(result.dimension_changes[4].unwrap().parts(), (-1, 1));
        rules.floor = 951;
        let result = run(
            &rules,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed,
        );
        assert_eq!(result.reason, Reason::Floor);
    }
}

#[test]
fn absent_changed_and_uncertain_baselines_do_not_imply_a_gain() {
    use tixology_workflow::quality::ComparisonState;
    let comparable = sample(1, 400);
    let candidate = sample(6, 850);
    let mut changed = comparable.clone();
    changed.expected.provider = sha(22);
    changed.observed.provider = sha(22);
    for (baseline, input, state) in [
        (None, Comparison::Conclusive, ComparisonState::Missing),
        (
            Some(&changed),
            Comparison::Conclusive,
            ComparisonState::Incomparable,
        ),
        (
            Some(&comparable),
            Comparison::Uncertain,
            ComparisonState::Uncertain,
        ),
    ] {
        let mut rules = policy(Mode::Improvement { minimum: 10 });
        let result = run(&rules, baseline, &candidate, input, GateState::Passed);
        assert_eq!(result.reason, Reason::Comparison(state));
        assert!(result.change.is_none());
        rules.mode = Mode::AbsoluteOrImprovement {
            target: 800,
            minimum: 10,
        };
        assert_eq!(
            run(&rules, baseline, &candidate, input, GateState::Passed).reason,
            Reason::Absolute
        );
        rules.protected[Dimension::Correctness as usize] = Some(0);
        assert_eq!(
            run(&rules, baseline, &candidate, input, GateState::Passed).reason,
            Reason::Comparison(state)
        );
    }
    let mut stale = candidate.clone();
    stale.observed.head = sha(71);
    assert_eq!(
        run(
            &policy(Mode::Absolute { target: 0 }),
            None,
            &stale,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::CandidatePin
    );
}

#[test]
fn quality_uses_only_declared_fallbacks_and_independent_review_votes() {
    use tixology_workflow::quality::Fallback;
    let mut sample = sample(6, 900);
    let mut rules = policy(Mode::Absolute { target: 0 });
    sample.measurements[0] = None;
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::MissingMeasurement(Dimension::Maintainability)
    );
    sample.fallbacks[0] = Some(Fallback {
        provider: sha(40),
        measurement: Measurement {
            score: 900,
            evidence: sha(41),
        },
    });
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::InvalidMeasurement(Dimension::Maintainability)
    );
    rules.fallbacks[0] = Some(sha(40));
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .outcome,
        Outcome::Pass
    );
    sample.reviews[1].verdict = ReviewVerdict::Reject;
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .outcome,
        Outcome::Arbitration
    );
    sample.reviews[1].signer = sample.reviews[0].signer;
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::InvalidReview
    );
    sample.reviews[1].signer = sha(11);
    sample.reviews[1].independent = false;
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::InvalidReview
    );
    rules.weights = [50, 20, 20, 11];
    assert_eq!(
        run(
            &rules,
            None,
            &sample,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::InvalidPolicy
    );
}

#[test]
fn exact_receipt_is_order_independent_and_binds_the_decision_inputs() {
    let mut candidate = sample(6, 900);
    let mut baseline = sample(1, 850);
    let rules = policy(Mode::AbsoluteOrImprovement {
        target: 800,
        minimum: 10,
    });
    let original = run(
        &rules,
        Some(&baseline),
        &candidate,
        Comparison::Conclusive,
        GateState::Passed,
    );
    assert!(original.decision_digest.is_some());
    candidate.reviews.reverse();
    baseline.reviews.reverse();
    assert_eq!(
        run(
            &rules,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed
        ),
        original
    );
    let mut changed = rules.clone();
    changed.mode = Mode::AbsoluteOrImprovement {
        target: 801,
        minimum: 10,
    };
    assert_ne!(
        run(
            &changed,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed
        )
        .decision_digest,
        original.decision_digest
    );
    candidate.measurements[0].as_mut().unwrap().evidence = sha(42);
    assert_ne!(
        run(
            &rules,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed
        )
        .decision_digest,
        original.decision_digest
    );
}

#[test]
fn fallback_and_primary_measurements_cannot_supply_a_comparative_gain() {
    use tixology_workflow::quality::{ComparisonState, Fallback};
    let mut candidate = sample(6, 800);
    let baseline = sample(1, 750);
    let mut rules = policy(Mode::Improvement { minimum: 20 });
    rules.fallbacks[0] = Some(sha(44));
    candidate.fallbacks[0] = Some(Fallback {
        provider: sha(44),
        measurement: candidate.measurements[0].take().unwrap(),
    });
    let result = run(
        &rules,
        Some(&baseline),
        &candidate,
        Comparison::Conclusive,
        GateState::Passed,
    );
    assert_eq!(
        result.reason,
        Reason::Comparison(ComparisonState::Incomparable)
    );
    assert!(result.change.is_none());
    assert!(result.dimension_changes[Dimension::Maintainability as usize].is_none());
    assert_eq!(
        result.dimension_changes[Dimension::Correctness as usize]
            .unwrap()
            .parts(),
        (50, 1)
    );

    rules.mode = Mode::AbsoluteOrImprovement {
        target: 800,
        minimum: 20,
    };
    rules.protected[Dimension::Correctness as usize] = Some(0);
    assert_eq!(
        run(
            &rules,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::Absolute
    );
    rules.protected[Dimension::Maintainability as usize] = Some(0);
    assert_eq!(
        run(
            &rules,
            Some(&baseline),
            &candidate,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::Comparison(ComparisonState::Incomparable)
    );
}

#[test]
fn rotating_keys_does_not_turn_one_principal_into_a_quorum() {
    let mut candidate = sample(6, 900);
    candidate.reviews[1].principal = candidate.reviews[0].principal;
    assert_ne!(candidate.reviews[1].signer, candidate.reviews[0].signer);
    assert_eq!(
        run(
            &policy(Mode::Absolute { target: 800 }),
            None,
            &candidate,
            Comparison::Conclusive,
            GateState::Passed
        )
        .reason,
        Reason::InvalidReview
    );
}

#[test]
fn failed_required_gate_takes_precedence_over_missing_and_mixed_duplicates() {
    let rules = policy(Mode::Absolute { target: 0 });
    let candidate = sample(6, 900);
    let id = GateId::Configured(sha(84));
    let failed = EvidenceGate {
        id,
        state: GateState::Failed,
        evidence: Some(sha(51)),
    };
    let passed = EvidenceGate {
        id,
        state: GateState::Passed,
        evidence: Some(sha(52)),
    };
    for gates in [vec![failed], vec![passed, failed], vec![failed, passed]] {
        let decision = evaluate(&rules, None, &candidate, Comparison::Conclusive, &gates);
        assert_eq!(decision.reason, Reason::Gate(id, GateState::Failed));
        assert_eq!(decision.outcome, Outcome::Reject);
    }
}

#[test]
fn initiative_examples_use_exact_example_averages_and_thresholds() {
    let mut candidate = sample(6, 900);
    candidate.reviews[1].verdict = ReviewVerdict::Approve(900);
    for (index, score) in [800, 800, 1000].into_iter().enumerate() {
        candidate.measurements[index].as_mut().unwrap().score = score;
    }
    for (target, expected) in [(800, Outcome::Pass), (900, Outcome::Reject)] {
        let result = run(
            &policy(Mode::Absolute { target }),
            None,
            &candidate,
            Comparison::Conclusive,
            GateState::Passed,
        );
        assert_eq!(result.candidate.unwrap().score.parts(), (870, 1));
        assert_eq!(result.outcome, expected);
    }

    fn equal_score(revision: u8, value: u16) -> Sample {
        let mut value_sample = sample(revision, value);
        value_sample.reviews[1].verdict = ReviewVerdict::Approve(value);
        value_sample.measurements[3].as_mut().unwrap().score = 700;
        value_sample
    }
    let mut rules = policy(Mode::AbsoluteOrImprovement {
        target: 800,
        minimum: 20,
    });
    rules.protected[Dimension::Correctness as usize] = Some(0);
    for (base, current, reason) in [
        (500, 550, Reason::Improvement),
        (750, 760, Reason::Score),
        (750, 770, Reason::Improvement),
        (790, 800, Reason::Absolute),
        (900, 850, Reason::Absolute),
        (300, 350, Reason::Floor),
    ] {
        let result = run(
            &rules,
            Some(&equal_score(1, base)),
            &equal_score(6, current),
            Comparison::Conclusive,
            GateState::Passed,
        );
        assert_eq!(
            result.reason, reason,
            "baseline {base}, candidate {current}"
        );
    }
}

#[test]
fn combined_mode_holds_without_a_comparison_even_below_the_target() {
    let candidate = sample(6, 750);
    let rules = policy(Mode::AbsoluteAndNonRegression {
        target: 800,
        tolerance: 10,
    });
    let result = run(
        &rules,
        None,
        &candidate,
        Comparison::Conclusive,
        GateState::Passed,
    );
    assert_eq!(result.outcome, Outcome::Hold);
}

#[test]
fn oversized_evidence_holds_without_a_signed_payload() {
    use tixology_workflow::quality::MAX_REVIEWS;
    let mut candidate = sample(6, 900);
    candidate
        .reviews
        .resize(MAX_REVIEWS + 1, candidate.reviews[0]);
    let result = run(
        &policy(Mode::Absolute { target: 800 }),
        None,
        &candidate,
        Comparison::Conclusive,
        GateState::Passed,
    );
    assert_eq!(result.reason, Reason::InputLimit);
    assert_eq!(result.decision_digest, None);
}

#[test]
#[ignore = "explicit local workload timing"]
fn quality_evaluation_profile() {
    use std::{hint::black_box, time::Instant};
    use tixology_workflow::quality::{MAX_GATES, MAX_REVIEWS};

    for (reviews, configured_gates) in [(2, 1), (MAX_REVIEWS, MAX_GATES - 3)] {
        let mut rules = policy(Mode::AbsoluteOrImprovement {
            target: 900,
            minimum: 20,
        });
        rules.review_quorum = reviews;
        rules.required_gates = (0..configured_gates)
            .map(|i| GateId::Configured(sha(i as u8)))
            .collect();
        let mut baseline = sample(1, 749);
        let mut candidate = sample(6, 799);
        for (side, value) in [(&mut baseline, 749), (&mut candidate, 799)] {
            side.reviews = (0..reviews)
                .map(|index| Review {
                    principal: sha(index as u8),
                    signer: sha(32 + index as u8),
                    evidence: sha(64 + index as u8),
                    independent: true,
                    verdict: ReviewVerdict::Approve(value + (index % 2) as u16),
                })
                .collect();
        }
        let gates: Vec<_> = [GateId::Artifact, GateId::Grants, GateId::Participation]
            .into_iter()
            .chain(rules.required_gates.iter().copied())
            .map(|id| EvidenceGate {
                id,
                state: GateState::Passed,
                evidence: Some(sha(127)),
            })
            .collect();
        let start = Instant::now();
        for _ in 0..10_000 {
            let result = black_box(evaluate(
                black_box(&rules),
                Some(black_box(&baseline)),
                black_box(&candidate),
                Comparison::Conclusive,
                black_box(&gates),
            ));
            assert_eq!(result.reason, Reason::Improvement);
        }
        println!(
            "10000 evaluations, {reviews} reviews per snapshot, {} gates: {:?}",
            gates.len(),
            start.elapsed()
        );
    }
}
