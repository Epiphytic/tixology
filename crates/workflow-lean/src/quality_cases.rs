//! Differential vectors with production Rust scoring and independently evaluated Lean inputs.
use std::fmt::Write;
use tixology_workflow::quality::{
    Comparison, EvidenceGate, GateId, GateState, Measurement, Mode, Policy, Reason, Review,
    ReviewVerdict, Sample, Snapshot, evaluate,
};

pub struct Cases {
    pub lean: String,
    pub count: usize,
}

fn sample(revision: u8, value: u16, correctness: u16, conflict: bool) -> Sample {
    let pin = Snapshot {
        artifact: [revision; 32],
        head: [revision; 32],
        base: [1; 32],
        scope: [2; 32],
        rubric: [3; 32],
        provider: [4; 32],
        measurement_plan: [5; 32],
    };
    let measurement = |score| {
        Some(Measurement {
            score,
            evidence: [50; 32],
        })
    };
    Sample {
        expected: pin,
        observed: pin,
        reviews: vec![
            Review {
                principal: [11; 32],
                signer: [21; 32],
                evidence: [31; 32],
                independent: true,
                verdict: ReviewVerdict::Approve(value),
            },
            Review {
                principal: [12; 32],
                signer: [22; 32],
                evidence: [32; 32],
                independent: true,
                verdict: if conflict {
                    ReviewVerdict::Reject
                } else {
                    ReviewVerdict::Approve(value + 1)
                },
            },
        ],
        measurements: [
            measurement(value),
            measurement(value),
            measurement(value),
            measurement(correctness),
        ],
        fallbacks: [None; 4],
    }
}

pub fn render() -> Cases {
    let modes = [
        (Mode::Absolute { target: 800 }, ".absolute 800"),
        (Mode::Improvement { minimum: 20 }, ".improvement 20"),
        (Mode::NonRegression { tolerance: 10 }, ".nonRegression 10"),
        (
            Mode::AbsoluteOrImprovement {
                target: 800,
                minimum: 20,
            },
            ".absoluteOrImprovement 800 20",
        ),
        (
            Mode::AbsoluteAndNonRegression {
                target: 800,
                tolerance: 10,
            },
            ".absoluteAndNonRegression 800 10",
        ),
        (
            Mode::Ratcheting {
                confirmed_minimum: 800,
            },
            ".ratcheting 800",
        ),
    ];
    let mut cases = Cases {
        lean: "import Quality\nopen Tixology.Quality\n".into(),
        count: 0,
    };
    for (mode, lean_mode) in modes {
        for (base, current) in [
            (750, 770),
            (751, 770),
            (799, 799),
            (790, 800),
            (810, 800),
            (811, 800),
            (300, 350),
            (900, 850),
        ] {
            for scenario in 0..7 {
                let gate = scenario != 1;
                let conflict = matches!(scenario, 1 | 2);
                let has_base = scenario != 3;
                let certain = scenario != 4;
                let floor = if scenario == 5 { 1000 } else { 0 };
                let correctness = if scenario == 6 { 799 } else { 800 };
                let protected = !matches!(scenario, 3 | 4);
                let baseline = sample(1, base, 800, false);
                let candidate = sample(6, current, correctness, conflict);
                let policy = Policy {
                    digest: [60; 32],
                    mode,
                    weights: [50, 20, 20, 10],
                    review_quorum: 2,
                    floor,
                    protected: [None, None, None, None, protected.then_some(0)],
                    fallbacks: [None; 4],
                    required_gates: vec![GateId::Configured([61; 32])],
                };
                let gates = [
                    GateId::Artifact,
                    GateId::Grants,
                    GateId::Participation,
                    GateId::Configured([61; 32]),
                ]
                .map(|id| EvidenceGate {
                    id,
                    state: if !gate && matches!(id, GateId::Configured(_)) {
                        GateState::Failed
                    } else {
                        GateState::Passed
                    },
                    evidence: Some([62; 32]),
                });
                let result = evaluate(
                    &policy,
                    has_base.then_some(&baseline),
                    &candidate,
                    if certain {
                        Comparison::Conclusive
                    } else {
                        Comparison::Uncertain
                    },
                    &gates,
                );
                let reason = lean_reason(result.reason);
                let candidate_score = result.candidate.map_or("none".into(), |scores| {
                    let (n, d) = scores.score.parts();
                    format!("some ⟨{n}, {d}⟩")
                });
                let base_input = if has_base {
                    format!("some {}", measures(base, 800))
                } else {
                    "none".into()
                };
                let current_input = measures(current, correctness);
                let protection = if protected { "some 0" } else { "none" };
                writeln!(
                    cases.lean,
                    "#guard QualityVector.matches ⟨{base_input}, {current_input}, {certain}, {gate}, {conflict}, {lean_mode}, {floor}, {protection}, .{reason}, {candidate_score}⟩"
                ).expect("writing to a String");
                cases.count += 1;
            }
        }
    }
    cases
}

fn measures(value: u16, correctness: u16) -> String {
    format!(
        "⟨[{value}, {}], {value}, {value}, {value}, {correctness}⟩",
        value + 1
    )
}

fn lean_reason(reason: Reason) -> &'static str {
    match reason {
        Reason::Gate(_, GateState::Failed) => "gate",
        Reason::ConflictingReviews => "conflict",
        Reason::Floor => "floor",
        Reason::ProtectedRegression(_) => "protectedRegression",
        Reason::Comparison(_) => "comparison",
        Reason::Score => "score",
        Reason::Absolute => "absolute",
        Reason::Improvement => "improvement",
        Reason::NonRegression => "nonRegression",
        Reason::AbsoluteAndNonRegression => "absoluteAndNonRegression",
        Reason::Ratcheting => "ratcheting",
        other => panic!("uncovered differential result: {other:?}"),
    }
}
