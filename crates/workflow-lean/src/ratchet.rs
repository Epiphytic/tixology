//! Generate Lean observations and expected decisions from authenticated Rust fixture inputs.
use std::{collections::BTreeMap, fmt::Write};
use tixology_workflow::{
    governance::{ReviewedQuality, WorkPin},
    quality::{
        Comparison, EvidenceGate, GateId, GateState, Mode, Policy, Review, ReviewVerdict, Sample,
        Snapshot, evaluate,
    },
    ratchet::{Config, Ratchet},
};

fn pin(value: u8) -> [u8; 32] {
    [value; 32]
}

#[derive(Clone, Copy)]
struct Input {
    revision: u8,
    score: Option<u16>,
    policy: u8,
    provider: u8,
    accepted_at: u8,
    version: Option<u64>,
    evidence_revision: Option<u8>,
}

fn input(revision: u8, score: u16) -> Input {
    Input {
        revision,
        score: Some(score),
        policy: 30,
        provider: 40,
        accepted_at: revision,
        version: None,
        evidence_revision: None,
    }
}

fn series(output: &mut String, run: usize, window: usize, inputs: &[Input]) -> usize {
    let mut ratchet = Ratchet::new(Config {
        scope: pin(1),
        approved_minimum: 520,
        target: 800,
        window,
    })
    .unwrap();
    let mut decisions = BTreeMap::new();
    let mut pending_window = Vec::new();
    let mut previous = format!("initial{run}");
    writeln!(output, "def {previous} : State := {{ floor := 520 }}").unwrap();
    for (index, item) in inputs.iter().enumerate() {
        let evidence_revision = item.evidence_revision.unwrap_or(item.revision);
        let policy = Policy {
            digest: pin(item.policy),
            mode: Mode::Ratcheting {
                confirmed_minimum: 520,
            },
            weights: [100, 0, 0, 0],
            review_quorum: 1,
            floor: 0,
            protected: [None; 5],
            fallbacks: [None; 4],
            required_gates: vec![],
        };
        let work = WorkPin {
            ticket: "fixture".into(),
            revision: item.revision.into(),
            policy: policy.digest,
            workflow: pin(3),
            artifact: pin(evidence_revision),
            head: pin(4),
        };
        let snapshot = Snapshot {
            artifact: work.artifact,
            head: work.head,
            base: pin(6),
            scope: ratchet.scope(),
            rubric: pin(7),
            provider: pin(item.provider),
            measurement_plan: pin(8),
        };
        let candidate = Sample {
            expected: snapshot,
            observed: snapshot,
            reviews: item
                .score
                .into_iter()
                .map(|score| Review {
                    principal: pin(9),
                    signer: pin(10),
                    evidence: pin(evidence_revision),
                    independent: true,
                    verdict: ReviewVerdict::Approve(score),
                })
                .collect(),
            measurements: [None; 4],
            fallbacks: [None; 4],
        };
        let gates =
            [GateId::Artifact, GateId::Grants, GateId::Participation].map(|id| EvidenceGate {
                id,
                state: GateState::Passed,
                evidence: Some(pin(11)),
            });
        let assessment = evaluate(&policy, None, &candidate, Comparison::Conclusive, &gates);
        let digest = assessment.decision_digest.unwrap();
        let reviewed = ReviewedQuality {
            work: &work,
            decision_digest: digest,
            policy: &policy,
            baseline: None,
            candidate: &candidate,
            comparison: Comparison::Conclusive,
            gates: &gates,
        };
        let before = ratchet.version();
        let expected = item.version.unwrap_or(before);
        let next_id = decisions.len();
        let decision = decisions.entry(digest).or_insert(next_id);
        let observed = item
            .score
            .map_or_else(|| "none".to_owned(), |score| format!("(some {score})"));
        let result = ratchet.record(
            expected,
            policy.digest,
            item.accepted_at.into(),
            20,
            item.score.map(|_| &reviewed),
        );
        let outcome = match result {
            Ok(receipt) if ratchet.version() != before => {
                pending_window = receipt
                    .window
                    .into_iter()
                    .map(|revision| revision.number)
                    .collect();
                "fresh"
            }
            Ok(_) => "replay",
            Err(_) => "refused",
        };
        let series_id = u32::from(item.policy) * 256 + u32::from(item.provider);
        let name = format!("step{run}_{index}");
        writeln!(output,"def {name} := record ⟨800, {window}⟩ 20 {previous} ⟨{}, {series_id}, {decision}, {}, {expected}, {observed}⟩", item.revision, item.accepted_at).unwrap();
        writeln!(output,"#guard {name}.2 == .{outcome}\n#guard {name}.1.floor == {}\n#guard {name}.1.accepted.length == {}\n#guard ({name}.1.window.map Prod.fst) == {pending_window:?}",ratchet.floor(),ratchet.version()).unwrap();
        previous = format!("{name}.1");
    }
    inputs.len()
}

pub fn render() -> (String, usize) {
    let mut lean = "import Ratchet\nopen Tixology.Ratchet\n".to_owned();
    let first = input(1, 540);
    let mut count = series(
        &mut lean,
        0,
        5,
        &[
            first,
            input(2, 560),
            input(3, 900),
            input(4, 550),
            input(5, 570),
            first,
            Input {
                score: Some(541),
                ..first
            },
            input(6, 1000),
            input(7, 519),
            Input {
                evidence_revision: Some(6),
                ..input(8, 1000)
            },
        ],
    );
    count += series(
        &mut lean,
        1,
        2,
        &[
            input(1, 900),
            Input {
                provider: 41,
                ..input(2, 900)
            },
            Input {
                policy: 31,
                provider: 41,
                ..input(3, 900)
            },
            Input {
                policy: 31,
                provider: 41,
                ..input(4, 900)
            },
            Input {
                accepted_at: 21,
                ..input(5, 900)
            },
            Input {
                accepted_at: 1,
                ..input(6, 900)
            },
            Input {
                score: None,
                ..input(7, 800)
            },
            Input {
                version: Some(0),
                ..input(8, 900)
            },
        ],
    );
    let mut run = 2;
    for window in [2, 3] {
        for low in [520, 600, 801] {
            for high in [519, 540, 1000] {
                count += series(
                    &mut lean,
                    run,
                    window,
                    &[input(1, low), input(2, high), input(3, 910), input(4, 850)],
                );
                run += 1;
            }
        }
    }
    (lean, count)
}
