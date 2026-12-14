use std::collections::BTreeSet;
use tixology_workflow::{
    governance::{Error, ReviewedQuality, WorkPin},
    quality::{
        Comparison, EvidenceGate, GateId, GateState, Mode, Policy, Review, ReviewVerdict, Sample,
        Snapshot, evaluate,
    },
    ratchet::{Config, Ratchet},
};

fn pin(n: u8) -> [u8; 32] {
    [n; 32]
}

fn policy(id: u8) -> Policy {
    Policy {
        digest: pin(id),
        mode: Mode::Absolute { target: 0 },
        weights: [100, 0, 0, 0],
        review_quorum: 1,
        floor: 0,
        protected: [None; 5],
        fallbacks: [None; 4],
        required_gates: vec![],
    }
}

fn add(
    ratchet: &mut Ratchet,
    version: u64,
    revision: u64,
    values: &[u16],
    policy: &Policy,
    provider: u8,
    at: i64,
) -> Result<tixology_workflow::ratchet::Receipt, Error> {
    let mut artifact = pin(21);
    artifact[..8].copy_from_slice(&revision.to_be_bytes());
    let work = WorkPin {
        ticket: "task".into(),
        revision,
        policy: policy.digest,
        workflow: pin(20),
        artifact,
        head: pin(22),
    };
    let snapshot = Snapshot {
        artifact: work.artifact,
        head: work.head,
        base: pin(23),
        scope: pin(1),
        rubric: pin(24),
        provider: pin(provider),
        measurement_plan: pin(26),
    };
    let candidate = Sample {
        expected: snapshot,
        observed: snapshot,
        reviews: values
            .iter()
            .enumerate()
            .map(|(i, value)| Review {
                principal: pin(30 + i as u8),
                signer: pin(40 + i as u8),
                evidence: pin(70 + i as u8),
                independent: true,
                verdict: ReviewVerdict::Approve(*value),
            })
            .collect(),
        measurements: [None; 4],
        fallbacks: [None; 4],
    };
    let gates = [GateId::Artifact, GateId::Grants, GateId::Participation].map(|id| EvidenceGate {
        id,
        state: GateState::Passed,
        evidence: Some(pin(31)),
    });
    let decision_digest = evaluate(policy, None, &candidate, Comparison::Conclusive, &gates)
        .decision_digest
        .unwrap();
    ratchet.record(
        version,
        policy.digest,
        at,
        1000,
        Some(&ReviewedQuality {
            work: &work,
            decision_digest,
            policy,
            baseline: None,
            candidate: &candidate,
            comparison: Comparison::Conclusive,
            gates: &gates,
        }),
    )
}

fn ratchet(window: usize) -> Ratchet {
    Ratchet::new(Config {
        scope: pin(1),
        approved_minimum: 520,
        target: 800,
        window,
    })
    .unwrap()
}

#[test]
fn partial_window_replay_and_documented_sequence() {
    let run = || {
        let policy = policy(7);
        let mut state = ratchet(5);
        let mut receipts = Vec::new();
        for (i, score) in [540, 560, 900, 550, 570].into_iter().enumerate() {
            let v = i as u64;
            receipts.push(add(&mut state, v, v + 1, &[score], &policy, 25, v as i64).unwrap());
            assert_eq!(state.floor(), if i < 4 { 520 } else { 540 });
        }
        assert_eq!(
            add(&mut state, 0, 1, &[540], &policy, 25, 0).unwrap(),
            receipts[0]
        );
        assert_eq!(state.version(), 5);
        assert_eq!(
            receipts[4]
                .window
                .iter()
                .map(|revision| revision.number)
                .collect::<Vec<_>>(),
            [1, 2, 3, 4, 5]
        );
        receipts
    };
    assert_eq!(run(), run());
}

#[test]
fn drift_conflict_missing_and_rounding_down_an_exact_fraction() {
    let mut state = ratchet(2);
    let first_policy = policy(7);
    let next_policy = policy(8);
    assert_eq!(
        state.record(0, first_policy.digest, 0, 1000, None),
        Err(Error::Quality)
    );
    let first = add(&mut state, 0, 1, &[700], &first_policy, 25, 1).unwrap();
    assert_eq!(
        add(&mut state, 1, 1, &[701], &first_policy, 25, 1),
        Err(Error::RevisionConflict)
    );
    assert_eq!(
        add(&mut state, 0, 2, &[800], &first_policy, 25, 2),
        Err(Error::RevisionConflict)
    );
    add(&mut state, 1, 2, &[560, 561], &first_policy, 25, 2).unwrap();
    assert_eq!(state.floor(), 560);
    let provider_reset = add(&mut state, 2, 3, &[900], &first_policy, 27, 3).unwrap();
    assert_eq!(provider_reset.window.len(), 1);
    assert_eq!(state.floor(), 560);
    let policy_reset = add(&mut state, 3, 4, &[900], &next_policy, 27, 4).unwrap();
    assert_eq!(policy_reset.window.len(), 1);
    assert_eq!(state.floor(), 560);
    assert_eq!(
        add(&mut state, 0, 1, &[700], &first_policy, 25, 1).unwrap(),
        first
    );
    add(&mut state, 4, 5, &[900], &next_policy, 27, 5).unwrap();
    assert_eq!(state.floor(), 800);
    assert_eq!(state.version(), 5);
}

#[test]
fn same_scope_cannot_record_two_updates_at_one_version() {
    let state = std::sync::Mutex::new(ratchet(2));
    let policy = policy(7);
    let barrier = std::sync::Barrier::new(2);
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        (1..=2)
            .map(|revision| {
                scope.spawn({
                    let (state, policy, barrier) = (&state, &policy, &barrier);
                    move || {
                        barrier.wait();
                        add(
                            &mut state.lock().unwrap(),
                            0,
                            revision,
                            &[900],
                            policy,
                            25,
                            1,
                        )
                        .is_ok()
                    }
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|job| job.join().unwrap())
            .collect()
    });
    assert_eq!(
        outcomes.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([false, true])
    );
    assert_eq!(state.into_inner().unwrap().version(), 1);
}

#[test]
fn restart_checks_order_scope_and_the_authenticated_receipt() {
    use tixology_workflow::ratchet::ReplayEntry;
    let config = Config {
        scope: pin(1),
        approved_minimum: 520,
        target: 800,
        window: 2,
    };
    let policy = policy(7);
    let work = WorkPin {
        ticket: "accepted".into(),
        revision: 1,
        policy: policy.digest,
        workflow: pin(20),
        artifact: pin(21),
        head: pin(22),
    };
    let snapshot = Snapshot {
        artifact: work.artifact,
        head: work.head,
        base: pin(23),
        scope: config.scope,
        rubric: pin(24),
        provider: pin(25),
        measurement_plan: pin(26),
    };
    let candidate = Sample {
        expected: snapshot,
        observed: snapshot,
        reviews: vec![Review {
            principal: pin(30),
            signer: pin(40),
            evidence: pin(70),
            independent: true,
            verdict: ReviewVerdict::Approve(700),
        }],
        measurements: [None; 4],
        fallbacks: [None; 4],
    };
    let gates = [GateId::Artifact, GateId::Grants, GateId::Participation].map(|id| EvidenceGate {
        id,
        state: GateState::Passed,
        evidence: Some(pin(31)),
    });
    let decision_digest = evaluate(&policy, None, &candidate, Comparison::Conclusive, &gates)
        .decision_digest
        .unwrap();
    let reviewed = ReviewedQuality {
        work: &work,
        decision_digest,
        policy: &policy,
        baseline: None,
        candidate: &candidate,
        comparison: Comparison::Conclusive,
        gates: &gates,
    };
    let mut before = Ratchet::new(config).unwrap();
    let receipt = before
        .record(0, policy.digest, 10, 30, Some(&reviewed))
        .unwrap();
    let entry = |received| ReplayEntry {
        active_policy: policy.digest,
        accepted_at: 10,
        reviewed: &reviewed,
        receipt: received,
    };
    let checkpoint = before.checkpoint();
    let mut after = Ratchet::replay(config, 30, checkpoint, [entry(&receipt)]).unwrap();
    assert_eq!(after.version(), 1);
    assert_eq!(
        after
            .record(0, policy.digest, 10, 30, Some(&reviewed))
            .unwrap(),
        receipt
    );
    let relabeled_work = WorkPin {
        revision: 2,
        ..work.clone()
    };
    let relabeled = ReviewedQuality {
        work: &relabeled_work,
        ..reviewed
    };
    assert_eq!(
        after.record(1, policy.digest, 20, 30, Some(&relabeled)),
        Err(Error::RevisionConflict)
    );
    assert_eq!(
        add(&mut before, 1, 2, &[700], &policy, 25, 20),
        add(&mut after, 1, 2, &[700], &policy, 25, 20)
    );
    assert_eq!(after.floor(), 700);
    let mut tampered = receipt.clone();
    tampered.new_floor = 699;
    assert!(Ratchet::replay(config, 30, checkpoint, [entry(&tampered)]).is_err());
    assert!(Ratchet::replay(config, 30, checkpoint, [entry(&receipt), entry(&receipt)]).is_err());
    assert!(Ratchet::replay(config, 30, checkpoint, []).is_err());
    assert!(Ratchet::replay(config, 30, before.checkpoint(), [entry(&receipt)]).is_err());
    let other_scope = Config {
        scope: pin(27),
        ..config
    };
    assert!(Ratchet::replay(other_scope, 30, checkpoint, [entry(&receipt)]).is_err());
}

#[test]
fn bounded_log_fails_closed_at_capacity_and_returns_existing_receipt() {
    use std::time::Instant;
    use tixology_workflow::ratchet::{MAX_REVISIONS, MAX_WINDOW};
    let policy = policy(7);
    let mut state = ratchet(MAX_WINDOW);
    let now = Instant::now();
    for index in 0..MAX_REVISIONS {
        let version = index as u64;
        add(&mut state, version, version + 1, &[900], &policy, 25, 10).unwrap();
    }
    let capacity = MAX_REVISIONS as u64;
    assert_eq!(state.version(), capacity);
    assert_eq!(state.floor(), 800);
    assert_eq!(
        add(&mut state, capacity, capacity + 1, &[900], &policy, 25, 10),
        Err(Error::Limit)
    );
    assert_eq!(
        add(&mut state, 0, 1, &[900], &policy, 25, 10)
            .unwrap()
            .version,
        1
    );
    eprintln!(
        "{MAX_REVISIONS} verified observations, window {MAX_WINDOW}, {:?}",
        now.elapsed()
    );
}
