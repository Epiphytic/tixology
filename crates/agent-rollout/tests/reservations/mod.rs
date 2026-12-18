use super::*;

#[test]
fn rejected_exact_selection_does_not_block_following_reservations() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    let request = SelectionRequest::Exact {
        engine: Engine::Codex,
        target: [99; 32],
        codex: Some(CodexPin {
            commit: format!("{:040x}", 1),
            manifest_sha256: format!("{:064x}", 1),
        }),
    };
    assert_eq!(
        rollout.stage(request, Policy::Immediate, &mut trusted),
        Err(Error::Trust)
    );
    assert_eq!(rollout.release_candidates().unwrap().len(), 1);
    rollout
        .stage(default_selection(), Policy::Immediate, &mut trusted)
        .unwrap();
}

#[test]
fn refused_reference_is_exactly_releasable_but_a_duplicate_cannot_be_released() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    let first = rollout
        .stage(default_selection(), Policy::Immediate, &mut trusted)
        .unwrap();
    rollout.begin(first, safe(), &mut trusted, 1000).unwrap();

    trusted.response = Some(trusted.selection(first));
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::Trust)
    );
    drop(rollout);
    let mut rollout = Rollout::open(&fixture.db, &fixture.scope).unwrap();
    let status = rollout.status().unwrap();
    assert_eq!(status.attempts.len(), 2);
    let uncertain = &status.attempts[1];
    assert_eq!(uncertain.phase, Phase::ReservationUncertain);
    assert!(uncertain.retained_reservation().is_none());
    assert!(rollout.release_candidates().unwrap().is_empty());
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::State)
    );
    let mut proof = Evidence::default();
    assert_eq!(
        rollout.settle_unresolved_reservation(uncertain.id, &mut proof),
        Err(Error::Trust)
    );
    proof.absent = true;
    rollout
        .settle_unresolved_reservation(uncertain.id, &mut proof)
        .unwrap();
    assert!(rollout.release_candidates().unwrap().is_empty());
    trusted.response = None;
    trusted.reject_verification = true;
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::Trust)
    );
    drop(rollout);

    let mut rollout = Rollout::open(&fixture.db, &fixture.scope).unwrap();
    let refused = rollout.release_candidates().unwrap().pop().unwrap();
    assert_eq!(refused.phase, Phase::Rejected);
    assert_eq!(
        refused.retained_reservation(),
        Some(&trusted.selection(3).reservation)
    );
    assert_ne!(refused.id, first);
    let mut proof = Evidence {
        release: true,
        ..Evidence::default()
    };
    rollout.ack_released(refused.id, &mut proof).unwrap();
    assert!(rollout.release_candidates().unwrap().is_empty());
}

#[test]
fn malformed_reservation_demands_trusted_no_reference_evidence() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    let mut malformed = trusted.selection(1);
    malformed.reservation = Reservation::Local {
        reference: "bad reference".into(),
    };
    trusted.response = Some(malformed);
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::Trust)
    );
    assert_eq!(
        rollout.status().unwrap().attempts[0].phase,
        Phase::ReservationUncertain
    );
    assert_eq!(
        rollout.resume_reservation(1, &mut trusted),
        Err(Error::State)
    );
    assert_eq!(trusted.calls, [1]);
    assert!(rollout.release_candidates().unwrap().is_empty());
    let mut proof = Evidence::default();
    assert_eq!(
        rollout.settle_unresolved_reservation(1, &mut proof),
        Err(Error::Trust)
    );
    proof.absent = true;
    rollout
        .settle_unresolved_reservation(1, &mut proof)
        .unwrap();
    trusted.response = None;
    assert_eq!(
        rollout
            .stage(default_selection(), Policy::Immediate, &mut trusted)
            .unwrap(),
        2
    );
}
