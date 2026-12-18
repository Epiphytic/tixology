use super::*;

#[test]
#[ignore = "profiles signed saved-plan application and lost-reply reconciliation"]
fn profile_64_reviewed_plans() {
    let start = Instant::now();
    for _ in 0..64 {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        let mut backend = Sim::new(&fixture.definition);
        backend.lose_reply = true;
        let before = backend.state.clone();
        let allocation = reserve(&fixture, &mut ledger, "first");
        let mut adapter = Terraform::open(fixture.definition.clone(), backend).unwrap();
        adapter
            .approve(fixture.review(&before, &allocation.fence, Verb::Create))
            .unwrap();
        assert!(
            ledger
                .provision(
                    &fixture.auth("first", "lost", Action::Create),
                    NOW,
                    &mut adapter
                )
                .is_err()
        );
        drop(ledger);
        let mut ledger = Ledger::open(&fixture.db, &fixture.policy).unwrap();
        assert_eq!(
            ledger
                .reconcile(
                    &fixture.auth("first", "reconcile", Action::Reconcile),
                    NOW,
                    &mut adapter
                )
                .unwrap()
                .phase,
            Phase::Created
        );
        assert_eq!(adapter.into_backend().applies, 1);
    }
    eprintln!(
        "64 signed reviews, applies, lost replies and ledger reopens: {:?}",
        start.elapsed()
    );
}
