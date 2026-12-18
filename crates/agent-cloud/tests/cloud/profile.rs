use super::*;

#[test]
#[ignore = "measures representative create loss and bounded inventory reconciliation"]
fn profile_64_cloud_reconciliations() {
    let (directory, _) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let start = Instant::now();
    for index in 0..64 {
        let path = directory.path().join(format!("controller-{index}.sqlite"));
        let mut ledger = Ledger::create(&path, &policy).unwrap();
        let make = |nonce, action| signed(&policy, "work", nonce, action, NOW);
        ledger
            .reserve(&make("reserve", Action::Reserve(demand("work", 1))), NOW)
            .unwrap();
        let mut cloud = Cloud::new(
            definition.clone(),
            Sim {
                lose_reply: true,
                ..Sim::default()
            },
        )
        .unwrap();
        assert!(
            ledger
                .provision(&make("create", Action::Create), NOW, &mut cloud)
                .is_err()
        );
        drop(ledger);
        let mut ledger = Ledger::open(&path, &policy).unwrap();
        assert_eq!(
            ledger
                .reconcile(&make("inventory", Action::Reconcile), NOW, &mut cloud)
                .unwrap()
                .phase,
            Phase::Created
        );
        assert_eq!(cloud.into_api().creates.len(), 1);
    }
    eprintln!(
        "64 signed reserves, lost creates, ledger reopens and reconciliations: {:?}",
        start.elapsed()
    );
}
