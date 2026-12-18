use super::*;

#[test]
fn a_drained_inventory_match_is_not_terminal_proof_after_preflight_timeout() {
    for action in [Action::Destroy, Action::Resize { units: 2 }] {
        let (_directory, path) = fixture();
        let def = definition();
        let policy = policy(&def);
        let make = |nonce, action| signed(&policy, "work", nonce, action, NOW);
        let mut ledger = Ledger::create(&path, &policy).unwrap();
        let mut cloud = Cloud::new(def.clone(), Sim::default()).unwrap();
        held_cloud(&mut ledger, &policy, &mut cloud);
        ledger
            .lifecycle(&make("drain", Action::Drain), NOW)
            .unwrap();
        let mut api = cloud.into_api();
        api.instance.as_mut().unwrap().drained = true;
        let mut cloud = Cloud::new(def.clone(), api).unwrap();
        ledger
            .reconcile(&make("drained", Action::Reconcile), NOW, &mut cloud)
            .unwrap();
        let mut api = cloud.into_api();
        api.preflight_unknown = true;
        let mut cloud = Cloud::new(def.clone(), api).unwrap();
        assert!(matches!(
            ledger.provision(&make("preflight", action), NOW, &mut cloud),
            Err(tixology_agent_provider::Error::Unknown)
        ));
        drop(ledger);
        let mut ledger = Ledger::open(&path, &policy).unwrap();
        let mut api = cloud.into_api();
        api.preflight_unknown = false;
        let pending_token = api.lookups.last().unwrap().operation.clone();
        let mut cloud = Cloud::new(def.clone(), api).unwrap();
        assert!(matches!(
            ledger.reconcile(
                &make("unchanged-inventory", Action::Reconcile),
                NOW,
                &mut cloud
            ),
            Err(tixology_agent_provider::Error::Unknown)
        ));
        assert!(matches!(
            ledger.allocation("work").unwrap().unwrap().phase,
            Phase::Resizing | Phase::Destroying
        ));
        let before = ledger.allocation("work").unwrap().unwrap();
        assert_eq!(
            before.units,
            if before.phase == Phase::Resizing {
                2
            } else {
                1
            }
        );
        let mut api = cloud.into_api();
        api.terminal_not_executed = Some(pending_token.clone());
        let exact = api.instance.clone().unwrap();
        for (nonce, instance) in [
            (
                "foreign-identity",
                Some(Instance {
                    identity: Identity {
                        id: "other-uid".into(),
                        ..exact.identity.clone()
                    },
                    ..exact.clone()
                }),
            ),
            (
                "wrong-size",
                Some(Instance {
                    placement: Placement {
                        units: 2,
                        machine: "medium".into(),
                        ..exact.placement.clone()
                    },
                    ..exact.clone()
                }),
            ),
            (
                "undrained",
                Some(Instance {
                    drained: false,
                    ..exact.clone()
                }),
            ),
            ("missing", None),
        ] {
            api.instance = instance;
            let mut cloud = Cloud::new(def.clone(), api).unwrap();
            assert!(matches!(
                ledger.reconcile(&make(nonce, Action::Reconcile), NOW, &mut cloud),
                Err(tixology_agent_provider::Error::Unknown)
            ));
            assert_eq!(ledger.allocation("work").unwrap().unwrap(), before);
            api = cloud.into_api();
        }
        api.instance = Some(exact);
        let mut cloud = Cloud::new(def, api).unwrap();
        let settled = ledger
            .reconcile(
                &make("terminal-not-executed", Action::Reconcile),
                NOW,
                &mut cloud,
            )
            .unwrap();
        assert_eq!(settled.phase, Phase::Drained);
        assert_eq!(settled.units, 1);
        let api = cloud.into_api();
        assert!(api.deletes.is_empty() && api.resizes.is_empty());
        assert_eq!(api.lookups.last().unwrap().operation, pending_token);
        assert_eq!(api.lookups.last().unwrap().mode, LookupMode::Current);
    }
}

#[test]
fn create_non_execution_requires_terminal_absence_and_never_resubmits() {
    let (_directory, path) = fixture();
    let def = definition();
    let policy = policy(&def);
    let make = |nonce, action| signed(&policy, "work", nonce, action, NOW);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut cloud = Cloud::new(
        def.clone(),
        Sim {
            preflight_create_unknown: true,
            ..Sim::default()
        },
    )
    .unwrap();
    cloud
        .reserve(
            &mut ledger,
            &make("reserve", Action::Reserve(demand("work", 1))),
            NOW,
        )
        .unwrap();
    assert!(matches!(
        ledger.provision(&make("create", Action::Create), NOW, &mut cloud),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    let mut api = cloud.into_api();
    api.terminal_not_executed = Some(api.creates[0].token.clone());
    let mut cloud = Cloud::new(def.clone(), api).unwrap();
    assert!(matches!(
        ledger.reconcile(
            &make("no-absence-proof", Action::Reconcile),
            NOW,
            &mut cloud
        ),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    assert_eq!(ledger.allocation("work").unwrap().unwrap().units, 1);
    let mut api = cloud.into_api();
    api.definitive_absence = true;
    let mut cloud = Cloud::new(def, api).unwrap();
    let row = ledger
        .reconcile(
            &make("fenced-absent-create", Action::Reconcile),
            NOW,
            &mut cloud,
        )
        .unwrap();
    assert_eq!(row.phase, Phase::Absent);
    assert_eq!(row.units, 0);
    assert_eq!(cloud.into_api().creates.len(), 1);
}

#[test]
fn cloud_reservation_rejects_capacity_that_has_no_approved_machine() {
    let (_directory, path) = fixture();
    let mut def = definition();
    def.machines.remove(&2);
    let policy = policy(&def);
    let authorization = signed(
        &policy,
        "work",
        "reserve",
        Action::Reserve(demand("work", 2)),
        NOW,
    );
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let cloud = Cloud::new(def, Sim::default()).unwrap();
    assert!(matches!(
        cloud.reserve(&mut ledger, &authorization, NOW),
        Err(tixology_agent_provider::Error::Invalid)
    ));
    assert!(ledger.allocation("work").unwrap().is_none());
}

#[test]
fn fenced_resize_or_delete_settles_only_after_authoritative_expiration() {
    for action in [Action::Destroy, Action::Resize { units: 2 }] {
        let (_directory, path) = fixture();
        let def = definition();
        let policy = policy(&def);
        let make = |nonce, action, now| signed(&policy, "work", nonce, action, now);
        let mut ledger = Ledger::create(&path, &policy).unwrap();
        let mut cloud = Cloud::new(def.clone(), Sim::default()).unwrap();
        held_cloud(&mut ledger, &policy, &mut cloud);
        ledger
            .lifecycle(&make("drain", Action::Drain, NOW), NOW)
            .unwrap();
        let mut api = cloud.into_api();
        api.instance.as_mut().unwrap().drained = true;
        let mut cloud = Cloud::new(def.clone(), api).unwrap();
        ledger
            .reconcile(&make("drained", Action::Reconcile, NOW), NOW, &mut cloud)
            .unwrap();
        let mut api = cloud.into_api();
        api.preflight_unknown = true;
        let mut cloud = Cloud::new(def.clone(), api).unwrap();
        assert!(matches!(
            ledger.provision(&make("pending", action, NOW), NOW, &mut cloud),
            Err(tixology_agent_provider::Error::Unknown)
        ));
        let mut api = cloud.into_api();
        let pending = api.lookups.last().unwrap().operation.clone();
        api.preflight_unknown = false;
        api.terminal_not_executed = Some(pending.clone());
        api.instance = None;
        let mut cloud = Cloud::new(def.clone(), api).unwrap();
        let expired = def.instance_expiry_ms;
        let held = ledger.allocation("work").unwrap().unwrap();
        assert!(matches!(
            ledger.reconcile(
                &make("inventory-miss", Action::Reconcile, expired),
                expired,
                &mut cloud
            ),
            Err(tixology_agent_provider::Error::Unknown)
        ));
        assert_eq!(ledger.allocation("work").unwrap().unwrap(), held);
        drop(ledger);
        let mut ledger = Ledger::open(&path, &policy).unwrap();
        let mut api = cloud.into_api();
        api.definitive_absence = true;
        let mut cloud = Cloud::new(def, api).unwrap();
        let gone = ledger
            .reconcile(
                &make("terminal-absence", Action::Reconcile, expired),
                expired,
                &mut cloud,
            )
            .unwrap();
        assert_eq!(gone.phase, Phase::Absent);
        assert_eq!(gone.units, 0);
        assert_eq!(gone.resource, held.resource);
        let api = cloud.into_api();
        assert!(api.deletes.is_empty() && api.resizes.is_empty());
        let latest = api.lookups.last().unwrap();
        assert_eq!(latest.operation, pending);
        assert_eq!(latest.mode, LookupMode::Current);
    }
}
