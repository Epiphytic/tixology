use std::os::unix::fs::PermissionsExt;
use tixology_agent_provider::*;

#[test]
fn warm_slots_rank_and_recheck_without_overbooking() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let policy = Policy {
        project: "project".into(),
        operator: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
        generation: 1,
        providers: [(
            "local".into(),
            Provider {
                kind: Kind::Static,
                definition: [9; 32],
                features: Default::default(),
                capabilities: Default::default(),
                max_concurrency: 4,
                max_cost: 0,
                unit_cost: 0,
            },
        )]
        .into(),
        statics: vec![],
    };
    let path = dir.path().canonicalize().unwrap().join("state");
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let limits = PlacementLimits {
        min_warm: 1,
        max_warm: 2,
        max_tasks: 2,
        max_age_ms: 1000,
        max_idle_ms: 100,
    };
    ledger.configure_placement(limits, 10).unwrap();
    let compatibility = EnvironmentCompatibility {
        project: "project".into(),
        trust_domain: "trusted".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "arm64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let resources = PlacementResources {
        cpu_millis: 500,
        memory_mib: 512,
        disk_mib: 1024,
    };
    let profile = PlacementProfile {
        host: "host".into(),
        mode: EnvironmentUse::Worktree,
        resources,
        cost: 0,
        ready_ms: 1,
        cache_hit: true,
        expires_at_ms: 500,
    };
    let warm = ledger
        .register_environment(EnvironmentSpec {
            id: "warm".into(),
            compatibility: compatibility.clone(),
            slots: 2,
        })
        .unwrap();
    ledger
        .enroll_placement_environment(&warm.id, warm.generation, profile, 11)
        .unwrap();
    let mut request = PlacementRequest {
        compatibility: compatibility.clone(),
        mode: EnvironmentUse::Worktree,
        resources,
        assignment: "first".into(),
        assignment_generation: [5; 32],
        queued_at_ms: 1,
    };
    let offer = |kind, cost| PlacementOffer {
        host: "other".into(),
        kind,
        compatibility: compatibility.clone(),
        resources,
        mode: EnvironmentUse::Worktree,
        cost,
        ready_ms: 1,
        cache_hit: false,
    };
    let offers = [
        offer(ProvisionKind::ColdVm, 0),
        offer(ProvisionKind::PreparedVm, 1),
        offer(ProvisionKind::NewContainer, 2),
    ];
    let first = ledger
        .plan_placement(&request, &offers, 12)
        .unwrap()
        .choice
        .unwrap();
    assert!(matches!(
        first,
        PlacementChoice::Warm {
            reason: PlacementReason::WarmIdle,
            slot: 0,
            ..
        }
    ));
    let lease = ledger.reserve_placement(&request, &first, 12).unwrap();
    assert_eq!(
        ledger.reserve_placement(&request, &first, 12).unwrap(),
        lease
    );
    request.assignment = "second".into();
    request.assignment_generation = [6; 32];
    assert!(ledger.reserve_placement(&request, &first, 13).is_err());
    let second = ledger
        .plan_placement(&request, &offers, 13)
        .unwrap()
        .choice
        .unwrap();
    assert!(matches!(
        second,
        PlacementChoice::Warm {
            reason: PlacementReason::ParallelSlot,
            slot: 1,
            ..
        }
    ));
    let second = ledger.reserve_placement(&request, &second, 13).unwrap();
    let fallback = ledger
        .plan_placement(&request, &offers, 14)
        .unwrap()
        .choice
        .unwrap();
    assert!(matches!(
        fallback,
        PlacementChoice::Provision {
            offer: PlacementOffer {
                kind: ProvisionKind::NewContainer,
                ..
            }
        }
    ));
    assert!(ledger.release_environment(&second).unwrap());
    assert!(ledger.release_environment(&lease).unwrap());
    let recycle = ledger.reconcile_placement(15).unwrap();
    assert_eq!(recycle[0].reason, RecycleReason::TaskLimit);
    assert!(recycle[0].drained);
    assert!(
        ledger
            .finish_placement_retirement(&warm.id, warm.generation, 16, || false)
            .is_err()
    );
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    assert_eq!(ledger.placement_status(17).unwrap().draining, 1);
    ledger
        .finish_placement_retirement(&warm.id, warm.generation, 18, || true)
        .unwrap();
    assert!(ledger.environment(&warm.id).unwrap().is_none());
}
