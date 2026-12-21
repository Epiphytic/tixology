use std::os::unix::fs::PermissionsExt;
use tixology_agent_provider::*;

fn fixture() -> (
    tempfile::TempDir,
    Policy,
    Ledger,
    EnvironmentCompatibility,
    PlacementResources,
) {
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
    let ledger = Ledger::create(&path, &policy).unwrap();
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
    (dir, policy, ledger, compatibility, resources)
}

#[test]
fn warm_slots_rank_and_recheck_without_overbooking() {
    let (dir, policy, mut ledger, compatibility, resources) = fixture();
    let path = dir.path().canonicalize().unwrap().join("state");
    let limits = PlacementLimits {
        min_warm: 1,
        max_warm: 2,
        max_tasks: 2,
        max_age_ms: 1000,
        max_idle_ms: 100,
    };
    ledger.configure_placement(limits, 10).unwrap();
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

#[test]
fn filters_before_scoring_and_drains_without_reusing_live_slots() {
    let (_dir, _policy, mut ledger, compatibility, resources) = fixture();
    let limits = PlacementLimits {
        min_warm: 1,
        max_warm: 2,
        max_tasks: 10,
        max_age_ms: 1000,
        max_idle_ms: 50,
    };
    ledger.configure_placement(limits, 1).unwrap();
    let make = |id: &str, slots| EnvironmentSpec {
        id: id.into(),
        slots,
        compatibility: compatibility.clone(),
    };
    let env_a = ledger.register_environment(make("a", 1)).unwrap();
    let env_b = ledger.register_environment(make("b", 1)).unwrap();
    let extra = ledger.register_environment(make("extra", 1)).unwrap();
    let profile = |host: &str, mode, cost, expires_at_ms| PlacementProfile {
        host: host.into(),
        mode,
        cost,
        expires_at_ms,
        resources,
        ready_ms: 1,
        cache_hit: true,
    };
    ledger
        .enroll_placement_environment(
            &env_a.id,
            env_a.generation,
            profile("a-host", EnvironmentUse::Process, 0, 100),
            2,
        )
        .unwrap();
    ledger
        .enroll_placement_environment(
            &env_b.id,
            env_b.generation,
            profile("b-host", EnvironmentUse::Process, 5, 200),
            2,
        )
        .unwrap();
    assert!(matches!(
        ledger.enroll_placement_environment(
            &extra.id,
            extra.generation,
            profile("a-host", EnvironmentUse::Process, 0, 100),
            2
        ),
        Err(Error::Capacity)
    ));
    let mut request = PlacementRequest {
        compatibility: compatibility.clone(),
        mode: EnvironmentUse::Process,
        resources,
        assignment: "task".into(),
        assignment_generation: [9; 32],
        queued_at_ms: 1,
    };
    assert!(
        matches!(ledger.plan_placement(&request,&[],3).unwrap().choice,
        Some(PlacementChoice::Warm {environment,..}) if environment == "a")
    );
    assert!(
        ledger
            .plan_placement_on_host(&request, &[], 3, "wrong-host")
            .unwrap()
            .choice
            .is_none()
    );
    let selected = ledger
        .plan_placement_on_host(&request, &[], 3, "b-host")
        .unwrap()
        .choice
        .unwrap();
    let lease = ledger.reserve_placement(&request, &selected, 3).unwrap();
    assert_eq!(lease.environment, "b");
    let exclusive = ledger.placement_status(4).unwrap();
    assert_eq!(exclusive.busy_slots, 1);
    assert_eq!(exclusive.free_slots, 1); // Only the other guest is free.

    request.assignment = "next".into();
    request.assignment_generation = [11; 32];
    assert!(
        ledger
            .plan_placement_on_host(&request, &[], 4, "b-host")
            .unwrap()
            .choice
            .is_none()
    );
    assert_eq!(
        ledger
            .placement_status(4)
            .unwrap()
            .last
            .unwrap()
            .queue_delay_ms,
        2
    );
    assert_eq!(ledger.placement_status(4).unwrap().cache_hits, 1);
    for drift in 0..5 {
        request.compatibility = compatibility.clone();
        match drift {
            0 => request.compatibility.image = [9; 32],
            1 => request.compatibility.dependencies = [9; 32],
            2 => request.compatibility.policy = [9; 32],
            3 => request.compatibility.engine = "opencode".into(),
            _ => request.compatibility.trust_domain = "other".into(),
        }
        assert!(
            ledger
                .plan_placement(&request, &[], 4)
                .unwrap()
                .choice
                .is_none()
        );
    }
    request.compatibility = compatibility.clone();
    request.resources.cpu_millis += 1;
    assert!(
        ledger
            .plan_placement(&request, &[], 4)
            .unwrap()
            .choice
            .is_none()
    );
    request.resources = resources;
    request.mode = EnvironmentUse::Vm;
    assert!(
        ledger
            .plan_placement(&request, &[], 4)
            .unwrap()
            .choice
            .is_none()
    );
    request.mode = EnvironmentUse::Process;
    let mut drift = compatibility.clone();
    drift.image = [8; 32];
    assert!(
        ledger
            .drain_incompatible_placement("a", env_a.generation, &drift, 5)
            .unwrap()
    );
    assert!(
        ledger
            .plan_placement(&request, &[], 5)
            .unwrap()
            .choice
            .is_none()
    );
    assert!(ledger.retire_environment("a", env_a.generation).is_err());
    ledger
        .configure_placement(
            PlacementLimits {
                min_warm: 0,
                max_warm: 0,
                ..limits
            },
            6,
        )
        .unwrap();
    assert_eq!(
        ledger.plan_placement(&request, &[], 6).unwrap().reason,
        PlacementReason::Disabled
    );
    let drains = ledger.reconcile_placement(6).unwrap();
    assert!(
        drains
            .iter()
            .any(|row| row.reason == RecycleReason::Scale && !row.drained)
    );
    assert!(
        ledger
            .finish_placement_retirement("b", env_b.generation, 6, || panic!("live"))
            .is_err()
    );
    assert!(ledger.release_environment(&lease).unwrap());
    ledger
        .finish_placement_retirement("b", env_b.generation, 7, || true)
        .unwrap();
    assert!(ledger.placement_status(5).is_err());
    ledger
        .finish_placement_retirement("a", env_a.generation, 7, || true)
        .unwrap();
    ledger
        .finish_placement_retirement("a", env_a.generation, 7, || panic!("retirement replay"))
        .unwrap();
    let empty = ledger.placement_status(7).unwrap();
    assert_eq!((empty.warm, empty.free_slots, empty.draining), (0, 0, 0));
    ledger.configure_placement(limits, 8).unwrap();
    assert!(ledger.register_environment(make("a", 1)).is_err());
    let replacement = ledger.register_environment(make("replacement", 1)).unwrap();
    ledger
        .enroll_placement_environment(
            &replacement.id,
            replacement.generation,
            profile("a-host", EnvironmentUse::Process, 0, 100),
            9,
        )
        .unwrap();
    assert_eq!(ledger.placement_status(9).unwrap().warm, 1);
}

#[test]
fn minimum_preserves_an_idle_guest_but_hard_expiry_wins() {
    let (_dir, _policy, mut ledger, compatibility, resources) = fixture();
    ledger
        .configure_placement(
            PlacementLimits {
                min_warm: 1,
                max_warm: 3,
                max_tasks: 9,
                max_age_ms: 1000,
                max_idle_ms: 10,
            },
            1,
        )
        .unwrap();
    for (id, expiry) in [("short", 10), ("old", 200), ("keep", 100)] {
        let env = ledger
            .register_environment(EnvironmentSpec {
                id: id.into(),
                compatibility: compatibility.clone(),
                slots: 1,
            })
            .unwrap();
        ledger
            .enroll_placement_environment(
                id,
                env.generation,
                PlacementProfile {
                    host: id.into(),
                    mode: EnvironmentUse::Worktree,
                    resources,
                    cost: 0,
                    ready_ms: 0,
                    cache_hit: false,
                    expires_at_ms: expiry,
                },
                2,
            )
            .unwrap();
    }
    let drains = ledger.reconcile_placement(15).unwrap();
    assert_eq!(drains.len(), 2);
    assert!(
        drains
            .iter()
            .any(|row| row.reason == RecycleReason::Expired)
    );
    assert!(
        drains
            .iter()
            .any(|row| row.reason == RecycleReason::IdleLimit)
    );
    assert_eq!(ledger.placement_status(15).unwrap().warm, 1);
    assert_eq!(ledger.placement_status(200).unwrap().below_min, 1);
}

#[test]
fn concurrent_plans_cannot_claim_the_same_process_slot() {
    let (dir, policy, mut ledger, compatibility, resources) = fixture();
    ledger
        .configure_placement(
            PlacementLimits {
                min_warm: 0,
                max_warm: 1,
                max_tasks: 10,
                max_age_ms: 100,
                max_idle_ms: 100,
            },
            1,
        )
        .unwrap();
    let env = ledger
        .register_environment(EnvironmentSpec {
            id: "process".into(),
            compatibility: compatibility.clone(),
            slots: 1,
        })
        .unwrap();
    ledger
        .enroll_placement_environment(
            &env.id,
            env.generation,
            PlacementProfile {
                host: "host".into(),
                mode: EnvironmentUse::Process,
                resources,
                cost: 0,
                ready_ms: 0,
                cache_hit: false,
                expires_at_ms: 100,
            },
            2,
        )
        .unwrap();
    let a = PlacementRequest {
        compatibility,
        mode: EnvironmentUse::Process,
        resources,
        assignment: "a".into(),
        assignment_generation: [5; 32],
        queued_at_ms: 1,
    };
    let b = PlacementRequest {
        assignment: "b".into(),
        assignment_generation: [6; 32],
        ..a.clone()
    };
    let choice = ledger.plan_placement(&a, &[], 3).unwrap().choice.unwrap();
    let barrier = std::sync::Barrier::new(2);
    let path = dir.path().canonicalize().unwrap().join("state");
    let reserve = |request: &PlacementRequest| {
        let mut controller = Ledger::open(&path, &policy).unwrap();
        barrier.wait();
        controller.reserve_placement(request, &choice, 3)
    };
    let result = std::thread::scope(|threads| {
        let first = threads.spawn(|| reserve(&a));
        let second = threads.spawn(|| reserve(&b));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(result.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    let status = ledger.placement_status(3).unwrap();
    assert_eq!((status.busy_slots, status.free_slots), (1, 0));
}

#[test]
fn configured_placement_is_fenced_against_older_registry_writers() {
    #[derive(serde::Deserialize)]
    struct LegacyRegistry {
        #[serde(rename = "environments")]
        _environments: serde_json::Value,
        #[serde(rename = "environment_receipts")]
        _environment_receipts: serde_json::Value,
    }
    let (dir, policy, mut ledger, compatibility, _) = fixture();
    let path = dir.path().canonicalize().unwrap().join("state");
    ledger
        .register_environment(EnvironmentSpec {
            id: "legacy".into(),
            compatibility,
            slots: 1,
        })
        .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    let stored = || {
        db.query_row("SELECT body FROM environments", [], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .unwrap()
    };
    assert!(serde_json::from_slice::<LegacyRegistry>(&stored()).is_ok());
    assert!(
        serde_json::from_slice::<serde_json::Value>(&stored())
            .unwrap()
            .get("placement")
            .is_none()
    );
    ledger
        .configure_placement(
            PlacementLimits {
                min_warm: 0,
                max_warm: 1,
                max_tasks: 2,
                max_age_ms: 100,
                max_idle_ms: 100,
            },
            1,
        )
        .unwrap();
    assert!(serde_json::from_slice::<LegacyRegistry>(&stored()).is_err());
    drop(ledger);
    assert!(
        Ledger::open(&path, &policy)
            .unwrap()
            .placement_status(1)
            .is_ok()
    );
    let mut reopened = Ledger::open(&path, &policy).unwrap();
    let versioned_before_scale: serde_json::Value = serde_json::from_slice(&stored()).unwrap();
    reopened
        .configure_placement(
            PlacementLimits {
                min_warm: 0,
                max_warm: 0,
                max_tasks: 2,
                max_age_ms: 100,
                max_idle_ms: 100,
            },
            2,
        )
        .unwrap();
    drop(reopened);
    let bytes = stored();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body["registry_version"],
        versioned_before_scale["registry_version"]
    );
    assert!(body["registry_version"].is_number());
    assert!(serde_json::from_slice::<LegacyRegistry>(&bytes).is_err());
    let reopened = Ledger::open(&path, &policy).unwrap();
    assert_eq!(reopened.placement_status(2).unwrap().warm, 0);
    assert!(serde_json::from_slice::<LegacyRegistry>(&stored()).is_err());
    drop(reopened);
    let mut body: serde_json::Value = serde_json::from_slice(&stored()).unwrap();
    body["registry_version"] = serde_json::json!(255);
    db.execute(
        "UPDATE environments SET body=?1",
        [serde_json::to_vec(&body).unwrap()],
    )
    .unwrap();
    assert!(
        Ledger::open(&path, &policy)
            .unwrap()
            .placement_status(2)
            .is_err()
    );
}
