use std::os::unix::fs::PermissionsExt;
use tixology_agent_cloud::{Definition, budget::*};
use tixology_agent_provider::Fence;

fn policy() -> BudgetPolicy {
    BudgetPolicy {
        project: "dev".into(),
        owner: "simulator-worker".into(),
        definition: Definition {
            provider: "simulator".into(),
            account: "dev-simulator".into(),
            image: "reviewed-image".into(),
            region: "dev-region".into(),
            machines: [(1, "small".into())].into(),
            capabilities: ["egress-none".into()].into(),
            unit_cost: 4_000_000,
            max_instance_cost: 4_000_000,
            max_total_cost: 8_000_000,
            max_concurrency: 2,
            provision_until_ms: 170_000_000,
            instance_expiry_ms: 171_000_000,
            resize: false,
        },
        daily_infra_micros: 10_000_000,
        daily_model_micros: 20_000_000,
        max_model_per_launch_micros: 12_000_000,
        max_concurrent: 2,
        max_lifetime_ms: 30 * 60_000,
        idle_ms: 5 * 60_000,
    }
}
fn request(policy: &BudgetPolicy, token: &str, model: u64) -> BudgetRequest {
    BudgetRequest {
        token: token.into(),
        principal: policy.owner.clone(),
        units: 1,
        model_micros: model,
        owner: Fence {
            project: policy.project.clone(),
            provider: policy.definition.provider.clone(),
            generation: 1,
            shortage: token.into(),
            definition: policy.definition.digest().unwrap(),
            token: [1; 32],
            host_key: tixology_identity::public_key(&format!("{:064x}", 2)).unwrap(),
        },
    }
}
#[test]
fn admission_fences_daily_spend_concurrency_rollover_and_kill_switch() {
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db = root.path().canonicalize().unwrap().join("budget.db");
    let policy = policy();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut sim = Sim::for_policy(&policy);
    ledger
        .launch_simulated(
            &mut sim,
            &request(&policy, "a", 11_000_000),
            1,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    assert!(matches!(
        ledger.reserve(&request(&policy, "model", 10_000_000), 2),
        Err(BudgetError::Model)
    ));
    ledger
        .reserve(&request(&policy, "b", 8_000_000), 3)
        .unwrap();
    assert!(matches!(
        ledger.reserve(&request(&policy, "full", 1), 4),
        Err(BudgetError::Capacity)
    ));
    ledger
        .reserve(&request(&policy, "a", 11_000_000), 4)
        .unwrap();
    assert_eq!(ledger.status(4).unwrap().model_micros, 19_000_000);
    ledger.set_kill_switch(true, 5).unwrap();
    drop(ledger);
    let mut ledger = BudgetLedger::open(&db, &policy).unwrap();
    assert!(matches!(
        ledger.reserve(&request(&policy, "held", 1), 6),
        Err(BudgetError::Killed)
    ));
    assert_eq!(ledger.status(86_400_001).unwrap().infra_micros, 8_000_000);
    assert!(ledger.status(4).is_err());
    assert_eq!(
        ledger
            .sweep(&mut sim, 7, Instant::now() + Duration::from_secs(5))
            .unwrap()
            .closed,
        2
    );
    ledger
        .record_costs(
            "a",
            CostUpdate {
                infra_micros: Some(5_000_000),
                model_micros: None,
            },
            7,
        )
        .unwrap();
    assert_eq!(ledger.status(86_400_001).unwrap().infra_micros, 4_000_000);
    assert_eq!(ledger.status(86_400_001).unwrap().model_micros, 19_000_000);
}

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tixology_agent_cloud::{
    Change, CloudApi, Create, Evidence, Identity, Instance, Lookup, LookupKey, LookupMode,
    Placement, Snapshot,
};

#[derive(Default)]
struct Sim {
    policy_digest: [u8; 32],
    instances: BTreeMap<String, Instance>,
    deletes: usize,
    creates: usize,
    lose_reply: bool,
    lost_delete_reply: bool,
    deny: bool,
    on_create: Option<Box<dyn FnOnce()>>,
    on_delete: Option<Box<dyn FnOnce()>>,
}

impl Sim {
    fn for_policy(policy: &BudgetPolicy) -> Self {
        Self {
            policy_digest: policy.digest().unwrap(),
            ..Self::default()
        }
    }
}

impl SimulatorApi for Sim {
    fn simulator_policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }
}

impl CloudApi for Sim {
    fn create(&mut self, request: &Create, _deadline: Instant) -> Option<Snapshot> {
        self.creates += 1;
        if let Some(callback) = self.on_create.take() {
            callback();
        }
        let instance = Instance {
            identity: Identity {
                fence: request.owner.clone(),
                create_token: request.token.clone(),
                id: format!("native-{}", request.token),
            },
            placement: request.placement.clone(),
            drained: true,
        };
        self.instances
            .insert(request.token.clone(), instance.clone());
        if self.lose_reply {
            return None;
        }
        Some(Snapshot {
            lookup: Lookup {
                account: request.placement.account.clone(),
                region: request.placement.region.clone(),
                owner: request.owner.clone(),
                key: LookupKey::CreateToken(request.token.clone()),
                mode: LookupMode::Settle,
                operation: request.token.clone(),
            },
            evidence: Evidence::Applied(Box::new(instance)),
        })
    }

    fn lookup(&mut self, lookup: &Lookup, _deadline: Instant) -> Option<Snapshot> {
        if self.deny {
            return None;
        }
        let instance = match &lookup.key {
            LookupKey::CreateToken(token) => self.instances.get(token),
            LookupKey::Instance(id) => self
                .instances
                .values()
                .find(|instance| instance.identity.id == *id),
        };
        let evidence = match (lookup.mode, instance) {
            (LookupMode::Settle, Some(instance))
                if matches!(lookup.key, LookupKey::CreateToken(_)) =>
            {
                Evidence::Applied(Box::new(instance.clone()))
            }
            (_, Some(instance)) => Evidence::Instance(Box::new(instance.clone())),
            (LookupMode::Settle, None) if matches!(lookup.key, LookupKey::CreateToken(_)) => {
                Evidence::NotExecuted
            }
            (_, None) => Evidence::Absent,
        };
        Some(Snapshot {
            lookup: lookup.clone(),
            evidence,
        })
    }

    fn resize(&mut self, _: &Change, _: &Placement, _: Instant) -> Option<Snapshot> {
        panic!("resize disabled")
    }

    fn delete(&mut self, change: &Change, _: Instant) -> Option<Snapshot> {
        let expected = &change.expected;
        let token = &expected.identity.create_token;
        assert_eq!(self.instances.get(token), Some(expected));
        self.instances.remove(token);
        self.deletes += 1;
        if let Some(callback) = self.on_delete.take() {
            callback();
        }
        if self.lost_delete_reply {
            return None;
        }
        Some(Snapshot {
            lookup: Lookup {
                account: expected.placement.account.clone(),
                region: expected.placement.region.clone(),
                owner: expected.identity.fence.clone(),
                key: LookupKey::Instance(expected.identity.id.clone()),
                mode: LookupMode::Settle,
                operation: change.token.clone(),
            },
            evidence: Evidence::Absent,
        })
    }
}

fn test_db() -> (tempfile::TempDir, std::path::PathBuf) {
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db = root.path().canonicalize().unwrap().join("budget.db");
    (root, db)
}

#[test]
fn independent_sweep_recovers_lost_replies_and_never_deletes_foreign_identity() {
    let (_root, db) = test_db();
    let policy = policy();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut sim = Sim {
        lose_reply: true,
        ..Sim::for_policy(&policy)
    };
    let deadline = || Instant::now() + Duration::from_secs(5);
    let a = request(&policy, "a", 8_000_000);
    let b = request(&policy, "b", 8_000_000);
    assert!(
        ledger
            .launch_simulated(&mut sim, &a, 1, deadline())
            .unwrap()
            .is_none()
    );
    assert!(
        ledger
            .launch_simulated(&mut sim, &a, 2, deadline())
            .unwrap()
            .is_some()
    );
    assert_eq!(sim.creates, 1);
    ledger
        .launch_simulated(&mut sim, &b, 3, deadline())
        .unwrap();
    assert_eq!(sim.instances["a"].placement.expires_at_ms, 1 + 30 * 60_000);
    ledger.touch("b", 300_000).unwrap();
    let exact = sim.instances["a"].clone();
    sim.instances
        .get_mut("a")
        .unwrap()
        .identity
        .fence
        .generation += 1;
    drop(ledger);
    let mut monitor = BudgetLedger::open(&db, &policy).unwrap();
    let after_idle = 300_001;
    assert_eq!(
        monitor
            .sweep(&mut sim, after_idle, deadline())
            .unwrap()
            .held,
        1
    );
    assert_eq!(sim.deletes, 0);
    sim.instances.insert("a".into(), exact);
    sim.deny = true;
    assert_eq!(
        monitor
            .sweep(&mut sim, after_idle + 1, deadline())
            .unwrap()
            .held,
        1
    );
    sim.deny = false;
    sim.lost_delete_reply = true;
    assert_eq!(
        monitor
            .sweep(&mut sim, after_idle + 2, deadline())
            .unwrap()
            .held,
        1
    );
    assert_eq!(sim.deletes, 1);
    assert_eq!(monitor.status(after_idle + 2).unwrap().active, 2);
    drop(monitor);
    let mut monitor = BudgetLedger::open(&db, &policy).unwrap();
    assert_eq!(
        monitor
            .sweep(&mut sim, after_idle + 3, deadline())
            .unwrap()
            .closed,
        1
    );
    assert_eq!(sim.deletes, 1);
    let third = request(&policy, "infra", 1);
    assert!(matches!(
        monitor.launch_simulated(&mut sim, &third, after_idle + 3, deadline()),
        Err(BudgetError::Infra)
    ));
    monitor.set_kill_switch(true, after_idle + 4).unwrap();
    assert!(matches!(
        monitor.launch_simulated(&mut sim, &third, after_idle + 4, deadline()),
        Err(BudgetError::Killed)
    ));
    sim.lost_delete_reply = false;
    assert_eq!(
        monitor
            .sweep(&mut sim, after_idle + 5, deadline())
            .unwrap()
            .closed,
        1
    );
    let accounting = monitor.status(after_idle + 5).unwrap();
    assert_eq!(
        (
            accounting.active,
            accounting.unknown_infra,
            accounting.unknown_model
        ),
        (0, 2, 2)
    );
}

#[test]
fn concurrent_admissions_cannot_overbook_simulator_capacity() {
    use std::sync::Barrier;
    let (_root, db) = test_db();
    let policy = policy();
    let ledger = BudgetLedger::create(&db, &policy).unwrap();
    let barrier = Barrier::new(3);
    let outcomes = std::thread::scope(|scope| {
        (0..3)
            .map(|i| {
                let shared = (&db, &policy, &barrier);
                scope.spawn(move || {
                    let (db, policy, barrier) = shared;
                    let mut ledger = BudgetLedger::open(db, policy).unwrap();
                    barrier.wait();
                    ledger.reserve(&request(policy, &format!("job-{i}"), 1), 1)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 2);
    assert_eq!(ledger.status(1).unwrap().active, 2);
    assert!(matches!(
        BudgetLedger::open(
            &db,
            &BudgetPolicy {
                owner: "altered".into(),
                ..policy
            }
        ),
        Err(BudgetError::Storage)
    ));
}

#[test]
#[ignore = "measure disposable SQLite admission, spend settlement and exact expiry reconciliation"]
fn profile_128_simulated_assignments() {
    let (_root, db) = test_db();
    let mut policy = policy();
    policy.daily_infra_micros = 1_000_000_000;
    policy.daily_model_micros = 1_000_000_000;
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut simulator = Sim::for_policy(&policy);
    let start = Instant::now();
    let mut now = 1;
    for index in 0..128 {
        let request = request(&policy, &format!("profile-{index}"), 10);
        ledger
            .launch_simulated(
                &mut simulator,
                &request,
                now,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
            .unwrap();
        now += policy.idle_ms;
        assert_eq!(
            ledger
                .sweep(&mut simulator, now, Instant::now() + Duration::from_secs(5))
                .unwrap()
                .closed,
            1
        );
        ledger
            .record_costs(
                &request.token,
                CostUpdate {
                    infra_micros: Some(1),
                    model_micros: Some(1),
                },
                now,
            )
            .unwrap();
        now += 1;
    }
    let status = ledger.status(now).unwrap();
    assert_eq!(
        (status.infra_micros, status.model_micros, status.active),
        (128, 128, 0)
    );
    eprintln!("128 durable simulator transitions in {:?}", start.elapsed());
}

#[test]
fn activity_cannot_extend_the_absolute_lifetime() {
    let (_root, db) = test_db();
    let policy = policy();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut sim = Sim::for_policy(&policy);
    let request = request(&policy, "lifetime", 1);
    assert!(
        ledger
            .launch_simulated(
                &mut sim,
                &request,
                1,
                Instant::now() + Duration::from_secs(5)
            )
            .unwrap()
            .is_some()
    );
    for now in (299_000..=1_795_000).step_by(299_000) {
        ledger.touch("lifetime", now).unwrap();
    }
    let expire = 1 + policy.max_lifetime_ms;
    assert_eq!(
        ledger
            .sweep(
                &mut sim,
                expire - 1,
                Instant::now() + Duration::from_secs(5)
            )
            .unwrap()
            .checked,
        0
    );
    assert!(ledger.touch("lifetime", expire).is_err());
    assert_eq!(
        ledger
            .sweep(&mut sim, expire, Instant::now() + Duration::from_secs(5))
            .unwrap()
            .closed,
        1
    );
}

#[test]
fn live_or_unreviewed_policy_is_refused_before_admission() {
    let policy = policy();
    let mut live = policy.clone();
    live.definition.account = "production-account".into();
    assert!(live.digest().is_err());
    let mut unrestricted = policy.clone();
    unrestricted.definition.capabilities.clear();
    assert!(unrestricted.digest().is_err());
    let (_root, db) = test_db();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut sim = Sim::for_policy(&policy);
    let mut invalid = request(&policy, "unreviewed", 1);
    invalid.owner.definition = [7; 32];
    assert!(matches!(
        ledger.launch_simulated(
            &mut sim,
            &invalid,
            1,
            Instant::now() + Duration::from_secs(5)
        ),
        Err(BudgetError::Invalid)
    ));
    assert_eq!(sim.creates, 0);
}

#[test]
fn provisioning_principal_and_guest_keys_are_independent_and_replay_is_exact() {
    let (_root, db) = test_db();
    let mut policy = policy();
    policy
        .definition
        .machines
        .insert(2, "approved-large".into());
    policy.definition.max_instance_cost = 8_000_000;
    policy.definition.max_total_cost = 12_000_000;
    policy.daily_infra_micros = 12_000_000;
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut first = request(&policy, "first", 1);
    first.owner.host_key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    first.units = 2;
    let mut second = request(&policy, "second", 1);
    second.owner.host_key = tixology_identity::public_key(&format!("{:064x}", 3)).unwrap();
    let mut wrong = second.clone();
    wrong.principal = "unreviewed-provisioner".into();
    assert!(matches!(
        ledger.reserve(&wrong, 1),
        Err(BudgetError::Invalid)
    ));
    wrong.principal = policy.owner.clone();
    wrong.owner.host_key = "not-a-guest-key".into();
    assert!(matches!(
        ledger.reserve(&wrong, 1),
        Err(BudgetError::Invalid)
    ));
    assert_eq!(
        ledger.reserve(&first, 1).unwrap().owner.host_key,
        first.owner.host_key
    );
    assert_eq!(
        ledger.reserve(&second, 2).unwrap().owner.host_key,
        second.owner.host_key
    );
    assert_eq!(ledger.status(2).unwrap().infra_micros, 12_000_000);
    let mut changed = first.clone();
    changed.owner.host_key = second.owner.host_key;
    assert!(matches!(
        ledger.reserve(&changed, 2),
        Err(BudgetError::Conflict)
    ));
    assert_eq!(ledger.reserve(&first, 2).unwrap().owner, first.owner);

    let mut over_cap = policy;
    over_cap.definition.max_instance_cost = 7_999_999;
    assert!(over_cap.digest().is_err());
}

#[test]
fn settle_exact_receipts_after_concurrent_kill_and_clock_advance() {
    let (_root, db) = test_db();
    let policy = policy();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut controller = BudgetLedger::open(&db, &policy).unwrap();
    let mut reconciler = BudgetLedger::open(&db, &policy).unwrap();
    let mut sim = Sim {
        on_create: Some(Box::new(move || {
            controller.set_kill_switch(true, 10).unwrap()
        })),
        on_delete: Some(Box::new(move || {
            reconciler.set_kill_switch(true, 12).unwrap()
        })),
        ..Sim::for_policy(&policy)
    };
    let deadline = || Instant::now() + Duration::from_secs(5);
    let a = request(&policy, "a", 8_000_000);
    assert!(
        ledger
            .launch_simulated(&mut sim, &a, 1, deadline())
            .unwrap()
            .is_some()
    );
    assert!(ledger.status(10).unwrap().killed);
    assert!(matches!(
        ledger.launch_simulated(&mut sim, &request(&policy, "b", 1), 10, deadline()),
        Err(BudgetError::Killed)
    ));
    assert_eq!(ledger.sweep(&mut sim, 11, deadline()).unwrap().closed, 1);
    assert_eq!(ledger.status(12).unwrap().active, 0);
    assert_eq!((sim.creates, sim.deletes), (1, 1));
}

#[test]
fn actuals_require_terminal_state_and_preserve_late_overages() {
    let (_root, db) = test_db();
    let policy = policy();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut sim = Sim::for_policy(&policy);
    let deadline = || Instant::now() + Duration::from_secs(5);
    let a = request(&policy, "a", 1);
    ledger
        .launch_simulated(&mut sim, &a, 1, deadline())
        .unwrap();
    let actual = CostUpdate {
        model_micros: Some(22_000_000),
        infra_micros: None,
    };
    assert!(matches!(
        ledger.record_costs("a", actual, 2),
        Err(BudgetError::Conflict)
    ));
    let tomorrow = 86_400_001;
    assert_eq!(
        ledger.sweep(&mut sim, tomorrow, deadline()).unwrap().closed,
        1
    );
    ledger.record_costs("a", actual, tomorrow).unwrap();
    assert_eq!(ledger.inspect_costs("a").unwrap(), actual);
    assert_eq!(ledger.status(tomorrow).unwrap().model_micros, 22_000_000);
    assert!(matches!(
        ledger.reserve(&request(&policy, "b", 1), tomorrow),
        Err(BudgetError::Model)
    ));
}

#[test]
fn other_simulator_identity_never_receives_budget_traffic() {
    let (_root, db) = test_db();
    let policy = policy();
    let mut ledger = BudgetLedger::create(&db, &policy).unwrap();
    let mut sim = Sim::for_policy(&policy);
    sim.policy_digest = [0; 32];
    let deadline = || Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        ledger.launch_simulated(&mut sim, &request(&policy, "a", 1), 1, deadline()),
        Err(BudgetError::Invalid)
    ));
    assert!(matches!(
        ledger.sweep(&mut sim, 1, deadline()),
        Err(BudgetError::Invalid)
    ));
    assert_eq!(ledger.status(1).unwrap().active, 0);
    assert_eq!((sim.creates, sim.deletes), (0, 0));
}

#[test]
fn initialization_refuses_old_sidecars_without_consuming_the_database_path() {
    let (root, db) = test_db();
    let policy = policy();
    let sidecar = db.with_extension("db-wal");
    std::fs::write(&sidecar, b"unclaimed WAL").unwrap();
    assert!(matches!(
        BudgetLedger::create(&db, &policy),
        Err(BudgetError::Storage)
    ));
    assert!(!db.exists());
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"unclaimed WAL");
    std::fs::remove_file(sidecar).unwrap();

    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            start.wait();
            BudgetLedger::create(&db, &policy).is_ok()
        });
        start.wait();
        let second = BudgetLedger::create(&db, &policy).is_ok();
        assert_ne!(first.join().unwrap(), second);
    });
    assert_eq!(
        BudgetLedger::open(&db, &policy)
            .unwrap()
            .status(1)
            .unwrap()
            .active,
        0
    );
    assert!(std::fs::read_dir(root.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".budget-init-")
    }));
}
