use tixology_agent_cloud::simulator::{Fault, Simulator};

#[test]
fn simulator_conforms_to_both_transport_boundaries() {
    fn simulator_api<
        A: tixology_agent_cloud::CloudApi + tixology_agent_cloud::budget::SimulatorApi,
    >() {
    }
    simulator_api::<Simulator>();
    assert_ne!(Fault::DelayCreate, Fault::LoseReply);
}

use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::{Duration, Instant},
};
use tixology_agent_cloud::{
    Change, Cloud, CloudApi, Create, Definition, Evidence, Instance, Lookup, LookupKey, LookupMode,
    budget::{BudgetLedger, BudgetPolicy, BudgetRequest},
    simulator::Config,
};
use tixology_agent_provider::*;
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

const NOW: u64 = 1000;
const EXPIRES: u64 = 5000;
const ACCESS: [u8; 32] = [0x44; 32];

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(4)
}

fn key(index: u64) -> String {
    format!("{index:064x}")
}

struct Fixture {
    _directory: tempfile::TempDir,
    provider_path: PathBuf,
    budget_path: PathBuf,
    store: PathBuf,
    policy: Policy,
    budget_policy: BudgetPolicy,
    ledger: Ledger,
    budget: BudgetLedger,
}

impl Fixture {
    fn new() -> Self {
        Self::with_capacity(1)
    }

    fn with_capacity(capacity: u32) -> Self {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = directory.path().canonicalize().unwrap();
        let provider_path = root.join("provider.db");
        let budget_path = root.join("budget.db");
        let store = root.join("simulator.db");
        let definition = Definition {
            provider: "simulator".into(),
            account: "dev-simulator".into(),
            image: "immutable-image".into(),
            region: "dev-region".into(),
            machines: [(1, "small".into())].into(),
            capabilities: ["egress-none".into(), "isolated-build".into()].into(),
            unit_cost: 1,
            max_instance_cost: 1,
            max_total_cost: u64::from(capacity),
            max_concurrency: capacity,
            provision_until_ms: 2000,
            instance_expiry_ms: EXPIRES,
            resize: false,
        };
        let policy = Policy {
            project: "dev".into(),
            operator: public_key(&key(1)).unwrap(),
            generation: 1,
            providers: [(definition.provider.clone(), definition.provider().unwrap())].into(),
            statics: vec![],
        };
        let budget_policy = BudgetPolicy {
            project: policy.project.clone(),
            owner: "offline".into(),
            definition,
            daily_infra_micros: 2 * u64::from(capacity),
            daily_model_micros: 5 * u64::from(capacity),
            max_model_per_launch_micros: 5,
            max_concurrent: capacity,
            max_lifetime_ms: EXPIRES,
            idle_ms: EXPIRES,
        };
        let ledger = Ledger::create(&provider_path, &policy).unwrap();
        let budget = BudgetLedger::create(&budget_path, &budget_policy).unwrap();
        Self {
            _directory: directory,
            provider_path,
            budget_path,
            store,
            policy,
            budget_policy,
            ledger,
            budget,
        }
    }

    fn config<'a>(&'a self, access_key: &'a [u8; 32]) -> Config<'a> {
        Config {
            budget_path: &self.budget_path,
            budget: &self.budget_policy,
            provider_path: &self.provider_path,
            provider: &self.policy,
            access_key,
        }
    }

    fn sign(&self, nonce: &str, action: Action) -> Authorization {
        self.sign_for("work", nonce, action)
    }

    fn sign_for(&self, shortage: &str, nonce: &str, action: Action) -> Authorization {
        let intent = Intent {
            provider: "simulator".into(),
            shortage: shortage.into(),
            nonce: format!("{shortage}-{nonce}"),
            issued_at: NOW,
            expires_at: 2000,
            action,
        };
        let grant = sign_grant(
            &key(1),
            Grant {
                issuer: self.policy.operator.clone(),
                recipient: public_key(&key(2)).unwrap(),
                scope: intent.scope(&self.policy.project, self.policy.generation),
                permissions: [Permission::Provision].into(),
                issued_at: 1,
                expires_at: EXPIRES,
                parent: None,
            },
        )
        .unwrap();
        let signed = sign_request(&key(2), intent.request(&grant).unwrap()).unwrap();
        Authorization {
            intent,
            signed,
            grant,
        }
    }

    fn prepare(&mut self) -> (Authorization, Create) {
        let demand = Demand {
            shortage: "work".into(),
            units: 1,
            capabilities: ["egress-none".into()].into(),
            host_key: public_key(&key(3)).unwrap(),
        };
        self.prepare_for(demand)
    }

    fn prepare_for(&mut self, demand: Demand) -> (Authorization, Create) {
        let shortage = demand.shortage.clone();
        let reservation = self.sign_for(&shortage, "reserve", Action::Reserve(demand));
        let reservation = self.ledger.reserve(&reservation, NOW).unwrap();
        assert_eq!(reservation.phase, Phase::Reserved);
        let authorization = self.sign_for(&shortage, "create", Action::Create);
        let request = self
            .budget
            .reserve(
                &BudgetRequest {
                    token: authorization.operation_key().unwrap(),
                    principal: self.budget_policy.owner.clone(),
                    owner: reservation.fence,
                    units: 1,
                    model_micros: 3,
                },
                NOW,
            )
            .unwrap();
        (authorization, request)
    }

    fn open(&self) -> Simulator {
        Simulator::open(&self.store, self.config(&ACCESS)).unwrap()
    }

    fn cloud(&self, api: Simulator) -> Cloud<Simulator> {
        Cloud::new(self.budget_policy.definition.clone(), api).unwrap()
    }

    fn setup(&self) -> Simulator {
        let mut sim = Simulator::create_store(&self.store, self.config(&ACCESS)).unwrap();
        sim.advance_to(NOW).unwrap();
        sim
    }
}

fn lookup(create: &Create, mode: LookupMode) -> Lookup {
    Lookup {
        account: create.placement.account.clone(),
        region: create.placement.region.clone(),
        owner: create.owner.clone(),
        key: LookupKey::CreateToken(create.token.clone()),
        operation: create.token.clone(),
        mode,
    }
}

fn applied(evidence: Evidence) -> Instance {
    let Evidence::Applied(instance) = evidence else {
        panic!("missing applied observation")
    };
    *instance
}

#[test]
fn signed_create_and_enrollment_survive_lost_reply_and_reopen() {
    let mut f = Fixture::new();
    let (auth, create) = f.prepare();
    let mut sim = f.setup();
    assert!(Simulator::open(&f.store, f.config(&[9; 32])).is_err());
    let another_budget = f.budget_path.with_file_name("another-budget.db");
    BudgetLedger::create(&another_budget, &f.budget_policy).unwrap();
    assert!(
        Simulator::open(
            &f.store,
            Config {
                budget_path: &another_budget,
                ..f.config(&ACCESS)
            },
        )
        .is_err()
    );
    assert!(sim.create(&create, deadline()).is_none());
    assert!(
        sim.lookup(&lookup(&create, LookupMode::Settle), deadline())
            .is_none()
    );
    sim.arm_fault(Fault::LoseReply).unwrap();
    let mut cloud = f.cloud(sim);
    assert!(matches!(
        f.ledger.provision(&auth, NOW, &mut cloud),
        Err(Error::Unknown)
    ));
    assert!(matches!(
        f.budget.retire_undispatched_owner(&create.owner, NOW),
        Err(tixology_agent_cloud::budget::BudgetError::Conflict)
    ));
    assert_eq!(f.budget.status(NOW).unwrap().active, 1);
    drop(cloud);
    let mut sim = f.open();
    let instance = applied(
        sim.lookup(&lookup(&create, LookupMode::Settle), deadline())
            .unwrap()
            .evidence,
    );
    let original = applied(sim.create(&create, deadline()).unwrap().evidence);
    assert_eq!(original, instance);
    let mut drift = create.clone();
    drift.placement.image = "foreign-image".into();
    assert!(sim.create(&drift, deadline()).is_none());
    let mut mismatched = lookup(&create, LookupMode::Settle);
    mismatched.owner.generation += 1;
    assert!(sim.lookup(&mismatched, deadline()).is_none());
    assert!(
        sim.lookup(&lookup(&create, LookupMode::Settle), Instant::now())
            .is_none()
    );
    assert!(
        sim.enrolled_instance(&instance.identity, deadline())
            .is_none()
    );
    let mut cloud = f.cloud(sim);
    let reconcile = f.sign("create-proof", Action::Reconcile);
    assert_eq!(
        f.ledger
            .reconcile(&reconcile, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Created
    );
    let enrollment = Enrollment {
        fence: create.owner.clone(),
        resource_id: instance.identity.id.clone(),
        capabilities: ["egress-none".into()].into(),
        expires_at: 1500,
    };
    let enroll = f.sign("enroll", Action::Enroll);
    let proof = sign_request(&key(3), enrollment.request().unwrap()).unwrap();
    f.ledger
        .enroll_initial(&enroll, NOW, &enrollment, &proof)
        .unwrap();
    let mut sim = cloud.into_api();
    assert!(
        sim.enrolled_instance(&instance.identity, deadline())
            .is_none()
    );
    let verify = f.sign("verify", Action::Verify);
    f.ledger.lifecycle(&verify, NOW).unwrap();
    assert_eq!(
        sim.enrolled_instance(&instance.identity, deadline()),
        Some(instance.clone())
    );
    sim.advance_to(1500).unwrap();
    assert!(
        sim.enrolled_instance(&instance.identity, deadline())
            .is_none()
    );
}

#[test]
fn durable_cancellation_fences_delayed_execution_and_releases_spend_after_proof() {
    let mut f = Fixture::new();
    let (auth, create) = f.prepare();
    let mut sim = f.setup();
    sim.arm_fault(Fault::DelayCreate).unwrap();
    let mut cloud = f.cloud(sim);
    assert!(matches!(
        f.ledger.provision(&auth, NOW, &mut cloud),
        Err(Error::Unknown)
    ));
    let cancel = f.sign("cancel", Action::Cancel);
    f.ledger.lifecycle(&cancel, NOW).unwrap();
    drop(cloud);
    let mut sim = f.open();
    assert!(
        sim.lookup(&lookup(&create, LookupMode::Settle), deadline())
            .is_none()
    );
    let unresolved = f.budget.sweep(&mut sim, EXPIRES, deadline()).unwrap();
    assert_eq!((unresolved.held, unresolved.closed), (1, 0));
    assert_eq!(
        sim.cancel_create(&create, deadline()).unwrap().evidence,
        Evidence::NotExecuted
    );
    drop(sim);
    let mut sim = f.open();
    assert!(sim.deliver_delayed(&create, deadline()).is_none());
    assert_eq!(
        sim.create(&create, deadline()).unwrap().evidence,
        Evidence::NotExecuted
    );
    let resolved = f.budget.sweep(&mut sim, EXPIRES, deadline()).unwrap();
    assert_eq!((resolved.held, resolved.closed), (0, 1));
    let unsettled = f.budget.status(EXPIRES).unwrap();
    assert_eq!((unsettled.active, unsettled.cleanup_pending), (0, 0));
    assert_eq!((unsettled.unknown_infra, unsettled.unknown_model), (1, 1));
    assert_eq!((unsettled.infra_micros, unsettled.model_micros), (1, 3));
    f.budget
        .record_costs(
            &create.token,
            tixology_agent_cloud::budget::CostUpdate {
                infra_micros: Some(0),
                model_micros: Some(0),
            },
            EXPIRES,
        )
        .unwrap();
    let status = f.budget.status(EXPIRES).unwrap();
    assert_eq!(
        (status.active, status.infra_micros, status.model_micros),
        (0, 0, 0)
    );
    let mut cloud = f.cloud(sim);
    let reconcile = f.sign("confirm-cancel", Action::Reconcile);
    assert_eq!(
        f.ledger
            .reconcile(&reconcile, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Absent
    );
}

#[test]
fn late_instance_after_signed_cancel_is_reconciled_drained_and_deleted_once() {
    let mut f = Fixture::new();
    let (auth, create) = f.prepare();
    let mut sim = f.setup();
    sim.arm_fault(Fault::DelayCreate).unwrap();
    let mut cloud = f.cloud(sim);
    assert!(matches!(
        f.ledger.provision(&auth, NOW, &mut cloud),
        Err(Error::Unknown)
    ));
    let cancel = f.sign("cancel", Action::Cancel);
    f.ledger.lifecycle(&cancel, NOW).unwrap();
    let mut sim = cloud.into_api();
    let instance = applied(sim.deliver_delayed(&create, deadline()).unwrap().evidence);
    assert_eq!(
        sim.cancel_create(&create, deadline()).unwrap().evidence,
        Evidence::Applied(Box::new(instance.clone()))
    );
    assert!(
        sim.enrolled_instance(&instance.identity, deadline())
            .is_none()
    );
    let mut cloud = f.cloud(sim);
    let reconcile = f.sign("late-create", Action::Reconcile);
    let row = f.ledger.reconcile(&reconcile, NOW, &mut cloud).unwrap();
    assert!(row.cancelled);
    assert_eq!(row.phase, Phase::Created);

    let drain = f.sign("drain", Action::Drain);
    f.ledger.lifecycle(&drain, NOW).unwrap();
    let mut sim = cloud.into_api();
    let mut foreign = instance.identity.clone();
    foreign.fence.host_key = public_key(&key(4)).unwrap();
    assert!(sim.drain(&foreign, deadline()).is_none());
    let drained = sim.drain(&instance.identity, deadline()).unwrap();
    assert!(drained.drained);
    assert!(
        sim.delete(
            &Change {
                expected: drained,
                token: "unapproved".into()
            },
            deadline()
        )
        .is_none()
    );
    let mut cloud = f.cloud(sim);
    let reconcile = f.sign("drain-proof", Action::Reconcile);
    assert_eq!(
        f.ledger
            .reconcile(&reconcile, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Drained
    );
    let mut sim = cloud.into_api();
    sim.arm_fault(Fault::LoseDeleteReply).unwrap();
    let mut cloud = f.cloud(sim);
    let destroy = f.sign("destroy", Action::Destroy);
    assert!(matches!(
        f.ledger.provision(&destroy, NOW, &mut cloud),
        Err(Error::Unknown)
    ));
    drop(cloud);
    let mut sim = f.open();
    let mut wrong_operation = lookup(&create, LookupMode::Settle);
    wrong_operation.key = LookupKey::Instance(instance.identity.id.clone());
    wrong_operation.operation = "uncorrelated-delete".into();
    assert!(sim.lookup(&wrong_operation, deadline()).is_none());
    assert_eq!(
        f.budget
            .sweep(&mut sim, EXPIRES, deadline())
            .unwrap()
            .closed,
        1
    );
    let mut cloud = f.cloud(sim);
    let reconcile = f.sign("deletion-proof", Action::Reconcile);
    assert_eq!(
        f.ledger
            .reconcile(&reconcile, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Absent
    );
}

#[test]
fn budget_sweep_holds_undrained_instance_and_recovers_its_own_lost_delete_reply() {
    let mut f = Fixture::new();
    let (auth, create) = f.prepare();
    let mut cloud = f.cloud(f.setup());
    assert_eq!(
        f.ledger.provision(&auth, NOW, &mut cloud).unwrap().phase,
        Phase::Created
    );
    let mut sim = cloud.into_api();
    let instance = applied(sim.create(&create, deadline()).unwrap().evidence);
    assert_eq!(
        f.budget.sweep(&mut sim, EXPIRES, deadline()).unwrap().held,
        1
    );
    let drain = f.sign("drain", Action::Drain);
    f.ledger.lifecycle(&drain, NOW).unwrap();
    sim.drain(&instance.identity, deadline()).unwrap();
    sim.arm_fault(Fault::LoseDeleteReply).unwrap();
    assert_eq!(
        f.budget.sweep(&mut sim, EXPIRES, deadline()).unwrap().held,
        1
    );
    drop(sim);
    let mut sim = f.open();
    assert_eq!(
        f.budget
            .sweep(&mut sim, EXPIRES, deadline())
            .unwrap()
            .closed,
        1
    );
    assert_eq!(f.budget.status(EXPIRES).unwrap().active, 0);
    let mut cloud = f.cloud(sim);
    let reconcile = f.sign("verify-absence", Action::Reconcile);
    assert_eq!(
        f.ledger
            .reconcile(&reconcile, NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Absent
    );
}

#[test]
#[ignore = "measure signed SQLite provision and reconciliation with the durable simulator"]
fn profile_32_signed_simulator_lifecycles() {
    let started = Instant::now();
    for _ in 0..32 {
        budget_sweep_holds_undrained_instance_and_recovers_its_own_lost_delete_reply();
    }
    eprintln!("32 signed simulator lifecycles in {:?}", started.elapsed());
}

#[test]
fn kill_switch_fences_signed_dispatch_but_preserves_reconciliation_of_prior_queue() {
    for queue_before_kill in [false, true] {
        let mut f = Fixture::new();
        let (auth, create) = f.prepare();
        let mut sim = f.setup();
        sim.arm_fault(Fault::DelayCreate).unwrap();
        if !queue_before_kill {
            f.budget.set_kill_switch(true, NOW).unwrap();
        }
        let mut cloud = f.cloud(sim);
        assert!(matches!(
            f.ledger.provision(&auth, NOW, &mut cloud),
            Err(Error::Unknown)
        ));
        if queue_before_kill {
            f.budget.set_kill_switch(true, NOW).unwrap();
        }
        let mut sim = cloud.into_api();
        assert_eq!(
            sim.deliver_delayed(&create, deadline()).is_some(),
            queue_before_kill
        );
        assert_eq!(f.budget.status(NOW).unwrap().active, 1);
    }
}

#[path = "simulator/qualification.rs"]
mod qualification;

#[test]
fn explicit_warm_reservation_never_creates_capacity() {
    let mut fixture = Fixture::new();
    let (_, create) = fixture.prepare();
    let auth = fixture.sign_for(
        "warm",
        "reserve",
        Action::Reserve(Demand {
            shortage: "warm".into(),
            units: 1,
            capabilities: ["egress-none".into()].into(),
            host_key: public_key(&key(3)).unwrap(),
        }),
    );
    assert!(matches!(
        fixture.ledger.reserve_warm(&auth, NOW, &create.owner),
        Err(Error::Capacity)
    ));
    assert!(fixture.ledger.allocation("warm").unwrap().is_none());
}

#[test]
fn warm_simulator_reuse_requires_a_verified_exact_lease_and_drains_again() {
    let mut f = Fixture::with_capacity(2);
    let (auth, create) = f.prepare();
    let mut cloud = f.cloud(f.setup());
    let row = f.ledger.provision(&auth, NOW, &mut cloud).unwrap();
    let enroll = f.sign("enroll", Action::Enroll);
    let enrollment = Enrollment {
        fence: row.fence.clone(),
        resource_id: row.resource.unwrap().id,
        capabilities: row.demand.capabilities,
        expires_at: 1500,
    };
    let proof = sign_request(&key(3), enrollment.request().unwrap()).unwrap();
    f.ledger
        .enroll_initial(&enroll, NOW, &enrollment, &proof)
        .unwrap();
    f.ledger
        .lifecycle(&f.sign("verify", Action::Verify), NOW)
        .unwrap();
    f.ledger
        .lifecycle(&f.sign("drain", Action::Drain), NOW)
        .unwrap();
    let mut sim = cloud.into_api();
    let instance = applied(sim.create(&create, deadline()).unwrap().evidence);
    sim.drain(&instance.identity, deadline()).unwrap();
    let mut cloud = f.cloud(sim);
    f.ledger
        .reconcile(&f.sign("drained", Action::Reconcile), NOW, &mut cloud)
        .unwrap();
    f.ledger
        .lifecycle(&f.sign("idle", Action::Release), NOW)
        .unwrap();
    let cold = f.sign_for(
        "cold",
        "reserve",
        Action::Reserve(Demand {
            shortage: "cold".into(),
            units: 1,
            capabilities: enrollment.capabilities.clone(),
            host_key: create.owner.host_key.clone(),
        }),
    );
    let fresh = f.ledger.reserve_cold(&cold, NOW).unwrap();
    assert_eq!(fresh.phase, Phase::Reserved);
    assert!(fresh.reused_host.is_none());
    let retry_warm = f.sign_for("cold", "retry-warm", cold.intent.action.clone());
    assert!(
        f.ledger
            .reserve_warm(&retry_warm, NOW, &create.owner)
            .is_err()
    );
    let warm = f.sign_for(
        "warm",
        "reserve",
        Action::Reserve(Demand {
            shortage: "warm".into(),
            units: 1,
            capabilities: enrollment.capabilities,
            host_key: create.owner.host_key.clone(),
        }),
    );
    let borrower = f.ledger.reserve_warm(&warm, NOW, &create.owner).unwrap();
    let retry_cold = f.sign_for("warm", "retry-cold", warm.intent.action.clone());
    assert!(f.ledger.reserve_cold(&retry_cold, NOW).is_err());
    let mut sim = cloud.into_api();
    let mut foreign = borrower.fence.clone();
    foreign.generation += 1;
    assert!(
        sim.resume_warm(&instance.identity, &foreign, deadline())
            .is_none()
    );
    f.budget.set_kill_switch(true, NOW).unwrap();
    assert!(
        sim.resume_warm(&instance.identity, &borrower.fence, deadline())
            .is_none()
    );
    f.budget.set_kill_switch(false, NOW).unwrap();
    assert!(
        sim.resume_warm(&instance.identity, &borrower.fence, deadline())
            .is_some()
    );
    assert!(
        sim.warm_instance(&instance.identity, &borrower.fence, deadline())
            .is_some()
    );
    assert!(
        sim.drain_warm(&instance.identity, &borrower.fence, deadline())
            .is_none()
    );
    f.ledger
        .lifecycle(&f.sign_for("warm", "drain", Action::Drain), NOW)
        .unwrap();
    assert!(
        sim.warm_instance(&instance.identity, &borrower.fence, deadline())
            .is_none()
    );
    assert!(
        sim.drain_warm(&instance.identity, &borrower.fence, deadline())
            .unwrap()
            .drained
    );
    let mut cloud = f.cloud(sim);
    f.ledger
        .reconcile(
            &f.sign_for("warm", "settle", Action::Reconcile),
            NOW,
            &mut cloud,
        )
        .unwrap();
    assert_eq!(
        f.ledger
            .lifecycle(&f.sign_for("warm", "release", Action::Release), NOW)
            .unwrap()
            .phase,
        Phase::Absent
    );
    assert_eq!(
        f.ledger.allocation("work").unwrap().unwrap().phase,
        Phase::Ready
    );
}
