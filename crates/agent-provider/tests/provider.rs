use std::collections::BTreeSet;

use tixology_agent_provider::*;
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

fn key(n: u64) -> String {
    format!("{n:064x}")
}

fn policy() -> Policy {
    Policy {
        project: "test".into(),
        operator: public_key(&key(1)).unwrap(),
        generation: 1,
        providers: [(
            "cloud".into(),
            Provider {
                kind: Kind::Managed,
                definition: [5; 32],
                features: [Feature::Create, Feature::Resize, Feature::Destroy].into(),
                capabilities: ["linux".into()].into(),
                max_concurrency: 1,
                max_cost: 10,
                unit_cost: 5,
            },
        )]
        .into(),
        statics: vec![],
    }
}

fn auth(policy: &Policy, actor: u64, nonce: &str, action: Action) -> Authorization {
    authorize_intent(
        policy,
        actor,
        Intent {
            provider: "cloud".into(),
            shortage: "shortage".into(),
            nonce: nonce.into(),
            issued_at: 1,
            expires_at: 100,
            action,
        },
        false,
    )
}

fn authorize_intent(policy: &Policy, actor: u64, intent: Intent, exact: bool) -> Authorization {
    let grant = sign_grant(
        &key(1),
        Grant {
            issuer: policy.operator.clone(),
            recipient: public_key(&key(actor)).unwrap(),
            scope: if exact {
                intent.scope(&policy.project, policy.generation)
            } else {
                provider_scope(&policy.project, &intent.provider, policy.generation)
            },
            permissions: [Permission::Provision].into(),
            issued_at: 1,
            expires_at: 1_000.max(intent.expires_at),
            parent: None,
        },
    )
    .unwrap();
    let signed = sign_request(&key(actor), intent.request(&grant).unwrap()).unwrap();
    Authorization {
        intent,
        grant,
        signed,
    }
}

fn demand() -> Demand {
    Demand {
        shortage: "shortage".into(),
        capabilities: BTreeSet::from(["linux".into()]),
        units: 1,
        host_key: public_key(&key(4)).unwrap(),
    }
}

fn fresh_demand() -> Demand {
    Demand {
        shortage: "fresh".into(),
        ..demand()
    }
}

#[test]
fn signed_shortage_creates_a_durable_reservation() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::path::Path::new("/tmp").canonicalize().unwrap())
        .unwrap();
    let policy = policy();
    let mut ledger = Ledger::create(&directory.path().join("provider.sqlite"), &policy).unwrap();
    let authorization = auth(&policy, 2, "one", Action::Reserve(demand()));
    assert_eq!(
        ledger.reserve(&authorization, 10).unwrap().phase,
        Phase::Reserved
    );
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::path::Path::new("/tmp").canonicalize().unwrap())
        .unwrap();
    let db = directory.path().join("provider.sqlite");
    (directory, db)
}

struct Connector {
    provider: &'static str,
    dispatches: Vec<EffectRequest>,
    presence: Option<Presence>,
}

impl Connector {
    fn cloud() -> Self {
        Self {
            provider: "cloud",
            dispatches: vec![],
            presence: None,
        }
    }

    fn reply(&self, request: &EffectRequest) -> Option<Observation> {
        Some(Observation {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            presence: self.presence.clone()?,
            inspection: request.inspection.clone(),
        })
    }
}

impl Adapter for Connector {
    fn provider(&self) -> &str {
        self.provider
    }
    fn definition(&self) -> [u8; 32] {
        [5; 32]
    }
    fn apply(&mut self, request: &EffectRequest) -> Option<Observation> {
        self.dispatches.push(request.clone());
        self.reply(request)
    }
    fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
        if self.provider == "fleet" {
            let proof = request.inspection.as_ref().unwrap();
            assert_eq!(
                proof.target,
                InspectionTarget::Static {
                    host: "a-host".into(),
                    units: 1
                }
            );
            assert_eq!(request.resource, Some(proof.target.native_resource()));
        }
        self.reply(request)
    }
}

#[test]
fn concurrent_controller_reservations_share_one_ownership_and_one_dispatch() {
    use std::sync::Barrier;
    let (_dir, db) = fixture();
    let policy = policy();
    Ledger::create(&db, &policy).unwrap();
    let barrier = Barrier::new(2);
    let attempt = |actor| {
        let mut ledger = Ledger::open(&db, &policy).unwrap();
        let reserve = auth(&policy, actor, "reserve", Action::Reserve(demand()));
        barrier.wait();
        let row = ledger.reserve(&reserve, 10).unwrap();
        let mut connector = Connector::cloud();
        let command = auth(&policy, actor, "create", Action::Create);
        assert!(ledger.provision(&command, 10, &mut connector).is_err());
        (row.fence, connector.dispatches.len())
    };
    let (first, second) = std::thread::scope(|scope| {
        let one = scope.spawn(|| attempt(2));
        let two = scope.spawn(|| attempt(3));
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(first.0, second.0);
    assert_eq!(first.1 + second.1, 1);
    assert_eq!(
        Ledger::open(&db, &policy)
            .unwrap()
            .allocation("shortage")
            .unwrap()
            .unwrap()
            .phase,
        Phase::Creating
    );
}

#[test]
fn lost_receipt_is_charged_through_cancellation_and_late_enrollment() {
    let (_dir, db) = fixture();
    let policy = policy();
    let mut ledger = Ledger::create(&db, &policy).unwrap();
    let make = |nonce, action| auth(&policy, 2, nonce, action);
    let reserve = make("reserve", Action::Reserve(demand()));
    let reserved = ledger.reserve(&reserve, 10).unwrap();
    assert!(matches!(ledger.reserve(&reserve, 10), Err(Error::Replay)));
    let mut connector = Connector::cloud();
    assert!(matches!(
        ledger.provision(&make("create", Action::Create), 10, &mut connector),
        Err(Error::Unknown)
    ));
    drop(ledger);
    let mut ledger = Ledger::open(&db, &policy).unwrap();
    assert!(
        ledger
            .lifecycle(&make("cancel", Action::Cancel), 10)
            .unwrap()
            .cancelled
    );
    assert!(ledger.plan(&fresh_demand(), 10).unwrap().is_empty());
    assert!(matches!(
        ledger.provision(&make("retry", Action::Create), 10, &mut connector),
        Err(Error::State)
    ));
    assert_eq!(connector.dispatches.len(), 1);
    let resource = Resource {
        id: "cloud-uid".into(),
        units: 1,
    };
    connector.presence = Some(Presence::Present(resource.clone()));
    assert_eq!(
        ledger
            .reconcile(&make("observe", Action::Reconcile), 10, &mut connector)
            .unwrap()
            .phase,
        Phase::Created
    );
    let late = Enrollment {
        fence: reserved.fence,
        resource_id: resource.id.clone(),
        capabilities: demand().capabilities,
        expires_at: 90,
    };
    let signed = sign_request(&key(4), late.request().unwrap()).unwrap();
    assert!(matches!(
        ledger.enroll(&make("enroll", Action::Enroll), 10, &late, &signed),
        Err(Error::Authority)
    ));
    assert!(matches!(
        ledger.provision(&make("premature", Action::Destroy), 10, &mut connector),
        Err(Error::State)
    ));
    ledger.lifecycle(&make("drain", Action::Drain), 10).unwrap();
    connector.presence = Some(Presence::Drained(resource));
    ledger
        .reconcile(&make("drained", Action::Reconcile), 10, &mut connector)
        .unwrap();
    connector.presence = None;
    assert!(matches!(
        ledger.provision(&make("destroy", Action::Destroy), 10, &mut connector),
        Err(Error::Unknown)
    ));
    assert!(ledger.plan(&fresh_demand(), 10).unwrap().is_empty());
    connector.presence = Some(Presence::Absent);
    assert_eq!(
        ledger
            .reconcile(&make("absent", Action::Reconcile), 10, &mut connector)
            .unwrap()
            .phase,
        Phase::Absent
    );
    assert_eq!(ledger.plan(&fresh_demand(), 10).unwrap(), ["cloud"]);
    assert_eq!(connector.dispatches.len(), 2);
}

#[test]
fn provision_rejects_tamper_expiry_revocation_and_wrong_adapter() {
    let (_dir, db) = fixture();
    let policy = policy();
    let mut ledger = Ledger::create(&db, &policy).unwrap();
    let mut tampered = auth(&policy, 2, "tampered", Action::Reserve(demand()));
    tampered.intent.nonce = "different".into();
    assert!(matches!(
        ledger.reserve(&tampered, 10),
        Err(Error::Authority)
    ));
    let expired = auth(&policy, 2, "expired", Action::Reserve(demand()));
    assert!(matches!(
        ledger.reserve(&expired, 100),
        Err(Error::Authority)
    ));
    let reserve = auth(&policy, 2, "valid", Action::Reserve(demand()));
    ledger.reserve(&reserve, 10).unwrap();
    let create = auth(&policy, 2, "create", Action::Create);
    let mut connector = Connector::cloud();
    connector.provider = "other";
    assert!(matches!(
        ledger.provision(&create, 10, &mut connector),
        Err(Error::Authority)
    ));
    connector.provider = "cloud";
    ledger.revoke(create.grant.grant.digest().unwrap()).unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&db, &policy).unwrap();
    assert!(matches!(
        ledger.provision(&create, 10, &mut connector),
        Err(Error::Authority)
    ));
    assert!(connector.dispatches.is_empty());
}

#[test]
fn static_idle_first_reuse_does_not_permit_create_or_destroy() {
    let (_dir, db) = fixture();
    let mut policy = policy();
    policy.providers.insert(
        "fleet".into(),
        Provider {
            kind: Kind::Static,
            definition: [5; 32],
            features: [].into(),
            capabilities: ["linux".into()].into(),
            max_concurrency: 0,
            max_cost: 0,
            unit_cost: 0,
        },
    );
    for host in ["z-host", "a-host"] {
        policy.statics.push(StaticHost {
            provider: "fleet".into(),
            host: host.into(),
            units: 1,
            capabilities: ["linux".into()].into(),
        });
    }
    let make = |nonce: &str, action| {
        authorize_intent(
            &policy,
            2,
            Intent {
                provider: "fleet".into(),
                shortage: "shortage".into(),
                nonce: nonce.into(),
                issued_at: 1,
                expires_at: 100,
                action,
            },
            true,
        )
    };
    let mut ledger = Ledger::create(&db, &policy).unwrap();
    assert_eq!(ledger.plan(&demand(), 10).unwrap(), ["fleet"]);
    assert!(
        ledger
            .reserve(&auth(&policy, 2, "managed", Action::Reserve(demand())), 10)
            .is_err()
    );
    let reserved = ledger
        .reserve(&make("reserve", Action::Reserve(demand())), 10)
        .unwrap();
    assert_eq!(reserved.reused_host.as_deref(), Some("static:a-host"));
    let mut connector = Connector::cloud();
    connector.provider = "fleet";
    let mut escalated = make("scope", Action::Create);
    escalated.grant = make("scope", Action::Destroy).grant;
    escalated.signed =
        sign_request(&key(2), escalated.intent.request(&escalated.grant).unwrap()).unwrap();
    assert!(matches!(
        ledger.provision(&escalated, 10, &mut connector),
        Err(Error::Authority)
    ));
    assert!(matches!(
        ledger.provision(&make("create", Action::Create), 10, &mut connector),
        Err(Error::State)
    ));
    ledger.lifecycle(&make("drain", Action::Drain), 10).unwrap();
    assert!(
        ledger
            .lifecycle(&make("early-release", Action::Release), 10)
            .is_err()
    );
    connector.presence = Some(Presence::Drained(Resource {
        id: "a-host".into(),
        units: 1,
    }));
    ledger
        .reconcile(&make("proof", Action::Reconcile), 10, &mut connector)
        .unwrap();
    assert!(matches!(
        ledger.provision(&make("destroy", Action::Destroy), 10, &mut connector),
        Err(Error::State)
    ));
    ledger
        .lifecycle(&make("release", Action::Release), 10)
        .unwrap();
    assert!(connector.dispatches.is_empty());
}

#[test]
fn managed_enrollment_resize_and_reuse_keep_ownership_fenced() {
    let (_dir, db) = fixture();
    let policy = policy();
    let mut ledger = Ledger::create(&db, &policy).unwrap();
    let make = |nonce, action| auth(&policy, 2, nonce, action);
    let reserved = ledger
        .reserve(&make("reserve", Action::Reserve(demand())), 10)
        .unwrap();
    let original = Resource {
        id: "vm".into(),
        units: 1,
    };
    let mut connector = Connector::cloud();
    connector.presence = Some(Presence::Present(original.clone()));
    ledger
        .provision(&make("create", Action::Create), 10, &mut connector)
        .unwrap();
    let enrollment = Enrollment {
        fence: reserved.fence,
        resource_id: original.id.clone(),
        capabilities: demand().capabilities,
        expires_at: 90,
    };
    let signed = sign_request(&key(4), enrollment.request().unwrap()).unwrap();
    ledger
        .enroll(&make("enroll", Action::Enroll), 10, &enrollment, &signed)
        .unwrap();
    assert_eq!(
        ledger
            .lifecycle(&make("verify", Action::Verify), 10)
            .unwrap()
            .phase,
        Phase::InUse
    );
    let now = 600_000;
    let make = |nonce: &str, action| {
        authorize_intent(
            &policy,
            2,
            Intent {
                provider: "cloud".into(),
                shortage: "shortage".into(),
                nonce: nonce.into(),
                issued_at: now,
                expires_at: now + 100,
                action,
            },
            true,
        )
    };
    let renewal = Enrollment {
        expires_at: now + 60_000,
        ..enrollment
    };
    let renewed = sign_request(&key(4), renewal.request().unwrap()).unwrap();
    let extend = authorize_intent(
        &policy,
        2,
        Intent {
            provider: "cloud".into(),
            shortage: "shortage".into(),
            nonce: "renew".into(),
            issued_at: now,
            expires_at: now + 100,
            action: Action::Enroll,
        },
        true,
    );
    assert_eq!(
        ledger
            .enroll(&extend, now, &renewal, &renewed)
            .unwrap()
            .phase,
        Phase::InUse
    );
    ledger
        .lifecycle(&make("drain", Action::Drain), now)
        .unwrap();
    connector.presence = Some(Presence::Drained(original.clone()));
    ledger
        .reconcile(&make("observe", Action::Reconcile), now, &mut connector)
        .unwrap();
    assert!(matches!(
        ledger.provision(
            &make("too-big", Action::Resize { units: 3 }),
            now,
            &mut connector
        ),
        Err(Error::Capacity)
    ));
    connector.presence = Some(Presence::Drained(Resource {
        units: 2,
        ..original
    }));
    assert_eq!(
        ledger
            .provision(
                &make("resize", Action::Resize { units: 2 }),
                now,
                &mut connector
            )
            .unwrap()
            .units,
        2
    );
    ledger
        .lifecycle(&make("release", Action::Release), now)
        .unwrap();

    let mut next = demand();
    next.shortage = "new".into();
    next.units = 2;
    let reserve = authorize_intent(
        &policy,
        3,
        Intent {
            provider: "cloud".into(),
            shortage: next.shortage.clone(),
            nonce: "new".into(),
            issued_at: now,
            expires_at: now + 100,
            action: Action::Reserve(next),
        },
        true,
    );
    let acquired = ledger.reserve(&reserve, now).unwrap();
    assert_eq!(acquired.reused_host.as_deref(), Some("managed:shortage"));
    assert!(
        ledger
            .lifecycle(&make("alien-drain", Action::Drain), now)
            .is_err()
    );
    assert_eq!(connector.dispatches.len(), 2);

    let command = |nonce: &str, action| {
        authorize_intent(
            &policy,
            3,
            Intent {
                provider: "cloud".into(),
                shortage: "new".into(),
                nonce: nonce.into(),
                issued_at: now,
                expires_at: now + 100,
                action,
            },
            true,
        )
    };
    ledger
        .lifecycle(&command("drain", Action::Drain), now)
        .unwrap();
    let check = command("check", Action::Reconcile);
    let mut checker = CheckingAdapter {
        expected_owner: ledger.allocation("shortage").unwrap().unwrap().fence,
        expected_borrower: acquired.fence,
        actor: check.signed.request.actor.clone(),
        grant_digest: check.signed.request.grant_digest,
        swap_evidence: true,
    };
    assert!(matches!(
        ledger.reconcile(&check, now, &mut checker),
        Err(Error::Unknown)
    ));
    assert!(
        ledger
            .lifecycle(&command("early-release", Action::Release), now)
            .is_err()
    );
    checker.swap_evidence = false;
    let checked = ledger
        .reconcile(&command("recheck", Action::Reconcile), now, &mut checker)
        .unwrap();
    assert_eq!(checked.phase, Phase::Drained);
    assert!(checked.resource.is_none());
    ledger
        .lifecycle(&command("release", Action::Release), now)
        .unwrap();
    let cancelled = ledger
        .lifecycle(&make("cancel-idle", Action::Cancel), now)
        .unwrap();
    assert!(cancelled.cancelled);
    assert!(ledger.plan(&demand(), now).unwrap().is_empty());
    assert!(matches!(
        ledger.reserve(&make("repeat-cancelled", Action::Reserve(demand())), now),
        Err(Error::State)
    ));
    let fresh = fresh_demand();
    assert!(ledger.plan(&fresh, now).unwrap().is_empty());
    let replacement = authorize_intent(
        &policy,
        3,
        Intent {
            provider: "cloud".into(),
            shortage: fresh.shortage.clone(),
            nonce: "replacement".into(),
            issued_at: now,
            expires_at: now + 100,
            action: Action::Reserve(fresh.clone()),
        },
        true,
    );
    assert!(matches!(
        ledger.reserve(&replacement, now),
        Err(Error::Capacity)
    ));
    ledger
        .lifecycle(&make("drain-cancelled", Action::Drain), now)
        .unwrap();
    ledger
        .reconcile(
            &make("prove-cancelled", Action::Reconcile),
            now,
            &mut connector,
        )
        .unwrap();
    connector.presence = Some(Presence::Absent);
    assert_eq!(
        ledger
            .provision(
                &make("destroy-cancelled", Action::Destroy),
                now,
                &mut connector
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    assert_eq!(ledger.plan(&fresh, now).unwrap(), ["cloud"]);
    assert_eq!(
        ledger.reserve(&replacement, now).unwrap().phase,
        Phase::Reserved
    );
    let action = |nonce: &str, action| {
        authorize_intent(
            &policy,
            3,
            Intent {
                provider: "cloud".into(),
                shortage: fresh.shortage.clone(),
                nonce: nonce.into(),
                issued_at: now,
                expires_at: now + 100,
                action,
            },
            true,
        )
    };
    connector.presence = Some(Presence::Present(Resource {
        id: "evicted-vm".into(),
        units: 1,
    }));
    ledger
        .provision(
            &action("create-evicted", Action::Create),
            now,
            &mut connector,
        )
        .unwrap();
    ledger
        .lifecycle(&action("drain-evicted", Action::Drain), now)
        .unwrap();
    connector.presence = Some(Presence::Absent);
    let gone = ledger
        .reconcile(
            &action("find-evicted", Action::Reconcile),
            now,
            &mut connector,
        )
        .unwrap();
    assert_eq!(gone.phase, Phase::Absent);
    assert_eq!(gone.units, 0);
    assert_eq!(gone.resource.unwrap().id, "evicted-vm");
}

struct CheckingAdapter {
    expected_owner: Fence,
    expected_borrower: Fence,
    actor: String,
    grant_digest: [u8; 32],
    swap_evidence: bool,
}

impl Adapter for CheckingAdapter {
    fn provider(&self) -> &str {
        "cloud"
    }
    fn definition(&self) -> [u8; 32] {
        [5; 32]
    }
    fn apply(&mut self, _: &EffectRequest) -> Option<Observation> {
        panic!("inspection must never mutate")
    }
    fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
        assert_eq!(request.fence, self.expected_borrower);
        let inspection = request.inspection.as_ref().unwrap();
        assert_eq!(inspection.actor, self.actor);
        assert_eq!(inspection.grant_digest, self.grant_digest);
        let InspectionTarget::Managed { owner, resource } = &inspection.target else {
            panic!("managed owner required")
        };
        assert_eq!(*owner, self.expected_owner);
        assert_eq!(resource.id, "vm");
        assert_eq!(resource.units, 2);
        assert_eq!(request.resource.as_ref(), Some(resource));
        let mut evidence = inspection.clone();
        if self.swap_evidence {
            evidence.target = InspectionTarget::Managed {
                owner: request.fence.clone(),
                resource: resource.clone(),
            };
        }
        Some(Observation {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            presence: Presence::Drained(resource.clone()),
            inspection: Some(evidence),
        })
    }
}

#[test]
#[ignore = "profiles representative single-ledger reservation contention and cost"]
fn profile_256_reservations() {
    const NOW: u64 = 10;
    let (_dir, db) = fixture();
    let mut policy = policy();
    let spec = policy.providers.get_mut("cloud").unwrap();
    spec.max_concurrency = 256;
    spec.max_cost = 1280;
    let mut ledger = Ledger::create(&db, &policy).unwrap();
    let start = std::time::Instant::now();
    for index in 0..256 {
        let mut target = demand();
        target.shortage = format!("shortage-{index}");
        let request = authorize_intent(
            &policy,
            2,
            Intent {
                provider: "cloud".into(),
                shortage: target.shortage.clone(),
                nonce: format!("nonce-{index}"),
                issued_at: NOW - 1,
                expires_at: NOW + 90,
                action: Action::Reserve(target),
            },
            true,
        );
        ledger.reserve(&request, NOW).unwrap();
    }
    assert!(ledger.plan(&fresh_demand(), NOW).unwrap().is_empty());
    eprintln!(
        "256 signed reservations (including signing), saturation confirmed: {:?}",
        start.elapsed()
    );
}

#[test]
fn refuses_foreign_sidecar_and_policy_replacement() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, db) = fixture();
    let policy = policy();
    let sidecar = db.with_file_name("provider.sqlite-wal");
    std::fs::write(&sidecar, "foreign").unwrap();
    std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Ledger::create(&db, &policy).is_err());
    assert!(!db.exists());
    assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), "foreign");
    std::fs::remove_file(sidecar).unwrap();
    drop(Ledger::create(&db, &policy).unwrap());
    let mut foreign = policy.clone();
    foreign.generation += 1;
    assert!(Ledger::open(&db, &foreign).is_err());
    assert!(Ledger::open(&db, &policy).is_ok());
}

#[test]
fn environment_replays_and_releases_only_the_exact_assignment() {
    exercise_environment_rotation(32);
}

#[test]
#[ignore = "profiles more than 8,192 durable assignment rotations"]
fn profile_environment_rotation_beyond_receipt_limit() {
    exercise_environment_rotation(8_193);
}

fn exercise_environment_rotation(rotations: u32) {
    let (_temp, path) = fixture();
    let policy = policy();
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let key = EnvironmentCompatibility {
        project: "test".into(),
        trust_domain: "internal".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "linux-arm64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let env = ledger
        .register_environment(EnvironmentSpec {
            id: "env".into(),
            compatibility: key.clone(),
            slots: 1,
        })
        .unwrap();
    let request = EnvironmentReservation {
        environment: env.id.clone(),
        environment_generation: env.generation,
        compatibility: key,
        assignment: "task1".into(),
        assignment_generation: [5; 32],
    };
    drop(ledger);
    let barrier = std::sync::Barrier::new(2);
    let reserve = |index| {
        let mut ledger = Ledger::open(&path, &policy).unwrap();
        let mut competing = request.clone();
        competing.assignment = format!("task{index}");
        barrier.wait();
        ledger.reserve_environment(&competing)
    };
    let result = std::thread::scope(|scope| {
        let a = scope.spawn(|| reserve(1));
        let b = scope.spawn(|| reserve(2));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(result.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        result
            .iter()
            .filter(|r| matches!(r, Err(Error::Capacity)))
            .count(),
        1
    );
    let lease = result.into_iter().find_map(Result::ok).unwrap();
    let mut request = request;
    request.assignment = lease.assignment.clone();
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    assert_eq!(ledger.reserve_environment(&request).unwrap(), lease);
    let mut incompatible = request.clone();
    incompatible.compatibility.dependencies = [9; 32];
    assert!(matches!(
        ledger.reserve_environment(&incompatible),
        Err(Error::State)
    ));
    let mut next = request.clone();
    next.assignment_generation = [6; 32];
    assert!(matches!(
        ledger.reserve_environment(&next),
        Err(Error::Capacity)
    ));
    assert!(ledger.release_environment(&lease).unwrap());
    let replacement = ledger.reserve_environment(&next).unwrap();
    assert_eq!(replacement.slot, lease.slot);
    assert!(!ledger.release_environment(&lease).unwrap());
    assert!(matches!(
        ledger.reserve_environment(&request),
        Err(Error::Replay)
    ));
    assert!(matches!(
        ledger.retire_environment("env", env.generation),
        Err(Error::Capacity)
    ));
    assert!(ledger.release_environment(&replacement).unwrap());
    ledger.retire_environment("env", env.generation).unwrap();
    for index in 0..257 {
        let env = ledger
            .register_environment(EnvironmentSpec {
                id: format!("rotate-{index}"),
                compatibility: request.compatibility.clone(),
                slots: 1,
            })
            .unwrap();
        if index == 256 {
            for epoch in 1..=rotations {
                let mut generation = [0; 32];
                generation[..4].copy_from_slice(&epoch.to_le_bytes());
                let lease = ledger
                    .reserve_environment(&EnvironmentReservation {
                        environment: env.id.clone(),
                        environment_generation: env.generation,
                        compatibility: env.compatibility.clone(),
                        assignment: "rotation".into(),
                        assignment_generation: generation,
                    })
                    .unwrap();
                assert!(ledger.release_environment(&lease).unwrap());
            }
        }
        if index == 256 {
            drop(ledger);
            ledger = Ledger::open(&path, &policy).unwrap();
            let mut first_generation = [0; 32];
            first_generation[0] = 1;
            assert!(matches!(
                ledger.reserve_environment(&EnvironmentReservation {
                    environment: env.id.clone(),
                    environment_generation: env.generation,
                    compatibility: env.compatibility.clone(),
                    assignment: "rotation".into(),
                    assignment_generation: first_generation,
                }),
                Err(Error::Replay)
            ));
        }
        ledger.retire_environment(&env.id, env.generation).unwrap();
    }
    ledger.retire_environment("env", env.generation).unwrap();
    assert!(matches!(
        ledger.register_environment(EnvironmentSpec {
            id: "env".into(),
            compatibility: request.compatibility.clone(),
            slots: 1,
        }),
        Err(Error::State)
    ));
    assert!(ledger.environment("env").unwrap().is_none());
    assert!(matches!(
        ledger.reserve_environment(&next),
        Err(Error::State)
    ));
}

#[test]
fn long_environment_effect_blocks_only_its_slot_release() {
    use std::{sync::mpsc, time::Duration};

    let (_temp, path) = fixture();
    let policy = policy();
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let compatibility = EnvironmentCompatibility {
        project: "test".into(),
        trust_domain: "internal".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "linux-arm64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let env = ledger
        .register_environment(EnvironmentSpec {
            id: "env".into(),
            compatibility: compatibility.clone(),
            slots: 2,
        })
        .unwrap();
    let mut request = EnvironmentReservation {
        environment: env.id,
        environment_generation: env.generation,
        compatibility,
        assignment: "first".into(),
        assignment_generation: [5; 32],
    };
    let first = ledger.reserve_environment(&request).unwrap();
    request.assignment = "second".into();
    let second = ledger.reserve_environment(&request).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (finish_tx, finish_rx) = mpsc::channel();
    let (different_slot, release, effect) = std::thread::scope(|scope| {
        let first_lease = first.clone();
        let worker_path = &path;
        let worker_policy = &policy;
        let worker = scope.spawn(move || {
            let mut separate = Ledger::open(worker_path, worker_policy).unwrap();
            separate.with_active_environment(&first_lease, EnvironmentUse::Legacy, || {
                started_tx.send(()).unwrap();
                finish_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            })
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let different_slot = ledger.with_active_environment(
            &second,
            EnvironmentUse::Legacy,
            || "different slot worked",
        );
        let release = ledger.release_environment(&first);
        finish_tx.send(()).unwrap();
        (different_slot, release, worker.join().unwrap())
    });
    assert_eq!(different_slot.unwrap(), "different slot worked");
    assert!(matches!(release, Err(Error::Busy)));
    effect.unwrap();
    assert!(ledger.release_environment(&first).unwrap());
    assert!(
        ledger
            .with_active_environment(&first, EnvironmentUse::Legacy, || {
                panic!("released lease cannot act")
            })
            .is_err()
    );
    assert!(ledger.release_environment(&second).unwrap());

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "environment_effect_child"])
        .env("TIX_SLOT_TEST_LEDGER", &path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let marker = path.with_extension("ready");
    while !marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut third = request;
    third.assignment = "child".into();
    let lease = ledger.reserve_environment(&third);
    let collision = lease
        .as_ref()
        .ok()
        .map(|lease| ledger.release_environment(lease));
    let ready = marker.exists();
    let _ = child.kill();
    child.wait().unwrap();
    assert!(ready);
    assert!(matches!(collision, Some(Err(Error::Busy))));
    assert!(ledger.release_environment(&lease.unwrap()).unwrap());
    assert_eq!(
        std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".lock"))
            .count(),
        2
    );
}

#[test]
#[ignore = "started by the cross-process slot lock fixture"]
fn environment_effect_child() {
    let Some(path) = std::env::var_os("TIX_SLOT_TEST_LEDGER").map(std::path::PathBuf::from) else {
        return;
    };
    let mut ledger = Ledger::open(&path, &policy()).unwrap();
    let env = ledger.environment("env").unwrap().unwrap();
    let lease = ledger
        .reserve_environment(&EnvironmentReservation {
            environment: env.id,
            environment_generation: env.generation,
            compatibility: env.compatibility,
            assignment: "child".into(),
            assignment_generation: [5; 32],
        })
        .unwrap();
    ledger
        .with_active_environment(&lease, EnvironmentUse::Legacy, || {
            std::fs::write(path.with_extension("ready"), []).unwrap();
            use std::io::Read;
            std::io::stdin().read_exact(&mut [0]).unwrap();
        })
        .unwrap();
}

#[test]
fn exact_environment_cleanup_rejects_unsafe_evidence_and_recovers_after_restart() {
    let policy = policy();
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().canonicalize().unwrap().join("cleanup.db");
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let compatibility = EnvironmentCompatibility {
        project: policy.project.clone(),
        trust_domain: "trusted".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "arm64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let env = ledger
        .register_environment(EnvironmentSpec {
            id: "env".into(),
            compatibility: compatibility.clone(),
            slots: 1,
        })
        .unwrap();
    let reservation = EnvironmentReservation {
        environment: env.id,
        environment_generation: env.generation,
        compatibility,
        assignment: "work".into(),
        assignment_generation: [5; 32],
    };
    let lease = ledger
        .reserve_environment_for(&reservation, EnvironmentUse::Worktree)
        .unwrap();
    let host = public_key(&key(2)).unwrap();
    let binding = CleanupBinding {
        project: policy.project.clone(),
        lease: lease.clone(),
        mode: EnvironmentUse::Worktree,
        host: "host".into(),
        host_generation: 4,
        host_signer: host.clone(),
        task: "ticket".into(),
        claim_id: "a".repeat(64),
        claim_generation: "b".repeat(64),
    };
    let enrollment = sign_request(&key(1), binding.request(&policy.operator).unwrap()).unwrap();
    ledger
        .bind_environment_cleanup(&binding, &enrollment)
        .unwrap();
    assert!(ledger.release_environment(&lease).is_err());
    let good = CleanupEvidence {
        binding: binding.clone(),
        output_sha256: [6; 32],
        output_settled: true,
        grant_revoked: true,
        activity_settled: true,
        processes_stopped: true,
        workspace_clean: true,
        credentials_removed: true,
        sockets_removed: true,
        home_removed: true,
    };
    let sign = |evidence: CleanupEvidence| {
        let operator = sign_request(&key(1), evidence.request(&policy.operator).unwrap()).unwrap();
        let host = sign_request(&key(2), evidence.request(&host).unwrap()).unwrap();
        SignedCleanup {
            evidence,
            operator,
            host,
        }
    };
    for change in [
        CleanupEvidence {
            workspace_clean: false,
            ..good.clone()
        },
        CleanupEvidence {
            processes_stopped: false,
            ..good.clone()
        },
        CleanupEvidence {
            activity_settled: false,
            ..good.clone()
        },
        CleanupEvidence {
            grant_revoked: false,
            ..good.clone()
        },
        CleanupEvidence {
            output_settled: false,
            ..good.clone()
        },
        CleanupEvidence {
            binding: CleanupBinding {
                lease: EnvironmentLease {
                    environment_generation: [88; 32],
                    ..lease.clone()
                },
                ..binding.clone()
            },
            ..good.clone()
        },
    ] {
        assert!(
            ledger
                .settle_environment_cleanup(&sign(change), |_| panic!("unsafe cleanup"))
                .is_err()
        );
    }
    let wrong_claim = EnvironmentClaim {
        host: "other",
        task: &binding.task,
        claim_id: &binding.claim_id,
        generation: &binding.claim_generation,
    };
    assert!(
        ledger
            .with_bound_environment_claim(&lease, EnvironmentUse::Worktree, wrong_claim, || panic!(
                "wrong host"
            ))
            .is_err()
    );
    let exact = || EnvironmentClaim {
        host: &binding.host,
        task: &binding.task,
        claim_id: &binding.claim_id,
        generation: &binding.claim_generation,
    };
    ledger
        .with_bound_environment_claim(&lease, EnvironmentUse::Worktree, exact(), || ())
        .unwrap();
    assert!(
        ledger
            .with_bound_environment_claim(&lease, EnvironmentUse::Worktree, exact(), || panic!(
                "replayed execution"
            ))
            .is_err()
    );
    let never = NeverStartedCleanup {
        binding: binding.clone(),
        grant_revoked: true,
        activity_settled: true,
        resources_absent: true,
    };
    let operator_proof = sign_request(&key(1), never.request(&policy.operator).unwrap()).unwrap();
    let host_proof = sign_request(&key(2), never.request(&host).unwrap()).unwrap();
    assert!(
        ledger
            .release_never_started_environment(&never, &operator_proof, &host_proof)
            .is_err()
    );
    let settlement = CleanupSettlement {
        binding: binding.clone(),
        output_sha256: good.output_sha256,
        activity_settled: true,
        grant_revoked: true,
    };
    let proof = sign_request(&key(1), settlement.request(&policy.operator).unwrap()).unwrap();
    assert!(matches!(
        ledger.recover_environment_cleanup(&settlement, &proof, |_| false),
        Err(Error::Unknown)
    ));
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    ledger
        .recover_environment_cleanup(&settlement, &proof, |digest| digest == [6; 32])
        .unwrap();
    assert!(matches!(
        ledger.reserve_environment_for(
            &EnvironmentReservation {
                assignment: "next".into(),
                assignment_generation: [17; 32],
                ..reservation.clone()
            },
            EnvironmentUse::Worktree
        ),
        Err(Error::Capacity)
    ));
    let wrong_output = sign(CleanupEvidence {
        output_sha256: [19; 32],
        ..good.clone()
    });
    assert!(
        ledger
            .settle_environment_cleanup(&wrong_output, |_| panic!("wrong settlement"))
            .is_err()
    );
    let signed = sign(good);
    assert!(matches!(
        ledger.settle_environment_cleanup(&signed, |_| false),
        Err(Error::Unknown)
    ));
    assert!(
        ledger
            .with_active_environment(&lease, EnvironmentUse::Worktree, || panic!(
                "effect after settlement"
            ))
            .is_err()
    );
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    assert_eq!(
        ledger
            .settle_environment_cleanup(&signed, |digest| digest == [6; 32])
            .unwrap(),
        CleanupOutcome::Released
    );
    assert_eq!(
        ledger
            .settle_environment_cleanup(&signed, |_| panic!("replayed settled effect"))
            .unwrap(),
        CleanupOutcome::AlreadyReleased
    );
    assert!(matches!(
        ledger.reserve_environment_for(&reservation, EnvironmentUse::Worktree),
        Err(Error::Replay)
    ));
}

#[test]
fn terminal_abandonment_retires_the_guest_only_after_verified_disposal() {
    use std::os::unix::fs::PermissionsExt;
    let policy = policy();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().canonicalize().unwrap().join("abandon.db");
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let compatibility = EnvironmentCompatibility {
        project: policy.project.clone(),
        trust_domain: "trusted".into(),
        image: [1; 32],
        engine: "codex".into(),
        platform: "arm64".into(),
        toolchain: [2; 32],
        policy: [3; 32],
        dependencies: [4; 32],
    };
    let spec = EnvironmentSpec {
        id: "guest".into(),
        compatibility: compatibility.clone(),
        slots: 2,
    };
    let env = ledger.register_environment(spec.clone()).unwrap();
    let request = EnvironmentReservation {
        environment: env.id,
        environment_generation: env.generation,
        compatibility,
        assignment: "job".into(),
        assignment_generation: [5; 32],
    };
    let lease = ledger
        .reserve_environment_for(&request, EnvironmentUse::Worktree)
        .unwrap();
    let other = EnvironmentReservation {
        assignment: "other".into(),
        assignment_generation: [7; 32],
        ..request.clone()
    };
    let sibling = ledger
        .reserve_environment_for(&other, EnvironmentUse::Worktree)
        .unwrap();
    let host = public_key(&key(2)).unwrap();
    let binding = CleanupBinding {
        project: policy.project.clone(),
        lease: lease.clone(),
        mode: EnvironmentUse::Worktree,
        host: "host".into(),
        host_generation: 4,
        host_signer: host.clone(),
        task: "ticket".into(),
        claim_id: "a".repeat(64),
        claim_generation: "b".repeat(64),
    };
    let enrollment = sign_request(&key(1), binding.request(&policy.operator).unwrap()).unwrap();
    ledger
        .bind_environment_cleanup(&binding, &enrollment)
        .unwrap();
    let claim = EnvironmentClaim {
        host: &binding.host,
        task: &binding.task,
        claim_id: &binding.claim_id,
        generation: &binding.claim_generation,
    };
    ledger
        .with_bound_environment_claim(&lease, EnvironmentUse::Worktree, claim, || ())
        .unwrap();
    let evidence = AbandonedEnvironment {
        binding,
        grant_revoked: true,
        activity_settled: true,
        residual_authority_removed: true,
        guest_owner: Fence {
            project: policy.project.clone(),
            provider: "cloud".into(),
            generation: 1,
            shortage: "guest".into(),
            definition: [1; 32],
            token: [2; 32],
            host_key: "host".into(),
        },
    };
    let operator_proof =
        sign_request(&key(1), evidence.request(&policy.operator).unwrap()).unwrap();
    let host_proof = sign_request(&key(2), evidence.request(&host).unwrap()).unwrap();
    assert!(
        ledger
            .abandon_environment(&evidence, &operator_proof, &host_proof, || panic!(
                "sibling still holds guest custody"
            ))
            .is_err()
    );
    assert!(matches!(
        ledger.reserve_environment_for(
            &EnvironmentReservation {
                assignment: "before-disposal".into(),
                assignment_generation: [14; 32],
                ..request.clone()
            },
            EnvironmentUse::Worktree
        ),
        Err(Error::State)
    ));
    assert!(ledger.release_environment(&sibling).unwrap());
    let wrong_signer = sign_request(
        &key(3),
        evidence.request(&public_key(&key(3)).unwrap()).unwrap(),
    )
    .unwrap();
    assert!(
        ledger
            .abandon_environment(&evidence, &operator_proof, &wrong_signer, || panic!(
                "wrong host"
            ))
            .is_err()
    );
    assert!(matches!(
        ledger.abandon_environment(&evidence, &operator_proof, &host_proof, || false),
        Err(Error::Unknown)
    ));
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    let fresh = EnvironmentReservation {
        assignment: "fresh".into(),
        assignment_generation: [8; 32],
        ..other
    };
    assert!(matches!(
        ledger.reserve_environment_for(&fresh, EnvironmentUse::Worktree),
        Err(Error::State)
    ));
    assert_eq!(
        ledger
            .abandon_environment(&evidence, &operator_proof, &host_proof, || true)
            .unwrap(),
        CleanupOutcome::Released
    );
    assert!(ledger.environment("guest").unwrap().is_none());
    assert!(ledger.register_environment(spec).is_err());
    assert_eq!(
        ledger
            .abandon_environment(&evidence, &operator_proof, &host_proof, || panic!(
                "terminal effect replayed"
            ))
            .unwrap(),
        CleanupOutcome::AlreadyReleased
    );
}
