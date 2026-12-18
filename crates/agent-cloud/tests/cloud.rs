use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
    time::Instant,
};

use tixology_agent_cloud::*;
use tixology_agent_provider::*;
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

const NOW: u64 = 1_000;

fn secret(index: u64) -> String {
    format!("{index:064x}")
}

fn definition() -> Definition {
    Definition {
        provider: "cloud".into(),
        account: "fixture-account".into(),
        image: "image-immutable-123".into(),
        region: "fixture-west".into(),
        machines: BTreeMap::from([(1, "small".into()), (2, "medium".into())]),
        capabilities: BTreeSet::from(["linux".into()]),
        unit_cost: 5,
        max_instance_cost: 10,
        max_total_cost: 10,
        max_concurrency: 2,
        provision_until_ms: 2_000,
        instance_expiry_ms: 5_000,
        resize: true,
    }
}

fn policy(definition: &Definition) -> Policy {
    Policy {
        project: "project".into(),
        operator: public_key(&secret(1)).unwrap(),
        generation: 1,
        providers: [(definition.provider.clone(), definition.provider().unwrap())].into(),
        statics: vec![],
    }
}

fn signed(policy: &Policy, shortage: &str, nonce: &str, action: Action, now: u64) -> Authorization {
    let intent = Intent {
        provider: "cloud".into(),
        shortage: shortage.into(),
        nonce: nonce.into(),
        issued_at: now,
        expires_at: now + 1000,
        action,
    };
    let grant = sign_grant(
        &secret(1),
        Grant {
            issuer: policy.operator.clone(),
            recipient: public_key(&secret(2)).unwrap(),
            scope: intent.scope(&policy.project, policy.generation),
            permissions: [Permission::Provision].into(),
            issued_at: 1,
            expires_at: 100_000,
            parent: None,
        },
    )
    .unwrap();
    let signed = sign_request(&secret(2), intent.request(&grant).unwrap()).unwrap();
    Authorization {
        intent,
        grant,
        signed,
    }
}

fn demand(shortage: &str, units: u32) -> Demand {
    Demand {
        shortage: shortage.into(),
        capabilities: ["linux".into()].into(),
        units,
        host_key: public_key(&secret(4)).unwrap(),
    }
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::path::Path::new("/tmp").canonicalize().unwrap())
        .unwrap();
    let path = directory.path().join("cloud.sqlite");
    (directory, path)
}

#[derive(Default)]
struct Sim {
    instance: Option<Instance>,
    creates: Vec<Create>,
    deletes: Vec<Change>,
    lose_reply: bool,
    preflight_create_unknown: bool,
    lose_delete_reply: bool,
    lookup_delay_ms: u64,
    preflight_unknown: bool,
    terminal_not_executed: Option<String>,
    resizes: Vec<String>,
    lookups: Vec<Lookup>,
    definitive_absence: bool,
}

impl CloudApi for Sim {
    fn create(&mut self, request: &Create, deadline: Instant) -> Option<Snapshot> {
        assert!(deadline > Instant::now());
        self.creates.push(request.clone());
        if self.preflight_create_unknown {
            return None;
        }
        let instance = Instance {
            identity: Identity {
                id: "instance-uid".into(),
                fence: request.owner.clone(),
                create_token: request.token.clone(),
            },
            placement: request.placement.clone(),
            drained: false,
        };
        self.instance = Some(instance.clone());
        (!self.lose_reply).then(|| Snapshot {
            lookup: Lookup {
                account: request.placement.account.clone(),
                region: request.placement.region.clone(),
                owner: request.owner.clone(),
                key: LookupKey::CreateToken(request.token.clone()),
                operation: request.token.clone(),
                mode: LookupMode::Settle,
            },
            evidence: Evidence::Applied(Box::new(instance)),
        })
    }

    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Snapshot> {
        assert!(deadline > Instant::now());
        self.lookups.push(request.clone());
        if self.preflight_unknown && request.mode == LookupMode::Current {
            return None;
        }
        if self.lookup_delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.lookup_delay_ms));
        }
        let evidence = match &self.instance {
            _ if request.mode == LookupMode::Settle
                && self.terminal_not_executed.as_ref() == Some(&request.operation) =>
            {
                Evidence::NotExecuted
            }
            Some(instance)
                if request.mode == LookupMode::Settle
                    && (self
                        .creates
                        .iter()
                        .any(|record| record.token == request.operation)
                        || self.resizes.contains(&request.operation)) =>
            {
                Evidence::Applied(Box::new(instance.clone()))
            }
            Some(instance) => Evidence::Instance(Box::new(instance.clone())),
            None if self.definitive_absence => Evidence::Absent,
            None => return None,
        };
        Some(Snapshot {
            lookup: request.clone(),
            evidence,
        })
    }

    fn resize(
        &mut self,
        request: &Change,
        target: &Placement,
        deadline: Instant,
    ) -> Option<Snapshot> {
        assert!(deadline > Instant::now());
        assert_eq!(self.instance.as_ref(), Some(&request.expected));
        self.resizes.push(request.token.clone());
        let instance = Instance {
            placement: target.clone(),
            ..request.expected.clone()
        };
        self.instance = Some(instance.clone());
        Some(Snapshot {
            lookup: Lookup {
                account: target.account.clone(),
                region: target.region.clone(),
                owner: instance.identity.fence.clone(),
                key: LookupKey::Instance(instance.identity.id.clone()),
                mode: LookupMode::Settle,
                operation: request.token.clone(),
            },
            evidence: Evidence::Applied(Box::new(instance)),
        })
    }

    fn delete(&mut self, request: &Change, deadline: Instant) -> Option<Snapshot> {
        assert!(deadline > Instant::now());
        assert_eq!(self.instance.as_ref(), Some(&request.expected));
        let expected = &request.expected;
        self.deletes.push(request.clone());
        self.instance = None;
        self.definitive_absence = true;
        (!self.lose_delete_reply).then(|| Snapshot {
            lookup: Lookup {
                account: expected.placement.account.clone(),
                region: expected.placement.region.clone(),
                owner: expected.identity.fence.clone(),
                key: LookupKey::Instance(expected.identity.id.clone()),
                operation: request.token.clone(),
                mode: LookupMode::Settle,
            },
            evidence: Evidence::Absent,
        })
    }
}

#[test]
fn expired_cloud_definition_does_not_advance_create_intent() {
    let (_directory, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let make = |nonce, action, now| signed(&policy, "work", nonce, action, now);
    ledger
        .reserve(
            &make("reserve", Action::Reserve(demand("work", 1)), NOW),
            NOW,
        )
        .unwrap();
    let mut cloud = Cloud::new(definition, Sim::default()).unwrap();
    assert!(
        ledger
            .provision(&make("expired", Action::Create, 2_000), 2_000, &mut cloud)
            .is_err()
    );
    assert_eq!(
        ledger.allocation("work").unwrap().unwrap().phase,
        Phase::Reserved
    );
    assert!(cloud.into_api().creates.is_empty());
}

fn held_cloud(ledger: &mut Ledger, policy: &Policy, cloud: &mut Cloud<Sim>) -> Allocation {
    let make = |nonce, action| signed(policy, "work", nonce, action, NOW);
    ledger
        .reserve(&make("reserve", Action::Reserve(demand("work", 1))), NOW)
        .unwrap();
    let created = ledger
        .provision(&make("create", Action::Create), NOW, cloud)
        .unwrap();
    assert_eq!(created.phase, Phase::Created);
    let enrollment = Enrollment {
        fence: created.fence,
        resource_id: created.resource.unwrap().id,
        capabilities: ["linux".into()].into(),
        expires_at: 4_000,
    };
    let too_long = Enrollment {
        expires_at: 5_001,
        ..enrollment.clone()
    };
    let overrun = sign_request(&secret(4), too_long.request().unwrap()).unwrap();
    assert!(
        ledger
            .enroll(
                &make("late-expiry", Action::Enroll),
                NOW,
                &too_long,
                &overrun
            )
            .is_err()
    );
    let proof = sign_request(&secret(4), enrollment.request().unwrap()).unwrap();
    ledger
        .enroll(&make("enroll", Action::Enroll), NOW, &enrollment, &proof)
        .unwrap();
    ledger
        .lifecycle(&make("verify", Action::Verify), NOW)
        .unwrap()
}

#[test]
fn cloud_timeout_reopen_reconciles_create_and_delete_without_second_dispatch() {
    let (_directory, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let make = |nonce, action| signed(&policy, "work", nonce, action, NOW);
    let reserve = ledger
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
    assert!(matches!(
        ledger.provision(&make("create", Action::Create), NOW, &mut cloud),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    let mut transport = cloud.into_api();
    let create = &transport.creates[0];
    assert_eq!(create.owner, reserve.fence);
    assert_eq!(create.placement.account, "fixture-account");
    assert_eq!(create.placement.region, "fixture-west");
    assert_eq!(create.placement.image, "image-immutable-123");
    assert_eq!(create.placement.machine, "small");
    assert_eq!(create.placement.expires_at_ms, 5_000);
    let token = create.token.clone();
    transport.instance.as_mut().unwrap().identity.create_token = "other-operation".into();
    let mut cloud = Cloud::new(definition.clone(), transport).unwrap();
    assert!(
        ledger
            .reconcile(&make("bad-inventory", Action::Reconcile), NOW, &mut cloud)
            .is_err()
    );
    let mut transport = cloud.into_api();
    transport.instance.as_mut().unwrap().identity.create_token = token;
    let mut cloud = Cloud::new(definition.clone(), transport).unwrap();
    assert!(
        ledger
            .provision(&make("retry-create", Action::Create), NOW, &mut cloud)
            .is_err()
    );
    assert_eq!(
        ledger
            .reconcile(&make("inventory", Action::Reconcile), NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Created
    );

    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    let mut transport = cloud.into_api();
    transport.instance.as_mut().unwrap().drained = true;
    transport.lose_delete_reply = true;
    let mut cloud = Cloud::new(definition, transport).unwrap();
    assert_eq!(
        ledger
            .reconcile(&make("drain-proof", Action::Reconcile), NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Drained
    );
    assert!(matches!(
        ledger.provision(&make("delete", Action::Destroy), NOW, &mut cloud),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    assert!(
        ledger
            .provision(&make("retry-delete", Action::Destroy), NOW, &mut cloud)
            .is_err()
    );
    assert_eq!(
        ledger
            .reconcile(&make("deletion-proof", Action::Reconcile), NOW, &mut cloud)
            .unwrap()
            .phase,
        Phase::Absent
    );
    let transport = cloud.into_api();
    assert_eq!(transport.creates.len(), 1);
    assert_eq!(transport.deletes.len(), 1);
}

#[test]
fn cloud_refuses_foreign_delete_after_exact_drain_and_checks_budget() {
    let (_directory, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let denied = signed(
        &policy,
        "too-large",
        "budget",
        Action::Reserve(demand("too-large", 3)),
        NOW,
    );
    assert!(matches!(
        ledger.reserve(&denied, NOW),
        Err(tixology_agent_provider::Error::Capacity)
    ));
    let mut cloud = Cloud::new(definition.clone(), Sim::default()).unwrap();
    held_cloud(&mut ledger, &policy, &mut cloud);
    let make = |nonce, action| signed(&policy, "work", nonce, action, NOW);
    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    let mut api = cloud.into_api();
    api.instance.as_mut().unwrap().drained = true;
    let mut cloud = Cloud::new(definition.clone(), api).unwrap();
    ledger
        .reconcile(&make("drained", Action::Reconcile), NOW, &mut cloud)
        .unwrap();
    let mut api = cloud.into_api();
    api.instance.as_mut().unwrap().identity.fence.token = [99; 32];
    let mut cloud = Cloud::new(definition, api).unwrap();
    assert!(matches!(
        ledger.provision(&make("destroy-foreign", Action::Destroy), NOW, &mut cloud),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    assert!(
        ledger
            .reconcile(&make("foreign-proof", Action::Reconcile), NOW, &mut cloud)
            .is_err()
    );
    assert!(cloud.into_api().deletes.is_empty());
}

#[test]
fn borrowed_instance_eviction_holds_on_inventory_miss_then_tombstones_both() {
    let (_directory, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut cloud = Cloud::new(definition.clone(), Sim::default()).unwrap();
    held_cloud(&mut ledger, &policy, &mut cloud);
    let make = |nonce, action| signed(&policy, "work", nonce, action, NOW);
    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    let mut api = cloud.into_api();
    api.instance.as_mut().unwrap().drained = true;
    let mut cloud = Cloud::new(definition.clone(), api).unwrap();
    ledger
        .reconcile(&make("drained", Action::Reconcile), NOW, &mut cloud)
        .unwrap();
    ledger
        .provision(
            &make("resize", Action::Resize { units: 2 }),
            NOW,
            &mut cloud,
        )
        .unwrap();
    ledger
        .lifecycle(&make("release", Action::Release), NOW)
        .unwrap();

    let borrower = |nonce, action| signed(&policy, "borrower", nonce, action, NOW);
    assert_eq!(
        ledger
            .reserve(
                &borrower("borrow", Action::Reserve(demand("borrower", 2))),
                NOW
            )
            .unwrap()
            .reused_host
            .as_deref(),
        Some("managed:work")
    );
    ledger
        .lifecycle(&borrower("drain-borrow", Action::Drain), NOW)
        .unwrap();
    let mut api = cloud.into_api();
    api.instance = None;
    let mut cloud = Cloud::new(definition.clone(), api).unwrap();
    assert!(
        ledger
            .reconcile(
                &borrower("empty-inventory", Action::Reconcile),
                NOW,
                &mut cloud
            )
            .is_err()
    );
    assert_eq!(
        ledger.allocation("work").unwrap().unwrap().phase,
        Phase::Ready
    );
    assert_eq!(
        ledger.allocation("borrower").unwrap().unwrap().phase,
        Phase::Draining
    );
    let mut api = cloud.into_api();
    api.definitive_absence = true;
    let mut cloud = Cloud::new(definition, api).unwrap();
    assert_eq!(
        ledger
            .reconcile(
                &borrower("provider-tombstone", Action::Reconcile),
                NOW,
                &mut cloud
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    let owner = ledger.allocation("work").unwrap().unwrap();
    assert_eq!(owner.phase, Phase::Absent);
    assert_eq!(owner.resource.unwrap().id, "instance-uid");
    assert_eq!(owner.units, 0);
    assert!(cloud.into_api().deletes.is_empty());
}

#[test]
fn a_late_api_response_does_not_confirm_drain() {
    let (_directory, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut cloud = Cloud::new(definition.clone(), Sim::default()).unwrap();
    held_cloud(&mut ledger, &policy, &mut cloud);
    let drain = signed(&policy, "work", "drain", Action::Drain, NOW);
    ledger.lifecycle(&drain, NOW).unwrap();
    let mut api = cloud.into_api();
    api.instance.as_mut().unwrap().drained = true;
    api.lookup_delay_ms = 20;
    let mut cloud = Cloud::new(definition, api).unwrap();
    let mut lookup = signed(&policy, "work", "short-deadline", Action::Reconcile, NOW);
    lookup.intent.expires_at = NOW + 2;
    lookup.signed =
        sign_request(&secret(2), lookup.intent.request(&lookup.grant).unwrap()).unwrap();
    assert!(matches!(
        ledger.reconcile(&lookup, NOW, &mut cloud),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation("work").unwrap().unwrap().phase,
        Phase::Draining
    );
}

#[path = "cloud/profile.rs"]
mod profile;

#[path = "cloud/reconciliation.rs"]
mod reconciliation;
