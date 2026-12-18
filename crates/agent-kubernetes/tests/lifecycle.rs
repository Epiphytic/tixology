mod support;

use tixology_agent_kubernetes::*;
use tixology_agent_provider::*;
use tixology_identity::managed_authority::sign_request;

use support::*;

type Connector = Kubernetes<Cluster, Scopes>;

fn connector(definition: &Definition, cluster: Cluster, scopes: Scopes) -> Connector {
    Kubernetes::new(
        definition.clone(),
        definition.digest().unwrap(),
        cluster,
        scopes,
    )
    .unwrap()
}

fn configure(
    definition: &Definition,
    adapter: Connector,
    update: impl FnOnce(&mut Cluster, &mut Scopes),
) -> Connector {
    let (mut cluster, mut scopes) = adapter.into_transports();
    update(&mut cluster, &mut scopes);
    connector(definition, cluster, scopes)
}

fn action(policy: &Policy, worker: &Worker, verb: &str, effect: Action, now: u64) -> Authorization {
    let shortage = &worker.owner.shortage;
    auth(policy, shortage, &format!("{shortage}-{verb}"), effect, now)
}

fn provision(
    ledger: &mut Ledger,
    adapter: &mut Connector,
    policy: &Policy,
    id: &str,
    principal: u8,
    now: u64,
) -> Worker {
    ledger
        .reserve(
            &auth(
                policy,
                id,
                &format!("reserve-{id}"),
                Action::Reserve(demand(id, principal)),
                now,
            ),
            now,
        )
        .unwrap();
    let created = ledger
        .provision(
            &auth(policy, id, &format!("create-{id}"), Action::Create, now),
            now,
            adapter,
        )
        .unwrap();
    adapter.worker(&created).unwrap()
}

fn claim(worker: &Worker, digit: char) -> Claim {
    Claim {
        task: worker.owner.shortage.clone(),
        operation: format!("claim-{}", worker.uid),
        grant: format!("grant-{}", worker.uid),
        generation: digit.to_string().repeat(64),
        expires_at: NOW + 7_000,
    }
}

fn enroll(
    ledger: &mut Ledger,
    adapter: &mut Connector,
    policy: &Policy,
    worker: &Worker,
    principal: u8,
    now: u64,
) -> Result<Allocation> {
    let proof = Enrollment {
        fence: worker.owner.clone(),
        resource_id: worker.uid.clone(),
        capabilities: ["linux".into()].into(),
        expires_at: NOW + 8_000,
    };
    let signed = sign_request(&key(principal), proof.request().unwrap()).unwrap();
    adapter.enroll(
        ledger,
        &action(policy, worker, "enroll", Action::Enroll, now),
        &proof,
        &signed,
        now,
    )
}

fn set_status(
    cluster: &mut Cluster,
    worker: &Worker,
    status: PodStatus,
    stopped: bool,
    version: &str,
) {
    let pod = cluster.pods.get_mut(&worker.address.name).unwrap();
    pod.status = status;
    pod.execution_stopped = stopped;
    pod.resource_version = version.into();
}

fn retire(
    ledger: &Ledger,
    adapter: &mut Connector,
    worker: &Worker,
    now: u64,
    signer: u8,
) -> Result<()> {
    let retirement = Retirement {
        worker: worker.clone(),
        issued_at: now,
        expires_at: now + 500,
    };
    let signed = sign_request(&key(signer), retirement.request(&actor(signer)).unwrap()).unwrap();
    adapter.revoke(ledger, &retirement, &signed, now)
}

#[test]
fn exact_uid_and_manifest_reject_same_name_replacement_and_injected_privilege() {
    let (_dir, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut adapter = connector(&definition, Cluster::default(), Scopes::default());
    let worker = provision(&mut ledger, &mut adapter, &policy, "review", 4, NOW);
    let claim = claim(&worker, 'a');
    let mut adapter = configure(&definition, adapter, |cluster, scopes| {
        set_status(cluster, &worker, PodStatus::Ready, false, "2");
        assert!(scopes.install(&worker, claim.clone(), NOW + 8_000));
    });
    enroll(&mut ledger, &mut adapter, &policy, &worker, 4, NOW + 1).unwrap();
    ledger
        .lifecycle(
            &action(&policy, &worker, "verified", Action::Verify, NOW + 2),
            NOW + 2,
        )
        .unwrap();
    adapter
        .verify_claim(&ledger, &worker, &claim, NOW + 2)
        .unwrap();
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        cluster.pods.get_mut(&worker.address.name).unwrap().manifest["spec"]["containers"][0]["securityContext"]
            ["privileged"] = true.into();
    });
    assert!(matches!(
        adapter.verify_claim(&ledger, &worker, &claim, NOW + 3),
        Err(Error::Unknown)
    ));

    let replacement_uid = "same-name-different-uid";
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        cluster
            .pods
            .get_mut(&worker.address.name)
            .unwrap()
            .worker
            .uid = replacement_uid.into();
    });
    assert_eq!(
        adapter.status(&ledger, "review").unwrap(),
        WorkloadStatus::Replaced {
            uid: replacement_uid.into()
        }
    );
    let mut replacement = worker.clone();
    replacement.uid = replacement_uid.into();
    assert!(matches!(
        adapter.verify_claim(&ledger, &worker, &claim, NOW + 4),
        Err(Error::Authority)
    ));
    assert!(matches!(
        adapter.verify_claim(&ledger, &replacement, &claim, NOW + 4),
        Err(Error::Authority)
    ));
    ledger
        .lifecycle(
            &action(&policy, &worker, "drain", Action::Drain, NOW + 5),
            NOW + 5,
        )
        .unwrap();
    retire(&ledger, &mut adapter, &worker, NOW + 5, 1).unwrap();
    assert!(matches!(
        ledger.reconcile(
            &action(&policy, &worker, "wrong-uid", Action::Reconcile, NOW + 5),
            NOW + 5,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    let (cluster, scopes) = adapter.into_transports();
    assert!(cluster.deletes.is_empty());
    assert!(scopes.active.is_empty());
    assert_eq!(
        cluster.pods[&worker.address.name].worker.uid,
        replacement_uid
    );
}

#[test]
fn replacement_needs_fresh_enrollment_and_teardown_leaves_no_workloads_or_grants() {
    let (_dir, path) = fixture();
    let definition = definition();
    let mut policy = policy(&definition);
    policy.providers.insert(
        "static-fleet".into(),
        Provider {
            kind: Kind::Static,
            definition: [2; 32],
            features: Default::default(),
            capabilities: ["other-runtime".into()].into(),
            max_concurrency: 1,
            max_cost: 0,
            unit_cost: 0,
        },
    );
    policy.statics.push(StaticHost {
        provider: "static-fleet".into(),
        host: "existing-host".into(),
        units: 1,
        capabilities: ["other-runtime".into()].into(),
    });
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut static_job = demand("static-job", 7);
    static_job.capabilities = ["other-runtime".into()].into();
    let static_before = ledger
        .reserve(
            &auth_for(
                &policy,
                "static-fleet",
                "static-job",
                "reserve-static",
                Action::Reserve(static_job),
                NOW,
            ),
            NOW,
        )
        .unwrap();
    assert_eq!(
        static_before.reused_host.as_deref(),
        Some("static:existing-host")
    );

    let mut adapter = connector(&definition, Cluster::default(), Scopes::default());
    let original = provision(&mut ledger, &mut adapter, &policy, "first", 4, NOW + 1);
    assert_eq!(
        adapter.status(&ledger, "first").unwrap(),
        WorkloadStatus::Present(PodStatus::Pending)
    );
    let first_claim = claim(&original, 'a');
    let mut adapter = configure(&definition, adapter, |_, scopes| {
        assert!(scopes.install(&original, first_claim.clone(), NOW + 8_000))
    });
    assert!(matches!(
        enroll(&mut ledger, &mut adapter, &policy, &original, 4, NOW + 1),
        Err(Error::Authority)
    ));
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        set_status(cluster, &original, PodStatus::Ready, false, "2")
    });
    enroll(&mut ledger, &mut adapter, &policy, &original, 4, NOW + 2).unwrap();
    ledger
        .lifecycle(
            &action(&policy, &original, "verify", Action::Verify, NOW + 2),
            NOW + 2,
        )
        .unwrap();
    adapter
        .verify_claim(&ledger, &original, &first_claim, NOW + 2)
        .unwrap();
    assert!(matches!(
        retire(&ledger, &mut adapter, &original, NOW + 2, 1),
        Err(Error::Authority)
    ));

    let mut adapter = configure(&definition, adapter, |cluster, _| {
        set_status(cluster, &original, PodStatus::Evicted, false, "3")
    });
    assert_eq!(
        adapter.status(&ledger, "first").unwrap(),
        WorkloadStatus::Present(PodStatus::Evicted)
    );
    assert!(matches!(
        adapter.verify_claim(&ledger, &original, &first_claim, NOW + 3),
        Err(Error::Authority)
    ));
    ledger
        .lifecycle(
            &action(&policy, &original, "drain", Action::Drain, NOW + 3),
            NOW + 3,
        )
        .unwrap();
    assert!(matches!(
        retire(&ledger, &mut adapter, &original, NOW + 3, 4),
        Err(Error::Authority)
    ));
    retire(&ledger, &mut adapter, &original, NOW + 3, 1).unwrap();
    assert!(matches!(
        ledger.reconcile(
            &action(&policy, &original, "evicted", Action::Reconcile, NOW + 3),
            NOW + 3,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        set_status(cluster, &original, PodStatus::Terminating, false, "4");
    });
    assert_eq!(
        adapter.status(&ledger, "first").unwrap(),
        WorkloadStatus::Present(PodStatus::Terminating)
    );
    assert!(matches!(
        ledger.reconcile(
            &action(
                &policy,
                &original,
                "terminating",
                Action::Reconcile,
                NOW + 4
            ),
            NOW + 4,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        set_status(cluster, &original, PodStatus::Terminated, true, "5");
        cluster.drop_delete = true;
        cluster.hide_gone = true;
    });
    assert_eq!(
        ledger
            .reconcile(
                &action(&policy, &original, "stopped", Action::Reconcile, NOW + 5),
                NOW + 5,
                &mut adapter
            )
            .unwrap()
            .phase,
        Phase::Drained
    );
    assert!(matches!(
        ledger.provision(
            &action(&policy, &original, "delete", Action::Destroy, NOW + 5),
            NOW + 5,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    assert!(matches!(
        ledger.reconcile(
            &action(
                &policy,
                &original,
                "bare-missing",
                Action::Reconcile,
                NOW + 6
            ),
            NOW + 6,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation("first").unwrap().unwrap().phase,
        Phase::Destroying
    );
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        assert_eq!(
            cluster.deletes[0].options()["preconditions"],
            serde_json::json!({"uid": original.uid, "resourceVersion": "5"})
        );
        cluster.hide_gone = false;
        cluster.drop_delete = false;
    });
    assert_eq!(
        ledger
            .reconcile(
                &action(&policy, &original, "absent", Action::Reconcile, NOW + 7),
                NOW + 7,
                &mut adapter
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    assert_eq!(
        adapter.status(&ledger, "first").unwrap(),
        WorkloadStatus::Gone
    );

    let replacement = provision(
        &mut ledger,
        &mut adapter,
        &policy,
        "replacement",
        5,
        NOW + 8,
    );
    assert_ne!(original.uid, replacement.uid);
    assert_ne!(original.owner.host_key, replacement.owner.host_key);
    let new_claim = claim(&replacement, 'b');
    let mut adapter = configure(&definition, adapter, |cluster, scopes| {
        set_status(cluster, &replacement, PodStatus::Ready, false, "2");
        assert!(!scopes.install(&original, first_claim.clone(), NOW + 8_000));
        assert!(scopes.install(&replacement, new_claim.clone(), NOW + 8_000));
    });
    assert!(matches!(
        adapter.verify_claim(&ledger, &replacement, &first_claim, NOW + 8),
        Err(Error::Authority)
    ));
    enroll(&mut ledger, &mut adapter, &policy, &replacement, 5, NOW + 9).unwrap();
    ledger
        .lifecycle(
            &action(&policy, &replacement, "verify", Action::Verify, NOW + 9),
            NOW + 9,
        )
        .unwrap();
    assert!(matches!(
        adapter.verify_claim(&ledger, &replacement, &first_claim, NOW + 9),
        Err(Error::Authority)
    ));
    adapter
        .verify_claim(&ledger, &replacement, &new_claim, NOW + 9)
        .unwrap();
    ledger
        .lifecycle(
            &action(&policy, &replacement, "drain", Action::Drain, NOW + 10),
            NOW + 10,
        )
        .unwrap();
    let mut adapter = configure(&definition, adapter, |cluster, _| {
        set_status(cluster, &replacement, PodStatus::Terminated, true, "3")
    });
    assert!(matches!(
        ledger.reconcile(
            &action(
                &policy,
                &replacement,
                "grant-live",
                Action::Reconcile,
                NOW + 10
            ),
            NOW + 10,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    retire(&ledger, &mut adapter, &replacement, NOW + 10, 1).unwrap();
    retire(&ledger, &mut adapter, &replacement, NOW + 11, 1).unwrap();
    ledger
        .reconcile(
            &action(
                &policy,
                &replacement,
                "stopped",
                Action::Reconcile,
                NOW + 11,
            ),
            NOW + 11,
            &mut adapter,
        )
        .unwrap();
    assert_eq!(
        ledger
            .provision(
                &action(&policy, &replacement, "delete", Action::Destroy, NOW + 11),
                NOW + 11,
                &mut adapter
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    let (cluster, scopes) = adapter.into_transports();
    assert!(cluster.pods.is_empty());
    assert!(scopes.active.is_empty());
    assert_eq!(
        (cluster.creates.len(), cluster.deletes.len(), scopes.revokes),
        (2, 2, 2)
    );
    assert_eq!(
        ledger.allocation("static-job").unwrap().unwrap(),
        static_before
    );
}
