#[allow(dead_code)]
mod support;

use tixology_agent_kubernetes::*;
use tixology_agent_provider::{Action, Allocation, Error, Ledger, Phase, Policy};

use support::*;

fn reserve(ledger: &mut Ledger, policy: &Policy, work: &str) -> Allocation {
    ledger
        .reserve(
            &auth(
                policy,
                work,
                "reserve",
                Action::Reserve(demand(work, 4)),
                NOW,
            ),
            NOW,
        )
        .unwrap()
}

#[test]
fn reviewed_definition_enforces_pinned_image_resources_and_namespace_rbac() {
    let valid = definition();
    let pin = valid.digest().unwrap();
    let mut altered = valid.clone();
    altered.image = "registry.example.test/worker:latest".into();
    assert!(altered.digest().is_err());
    let mut altered = valid.clone();
    altered.worker_account = "default".into();
    assert!(altered.digest().is_err());
    let mut altered = valid.clone();
    altered.namespace = "kube-system".into();
    assert!(altered.digest().is_err());
    let mut altered = valid.clone();
    altered.cpu_millis_per_unit = u32::MAX;
    assert!(altered.digest().is_err());
    let mut altered = valid.clone();
    altered.namespace = "other-allowed-namespace".into();
    assert!(Kubernetes::new(altered, pin, Cluster::default(), Scopes::default()).is_err());
    let [role, binding] = valid.controller_rbac().unwrap();
    assert_eq!(role["metadata"]["namespace"], valid.namespace);
    assert_eq!(
        role["rules"],
        serde_json::json!([{"apiGroups":[""],"resources":["pods"],"verbs":["create","get","delete"]}])
    );
    assert_eq!(binding["subjects"][0]["name"], valid.controller_account);
    assert_eq!(binding["subjects"][0]["namespace"], valid.namespace);
}

#[test]
fn lost_create_reply_reconciles_by_exact_name_and_distinguishes_missing() {
    let (_dir, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let pin = definition.digest().unwrap();
    let mut cluster = Cluster::default();
    cluster.drop_create = true;
    let mut adapter = Kubernetes::new(definition.clone(), pin, cluster, Scopes::default()).unwrap();
    let work = "shortage";
    reserve(&mut ledger, &policy, work);
    assert!(matches!(
        ledger.provision(
            &auth(&policy, work, "create", Action::Create, NOW),
            NOW,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation(work).unwrap().unwrap().phase,
        Phase::Creating
    );
    let (mut cluster, scopes) = adapter.into_transports();
    assert_eq!(cluster.creates.len(), 1);
    let create = &cluster.creates[0];
    assert_eq!(create.manifest["metadata"]["namespace"], "managed-workers");
    assert_eq!(create.manifest["spec"]["serviceAccountName"], "worker");
    assert_eq!(
        create.manifest["spec"]["automountServiceAccountToken"],
        false
    );
    assert_eq!(create.manifest["spec"]["restartPolicy"], "Never");
    let container = &create.manifest["spec"]["containers"][0];
    assert_eq!(
        container["resources"]["limits"],
        serde_json::json!({"cpu":"250m","memory":"128Mi","ephemeral-storage":"64Mi"})
    );
    assert_eq!(
        container["securityContext"]["capabilities"]["drop"],
        serde_json::json!(["ALL"])
    );
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(
        create.manifest["spec"]["securityContext"]["seccompProfile"]["type"],
        "RuntimeDefault"
    );

    let original = cluster.pods.remove(&create.lookup.address.name).unwrap();
    let mut adapter = Kubernetes::new(definition.clone(), pin, cluster, scopes).unwrap();
    assert!(matches!(
        ledger.reconcile(
            &auth(&policy, work, "missing", Action::Reconcile, NOW + 1),
            NOW + 1,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation(work).unwrap().unwrap().phase,
        Phase::Creating
    );
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    let (mut cluster, scopes) = adapter.into_transports();
    cluster
        .pods
        .insert(original.worker.address.name.clone(), original.clone());
    let mut adapter = Kubernetes::new(definition, pin, cluster, scopes).unwrap();
    let row = ledger
        .reconcile(
            &auth(&policy, work, "found", Action::Reconcile, NOW + 2),
            NOW + 2,
            &mut adapter,
        )
        .unwrap();
    assert_eq!(row.phase, Phase::Created);
    assert_eq!(row.resource.unwrap().id, original.worker.uid);
    let (cluster, _) = adapter.into_transports();
    assert_eq!(cluster.creates.len(), 1);
}

#[test]
fn expired_create_authority_and_exact_provision_cutoff_dispatch_nothing() {
    let (_dir, path) = fixture();
    let mut definition = definition();
    definition.provision_until_ms = NOW + 3_000;
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let pin = definition.digest().unwrap();
    let mut adapter = Kubernetes::new(
        definition.clone(),
        pin,
        Cluster::default(),
        Scopes::default(),
    )
    .unwrap();
    let work = "boundary";
    let reserved = reserve(&mut ledger, &policy, work);
    let expired = auth(&policy, work, "expired", Action::Create, NOW);
    assert!(expired.intent.expires_at < definition.provision_until_ms);
    assert!(matches!(
        ledger.provision(&expired, expired.intent.expires_at, &mut adapter),
        Err(Error::Authority)
    ));
    assert_eq!(ledger.allocation(work).unwrap(), Some(reserved.clone()));

    let cutoff = definition.provision_until_ms;
    let current = auth(&policy, work, "cutoff", Action::Create, cutoff - 1);
    assert!(matches!(
        ledger.provision(&current, cutoff, &mut adapter),
        Err(Error::Invalid)
    ));
    assert_eq!(ledger.allocation(work).unwrap(), Some(reserved));
    let (cluster, scopes) = adapter.into_transports();
    assert!(cluster.creates.is_empty());

    let mut adapter = Kubernetes::new(definition, pin, cluster, scopes).unwrap();
    assert_eq!(
        ledger
            .provision(&current, cutoff - 1, &mut adapter)
            .unwrap()
            .phase,
        Phase::Created
    );
    let (cluster, _) = adapter.into_transports();
    assert_eq!(cluster.creates.len(), 1);
}

#[test]
fn definitive_rejected_create_settles_after_cutoff_without_retry() {
    let (_dir, path) = fixture();
    let mut definition = definition();
    definition.provision_until_ms = NOW + 1;
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut cluster = Cluster::default();
    cluster.reject_create = true;
    let mut adapter = Kubernetes::new(
        definition.clone(),
        definition.digest().unwrap(),
        cluster,
        Scopes::default(),
    )
    .unwrap();
    let work = "denied-by-admission";
    reserve(&mut ledger, &policy, work);
    assert!(matches!(
        ledger.provision(
            &auth(&policy, work, "create", Action::Create, NOW),
            NOW,
            &mut adapter
        ),
        Err(Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation(work).unwrap().unwrap().phase,
        Phase::Creating
    );
    let settled = ledger
        .reconcile(
            &auth(&policy, work, "definitive", Action::Reconcile, NOW + 1),
            NOW + 1,
            &mut adapter,
        )
        .unwrap();
    assert_eq!(settled.phase, Phase::Absent);
    assert_eq!(settled.resource, None);
    let (cluster, _) = adapter.into_transports();
    assert_eq!(cluster.creates.len(), 1);
    assert!(cluster.pods.is_empty());
}

#[test]
fn observed_host_path_and_extra_container_each_invalidate_the_ready_projection() {
    let (_dir, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let pin = definition.digest().unwrap();
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let mut adapter = Kubernetes::new(
        definition.clone(),
        pin,
        Cluster::default(),
        Scopes::default(),
    )
    .unwrap();
    let work = "tampered";
    reserve(&mut ledger, &policy, work);
    let created = ledger
        .provision(
            &auth(&policy, work, "create", Action::Create, NOW),
            NOW,
            &mut adapter,
        )
        .unwrap();
    let worker = adapter.worker(&created).unwrap();
    let (mut cluster, scopes) = adapter.into_transports();
    let observed = cluster.pods.get_mut(&worker.address.name).unwrap();
    observed.status = PodStatus::Ready;
    let expected = observed.manifest.clone();
    let mut host_path = expected.clone();
    host_path["spec"]["volumes"][0] = serde_json::json!({"name":"work","hostPath":{"path":"/var/lib/fixture","type":"Directory"}});
    let mut extra_container = expected.clone();
    extra_container["spec"]["containers"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name":"sidecar","image":definition.image}));
    let mut adapter = Kubernetes::new(definition.clone(), pin, cluster, scopes).unwrap();
    assert_eq!(
        adapter.status(&ledger, work).unwrap(),
        WorkloadStatus::Present(PodStatus::Ready)
    );
    for manifest in [host_path, extra_container] {
        let (mut cluster, scopes) = adapter.into_transports();
        cluster.pods.get_mut(&worker.address.name).unwrap().manifest = manifest;
        adapter = Kubernetes::new(definition.clone(), pin, cluster, scopes).unwrap();
        assert!(matches!(adapter.status(&ledger, work), Err(Error::Unknown)));
    }
}
