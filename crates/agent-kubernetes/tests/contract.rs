#[allow(dead_code)]
mod support;

use tixology_agent_kubernetes::*;
use tixology_agent_provider::{Action, Error, Ledger, Phase};

use support::*;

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
    ledger
        .reserve(
            &auth(
                &policy,
                work,
                "reserve",
                Action::Reserve(demand(work, 4)),
                NOW,
            ),
            NOW,
        )
        .unwrap();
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
