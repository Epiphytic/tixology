use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::Instant,
};
use tixology_agent_provider::{Adapter, Error, Feature, Phase};

#[path = "optional/cloud.rs"]
mod cloud;
#[path = "optional/kube.rs"]
mod kube;
#[path = "optional/tf.rs"]
mod tf;
#[path = "optional/vm.rs"]
mod vm;

fn lost(ledger: &mut Ledger, policy: &Policy, provider: &str, adapter: &mut impl Adapter) {
    let make = |suffix: &str, action| {
        signed(
            policy,
            provider,
            provider,
            &format!("{provider}-{suffix}"),
            action,
        )
    };
    assert!(matches!(
        ledger.provision(&make("create", Action::Create), NOW, adapter),
        Err(Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation(provider).unwrap().unwrap().phase,
        Phase::Creating
    );
    assert!(
        ledger
            .lifecycle(&make("cancel", Action::Cancel), NOW)
            .unwrap()
            .cancelled
    );
    assert!(matches!(
        ledger.provision(&make("retry", Action::Create), NOW, adapter),
        Err(Error::State)
    ));
}

fn settle(
    ledger: &mut Ledger,
    policy: &Policy,
    provider: &str,
    adapter: &mut impl Adapter,
    expected: Phase,
) {
    let proof = signed(
        policy,
        provider,
        provider,
        &format!("{provider}-settle"),
        Action::Reconcile,
    );
    let settled = ledger
        .reconcile(&proof, NOW, adapter)
        .unwrap_or_else(|error| panic!("{provider} reconciliation: {error}"));
    assert_eq!(settled.phase, expected);
    assert!(settled.cancelled);
}

fn run_matrix() {
    let files = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
        .unwrap();
    let image = files.path().join("approved-image");
    fs::write(&image, b"matrix image").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).unwrap();
    let cloud = cloud::definition();
    let kube = kube::definition();
    let vm = vm::definition(image);
    let tf = tf::definition();
    let mut policy = static_policy();
    policy.providers.extend([
        ("cloud".into(), cloud.provider().unwrap()),
        ("kube".into(), kube.provider().unwrap()),
        ("vm".into(), vm.provider().unwrap()),
        ("tf".into(), tf.provider().unwrap()),
    ]);
    let (_directory, path, mut ledger) = ledger(&policy);
    assert_eq!(ledger.discover().len(), 5);
    let expected = BTreeSet::from([Feature::Create, Feature::Destroy]);
    for provider in ["cloud", "kube", "vm", "tf"] {
        assert_eq!(ledger.discover()[provider].features, expected, "{provider}");
    }
    let mut cloud_adapter =
        tixology_agent_cloud::Cloud::new(cloud.clone(), cloud::Transport::default()).unwrap();
    let generic = demand("generic", "linux", 1);
    assert_eq!(ledger.plan(&generic, NOW).unwrap(), ["fleet"]);
    let steal = signed(
        &policy,
        "cloud",
        "generic",
        "static-first",
        Action::Reserve(generic.clone()),
    );
    assert!(matches!(
        cloud_adapter.reserve(&mut ledger, &steal, NOW),
        Err(Error::State)
    ));
    let static_choice = signed(
        &policy,
        "fleet",
        "generic",
        "static",
        Action::Reserve(generic),
    );
    assert_eq!(
        ledger
            .reserve(&static_choice, NOW)
            .unwrap()
            .reused_host
            .as_deref(),
        Some("static:existing")
    );

    let sparse = signed(
        &policy,
        "cloud",
        "sparse",
        "unsupported-size",
        Action::Reserve(demand("sparse", "cloud", 2)),
    );
    assert!(matches!(
        cloud_adapter.reserve(&mut ledger, &sparse, NOW),
        Err(Error::Invalid)
    ));
    assert!(ledger.allocation("sparse").unwrap().is_none());
    assert_eq!(ledger.reserve(&sparse, NOW).unwrap().phase, Phase::Reserved);
    let sparse_create = signed(&policy, "cloud", "sparse", "sparse-create", Action::Create);
    assert!(matches!(
        ledger.provision(&sparse_create, NOW, &mut cloud_adapter),
        Err(Error::Invalid)
    ));
    assert_eq!(
        ledger.allocation("sparse").unwrap().unwrap().phase,
        Phase::Reserved
    );
    let sparse_cancel = signed(&policy, "cloud", "sparse", "sparse-cancel", Action::Cancel);
    assert_eq!(
        ledger.lifecycle(&sparse_cancel, NOW).unwrap().phase,
        Phase::Absent
    );
    let cloud_reserve = signed(
        &policy,
        "cloud",
        "cloud",
        "cloud-reserve",
        Action::Reserve(demand("cloud", "cloud", 1)),
    );
    cloud_adapter
        .reserve(&mut ledger, &cloud_reserve, NOW)
        .unwrap();
    let mut wrong = signed(&policy, "cloud", "cloud", "cloud-wrong", Action::Create);
    wrong.grant = signed(&policy, "kube", "cloud", "wrong-grant", Action::Create).grant;
    wrong.signed = sign_request(&key(2), wrong.intent.request(&wrong.grant).unwrap()).unwrap();
    assert!(matches!(
        ledger.provision(&wrong, NOW, &mut cloud_adapter),
        Err(Error::Authority)
    ));
    let wrong_definition = tixology_agent_cloud::Definition {
        region: "different".into(),
        ..cloud
    };
    let mut drift =
        tixology_agent_cloud::Cloud::new(wrong_definition, cloud::Transport::default()).unwrap();
    let cloud_create = signed(&policy, "cloud", "cloud", "cloud-drift", Action::Create);
    assert!(matches!(
        ledger.provision(&cloud_create, NOW, &mut drift),
        Err(Error::Authority)
    ));
    assert_eq!(drift.into_api().creates, 0);

    let kube_pin = kube.digest().unwrap();
    let mut kube_adapter = tixology_agent_kubernetes::Kubernetes::new(
        kube,
        kube_pin,
        kube::Transport::default(),
        kube::Scopes,
    )
    .unwrap();
    let mut vm_adapter =
        tixology_agent_localvm::LocalVm::open(vm, vm::Transport::default()).unwrap();
    vm_adapter.prepare().unwrap();
    let transport = tf::Transport::new(&tf);
    let mut tf_adapter = tixology_agent_terraform::Terraform::open(tf.clone(), transport).unwrap();
    let mut tf_fence = None;
    for provider in ["kube", "vm", "tf"] {
        let reserve = signed(
            &policy,
            provider,
            provider,
            &format!("{provider}-reserve"),
            Action::Reserve(demand(provider, provider, 1)),
        );
        let row = ledger.reserve(&reserve, NOW).unwrap();
        if provider == "tf" {
            tf_fence = Some(row.fence);
        }
    }
    let missing_review = signed(&policy, "tf", "tf", "tf-no-review", Action::Create);
    assert!(matches!(
        ledger.provision(&missing_review, NOW, &mut tf_adapter),
        Err(Error::Invalid)
    ));
    assert_eq!(
        ledger.allocation("tf").unwrap().unwrap().phase,
        Phase::Reserved
    );
    tf_adapter
        .approve(tf::review(&tf, tf_fence.unwrap()))
        .unwrap();

    lost(&mut ledger, &policy, "cloud", &mut cloud_adapter);
    lost(&mut ledger, &policy, "kube", &mut kube_adapter);
    lost(&mut ledger, &policy, "vm", &mut vm_adapter);
    lost(&mut ledger, &policy, "tf", &mut tf_adapter);
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    settle(
        &mut ledger,
        &policy,
        "cloud",
        &mut cloud_adapter,
        Phase::Created,
    );
    settle(
        &mut ledger,
        &policy,
        "kube",
        &mut kube_adapter,
        Phase::Absent,
    );
    settle(&mut ledger, &policy, "vm", &mut vm_adapter, Phase::Absent);
    settle(&mut ledger, &policy, "tf", &mut tf_adapter, Phase::Absent);

    let late = ledger.allocation("cloud").unwrap().unwrap();
    let enrollment = tixology_agent_provider::Enrollment {
        fence: late.fence,
        resource_id: late.resource.unwrap().id,
        capabilities: demand("cloud", "cloud", 1).capabilities,
        expires_at: NOW + 500,
    };
    let signature = sign_request(&key(4), enrollment.request().unwrap()).unwrap();
    let action = signed(
        &policy,
        "cloud",
        "cloud",
        "cloud-late-enrollment",
        Action::Enroll,
    );
    assert!(matches!(
        ledger.enroll(&action, NOW, &enrollment, &signature),
        Err(Error::Authority)
    ));

    let mut cloud_transport = cloud_adapter.into_api();
    assert_eq!(cloud_transport.creates, 1);
    let (kube_transport, _) = kube_adapter.into_transports();
    assert_eq!(kube_transport.creates, 1);
    assert_eq!(vm_adapter.into_hypervisor().creates, 1);
    assert_eq!(tf_adapter.into_backend().applies, 1);
    cloud_transport.instance.as_mut().unwrap().drained = true;
    let mut cloud_adapter =
        tixology_agent_cloud::Cloud::new(cloud::definition(), cloud_transport).unwrap();
    let make = |nonce, action| signed(&policy, "cloud", "cloud", nonce, action);
    ledger
        .lifecycle(&make("cloud-drain", Action::Drain), NOW)
        .unwrap();
    ledger
        .reconcile(
            &make("cloud-drain-proof", Action::Reconcile),
            NOW,
            &mut cloud_adapter,
        )
        .unwrap();
    assert_eq!(
        ledger
            .provision(
                &make("cloud-delete", Action::Destroy),
                NOW,
                &mut cloud_adapter
            )
            .unwrap()
            .phase,
        Phase::Absent
    );
    assert_eq!(cloud_adapter.into_api().deletes, 1);
    assert_eq!(
        ledger.allocation("generic").unwrap().unwrap().phase,
        Phase::InUse
    );
}

#[test]
fn all_adapters_share_one_signed_ledger() {
    run_matrix();
}

#[test]
#[ignore = "profiles repeated simulated provider conformance"]
fn profile_provider_matrix() {
    let start = Instant::now();
    for _ in 0..5 {
        run_matrix();
    }
    eprintln!(
        "5 complete disposable provider matrices: {:?}",
        start.elapsed()
    );
}
