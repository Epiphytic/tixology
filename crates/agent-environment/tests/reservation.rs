use std::{io::Read, os::unix::fs::PermissionsExt};

use sha2::{Digest, Sha256};
use tixology_agent_cache::{Cache, Key, Kind as MaterialKind, Material};
use tixology_agent_environment::{Isolation, ReservedAssignment};
use tixology_agent_provider::{
    EnvironmentCompatibility, EnvironmentReservation, EnvironmentSpec, Kind, Ledger, Policy,
    Provider,
};

#[test]
fn cache_preparation_inherits_reservation_scope_and_custody() {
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
                definition: [1; 32],
                features: Default::default(),
                capabilities: Default::default(),
                max_concurrency: 1,
                max_cost: 0,
                unit_cost: 0,
            },
        )]
        .into(),
        statics: vec![],
    };
    let path = dir.path().canonicalize().unwrap().join("ledger");
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let compatibility = EnvironmentCompatibility {
        project: policy.project.clone(),
        trust_domain: "trusted".into(),
        image: [2; 32],
        engine: "engine".into(),
        platform: "arm64".into(),
        toolchain: [3; 32],
        policy: [4; 32],
        dependencies: [5; 32],
    };
    let env = ledger
        .register_environment(EnvironmentSpec {
            id: "test".into(),
            compatibility: compatibility.clone(),
            slots: 2,
        })
        .unwrap();
    let request = EnvironmentReservation {
        environment: env.id,
        environment_generation: env.generation,
        compatibility,
        assignment: "task".into(),
        assignment_generation: [6; 32],
    };
    assert!(ReservedAssignment::reserve(&mut ledger, &request, Isolation::Vm).is_err());
    assert!(ReservedAssignment::reserve(&mut ledger, &request, Isolation::Process).is_err());
    let assign = ReservedAssignment::reserve(&mut ledger, &request, Isolation::Container).unwrap();
    let cache = Cache::open(dir.path()).unwrap();
    let mut key = Key {
        project: "other",
        trust_domain: "trusted",
        architecture: "arm64",
        toolchain: [3; 32],
        lockfile: [5; 32],
        kind: MaterialKind::Dependencies,
    };
    let material = Material {
        size: 3,
        sha256: Sha256::digest(b"abc").into(),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    assert!(
        assign
            .prepare(&mut ledger, &cache, &key, &material, deadline, |_| panic!(
                "scope rejected before fill"
            ))
            .is_err()
    );
    key.project = "project";
    let first = assign
        .prepare(&mut ledger, &cache, &key, &material, deadline, |out| {
            out.write_all(b"abc")
        })
        .unwrap();
    assert!(!first.hit);
    let mut second = assign
        .prepare(&mut ledger, &cache, &key, &material, deadline, |_| {
            panic!("already filled")
        })
        .unwrap();
    assert!(second.hit);
    let mut bytes = Vec::new();
    second.file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"abc");
    drop(ledger);
    let mut ledger = Ledger::open(&path, &policy).unwrap();
    assign.revalidate(&mut ledger).unwrap();
    assert!(ledger.release_environment(assign.lease()).unwrap());
    assert!(assign.revalidate(&mut ledger).is_err());
    assert!(
        assign
            .prepare(&mut ledger, &cache, &key, &material, deadline, |_| panic!(
                "released lease"
            ))
            .is_err()
    );
}

#[test]
fn vm_reservations_consume_the_guest_and_cannot_be_replayed_with_weaker_mode() {
    use tixology_agent_provider::EnvironmentUse;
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
                definition: [1; 32],
                features: Default::default(),
                capabilities: Default::default(),
                max_concurrency: 1,
                max_cost: 0,
                unit_cost: 0,
            },
        )]
        .into(),
        statics: vec![],
    };
    let path = dir.path().canonicalize().unwrap().join("ledger");
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let compatibility = EnvironmentCompatibility {
        project: policy.project.clone(),
        trust_domain: "trusted".into(),
        image: [2; 32],
        engine: "engine".into(),
        platform: "arm64".into(),
        toolchain: [3; 32],
        policy: [4; 32],
        dependencies: [5; 32],
    };
    let mut request = EnvironmentReservation {
        environment: String::new(),
        environment_generation: [0; 32],
        compatibility,
        assignment: "task".into(),
        assignment_generation: [6; 32],
    };
    let used = ledger
        .register_environment(EnvironmentSpec {
            id: "used".into(),
            compatibility: request.compatibility.clone(),
            slots: 1,
        })
        .unwrap();
    request.environment = used.id;
    request.environment_generation = used.generation;
    let process = ReservedAssignment::reserve(&mut ledger, &request, Isolation::Process).unwrap();
    assert!(ledger.release_environment(process.lease()).unwrap());
    request.assignment_generation[0] += 1;
    assert!(ReservedAssignment::reserve(&mut ledger, &request, Isolation::Vm).is_err());

    for id in ["first", "second"] {
        let env = ledger
            .register_environment(EnvironmentSpec {
                id: id.into(),
                compatibility: request.compatibility.clone(),
                slots: 1,
            })
            .unwrap();
        request.environment = env.id;
        request.environment_generation = env.generation;
        let vm = ReservedAssignment::reserve(&mut ledger, &request, Isolation::Vm).unwrap();
        assert!(ReservedAssignment::reserve(&mut ledger, &request, Isolation::Container).is_err());
        assert_eq!(
            vm.lease(),
            ReservedAssignment::reserve(&mut ledger, &request, Isolation::Vm)
                .unwrap()
                .lease()
        );
        assert!(ledger.release_environment(vm.lease()).unwrap());
        assert!(
            ledger
                .with_active_environment(vm.lease(), EnvironmentUse::Vm, || panic!(
                    "released lease"
                ))
                .is_err()
        );
        drop(ledger);
        ledger = Ledger::open(&path, &policy).unwrap();
        request.assignment_generation[0] += 1;
        assert!(ReservedAssignment::reserve(&mut ledger, &request, Isolation::Vm).is_err());
        assert!(ReservedAssignment::reserve(&mut ledger, &request, Isolation::Container).is_err());
    }
}
