use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{FileExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::Instant,
};

use sha2::{Digest, Sha256};
use tixology_agent_localvm::{Observation, *};
use tixology_agent_provider::*;
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

#[path = "vm/fixture.rs"]
mod fixture;
use fixture::*;

#[path = "vm/profile.rs"]
mod profile;

#[test]
fn rejects_mount_escape_and_symlink() {
    let fixture = Fixture::new();
    let hypervisor = Sim::default();
    let mut definition = fixture.definition.clone();
    let export = definition.export_root.as_ref().unwrap();
    symlink(fixture.root.path().join("private"), export.join("alias")).unwrap();
    for path in [
        "../private",
        "/etc/passwd",
        ".",
        "..",
        "x/../input",
        "alias",
    ] {
        definition.mounts = vec![Mount {
            source: path.into(),
            target: "visible".into(),
            sha256: hash(b"operator-private"),
        }];
        let result =
            LocalVm::open(definition.clone(), hypervisor.clone()).and_then(|mut vm| vm.prepare());
        assert!(result.is_err(), "unexpectedly prepared {path}");
    }
    definition.mounts[0].source = "input".into();
    definition.export_root = Some(std::env::home_dir().unwrap().canonicalize().unwrap());
    assert!(
        LocalVm::open(definition, hypervisor)
            .unwrap()
            .prepare()
            .is_err()
    );
}

#[test]
fn verified_guest_boot_uses_only_readonly_snapshots_and_independent_enrollment() {
    let fixture = Fixture::new();
    let mut definition = fixture.definition.clone();
    definition.mounts.push(Mount {
        source: "input".into(),
        target: "fixture".into(),
        sha256: hash(b"explicit fixture export"),
    });
    let policy = fixture.policy(&definition);
    let mut ledger = fixture.ledger(&policy);
    let mut adapter = LocalVm::open(definition.clone(), Sim::default()).unwrap();
    assert_eq!(definition.network, Network::Disconnected);
    ledger
        .reserve(
            &auth(
                &policy,
                "job",
                "reserve",
                Action::Reserve(demand("job")),
                NOW,
            ),
            NOW,
        )
        .unwrap();
    let create = auth(&policy, "job", "create", Action::Create, NOW);
    assert!(ledger.provision(&create, NOW, &mut adapter).is_err());
    fs::write(&definition.image, b"tampered image").unwrap();
    assert!(adapter.prepare().is_err());
    fs::write(&definition.image, b"reviewed image").unwrap();
    adapter.prepare().unwrap();
    // The hypervisor sees only reviewed bytes, even if a trusted source path
    // is subsequently overwritten before dispatch.
    fs::write(
        definition.export_root.as_ref().unwrap().join("input"),
        b"operator-private",
    )
    .unwrap();
    let allocation = ledger.provision(&create, NOW, &mut adapter).unwrap();
    assert_eq!(allocation.phase, Phase::Created);
    let enrollment = Enrollment {
        fence: allocation.fence,
        resource_id: allocation.resource.unwrap().id,
        capabilities: ["linux".into()].into(),
        expires_at: 3_000,
    };
    let enrollment_action = auth(&policy, "job", "enroll", Action::Enroll, NOW);
    let mut swapped = enrollment.clone();
    swapped.fence.host_key = public_key(&key(6)).unwrap();
    let impostor = sign_request(&key(6), swapped.request().unwrap()).unwrap();
    assert!(
        ledger
            .enroll(&enrollment_action, NOW, &swapped, &impostor)
            .is_err()
    );
    let proof = sign_request(&key(4), enrollment.request().unwrap()).unwrap();
    ledger
        .enroll(&enrollment_action, NOW, &enrollment, &proof)
        .unwrap();
    assert_eq!(
        ledger
            .lifecycle(&auth(&policy, "job", "verify", Action::Verify, NOW), NOW)
            .unwrap()
            .phase,
        Phase::InUse
    );
    let vm = adapter.into_hypervisor();
    assert_eq!(vm.boots, 1);
    assert_eq!(vm.images, [b"reviewed image".to_vec()]);
    assert_eq!(
        vm.mounts,
        [(
            "/mnt/tix/fixture".to_owned(),
            b"explicit fixture export".to_vec()
        )]
    );
    assert!(
        !vm.mounts
            .iter()
            .any(|(_, bytes)| bytes == b"operator-private")
    );
    assert_eq!(
        fs::read(fixture.root.path().join("private")).unwrap(),
        b"operator-private"
    );
}

#[test]
fn reboot_finds_orphan_and_proves_only_scoped_guest_and_overlay_disposed() {
    let fixture = Fixture::new();
    let definition = fixture.definition.clone();
    let policy = fixture.policy(&definition);
    let mut ledger = fixture.ledger(&policy);
    let mut adapter = LocalVm::open(
        definition.clone(),
        Sim {
            lost_boot: true,
            ready: false,
            ..Sim::default()
        },
    )
    .unwrap();
    adapter.prepare().unwrap();
    let make = |nonce, action| auth(&policy, "job", nonce, action, NOW);
    ledger
        .reserve(&make("reserve", Action::Reserve(demand("job"))), NOW)
        .unwrap();
    assert!(matches!(
        ledger.provision(&make("create", Action::Create), NOW, &mut adapter),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    drop(ledger);
    let state = adapter.into_hypervisor();
    let original = state.guests.values().next().unwrap().clone();
    let mut foreign = original.clone();
    foreign.identity.id = "foreign-guest".into();
    foreign.identity.owner.token = [7; 32];
    foreign.identity.create_token = "foreign-token".into();
    foreign.identity.overlay = "tix-overlay-foreign-token".into();
    let mut rebooted = Sim::reboot(state);
    rebooted
        .guests
        .insert(foreign.identity.id.clone(), foreign.clone());
    rebooted.overlays.insert(foreign.identity.overlay.clone());
    let mut ledger = Ledger::open(&fixture.db, &policy).unwrap();
    // Reconciliation and teardown do not require original image access.
    fs::remove_file(&definition.image).unwrap();
    let mut adapter = LocalVm::open(definition.clone(), rebooted).unwrap();
    assert!(
        ledger
            .provision(&make("duplicate", Action::Create), NOW, &mut adapter)
            .is_err()
    );
    assert!(
        ledger
            .reconcile(&make("unready", Action::Reconcile), NOW, &mut adapter)
            .is_err()
    );
    let mut state = adapter.into_hypervisor();
    state
        .guests
        .get_mut(&original.identity.id)
        .unwrap()
        .boot_ready = true;
    state
        .guests
        .get_mut(&original.identity.id)
        .unwrap()
        .isolation
        .network = Network::Isolated {
        segment: "unreviewed".into(),
    };
    let mut adapter = LocalVm::open(definition.clone(), state).unwrap();
    assert!(
        ledger
            .reconcile(
                &make("unexpected-network", Action::Reconcile),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    let mut state = adapter.into_hypervisor();
    state
        .guests
        .get_mut(&original.identity.id)
        .unwrap()
        .isolation
        .network = Network::Disconnected;
    let mut adapter = LocalVm::open(definition.clone(), state).unwrap();
    let recovered = ledger
        .reconcile(&make("inventory", Action::Reconcile), NOW, &mut adapter)
        .unwrap();
    assert_eq!(recovered.phase, Phase::Created);
    let found = recovered.resource.unwrap();
    assert_eq!(found.id, original.identity.id);
    ledger
        .lifecycle(&make("cancel", Action::Cancel), NOW)
        .unwrap();
    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    let mut state = adapter.into_hypervisor();
    state.guests.get_mut(&found.id).unwrap().drained = true;
    let mut adapter = LocalVm::open(definition.clone(), state).unwrap();
    ledger
        .reconcile(&make("drained", Action::Reconcile), NOW, &mut adapter)
        .unwrap();
    let mut state = adapter.into_hypervisor();
    state.guests.get_mut(&found.id).unwrap().isolation.network = Network::Isolated {
        segment: "drift-after-drain".into(),
    };
    let mut adapter = LocalVm::open(definition.clone(), state).unwrap();
    assert!(matches!(
        ledger.provision(&make("dispose", Action::Destroy), NOW, &mut adapter),
        Err(tixology_agent_provider::Error::Unknown)
    ));
    let state = adapter.into_hypervisor();
    assert!(!state.guests.contains_key(&found.id));
    assert!(state.overlays.contains(&original.identity.overlay));
    // The omitted guest is still not terminal while its overlay survives
    // another host restart.
    drop(ledger);
    let mut ledger = Ledger::open(&fixture.db, &policy).unwrap();
    let mut adapter = LocalVm::open(definition.clone(), Sim::reboot(state)).unwrap();
    assert!(
        ledger
            .reconcile(
                &make("partial-dispose", Action::Reconcile),
                NOW,
                &mut adapter
            )
            .is_err()
    );
    let mut state = adapter.into_hypervisor();
    state.finish_disposal(&original);
    let mut adapter = LocalVm::open(definition, state).unwrap();
    assert_eq!(
        ledger
            .reconcile(&make("disposed", Action::Reconcile), NOW, &mut adapter)
            .unwrap()
            .phase,
        Phase::Absent
    );
    let state = adapter.into_hypervisor();
    assert_eq!(state.boots, 1);
    assert_eq!(state.disposals, [found.id]);
    assert_eq!(state.guests.get(&foreign.identity.id), Some(&foreign));
    assert!(state.overlays.contains(&foreign.identity.overlay));
}

#[test]
fn destructive_preflight_refuses_a_swapped_guest_ownership_record() {
    let fixture = Fixture::new();
    let policy = fixture.policy(&fixture.definition);
    let mut ledger = fixture.ledger(&policy);
    let mut adapter = LocalVm::open(fixture.definition.clone(), Sim::default()).unwrap();
    adapter.prepare().unwrap();
    let make = |nonce, action| auth(&policy, "job", nonce, action, NOW);
    ledger
        .reserve(&make("reserve", Action::Reserve(demand("job"))), NOW)
        .unwrap();
    let created = ledger
        .provision(&make("create", Action::Create), NOW, &mut adapter)
        .unwrap();
    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    let mut state = adapter.into_hypervisor();
    let id = created.resource.unwrap().id;
    state.guests.get_mut(&id).unwrap().drained = true;
    let mut adapter = LocalVm::open(fixture.definition.clone(), state).unwrap();
    ledger
        .reconcile(&make("drained", Action::Reconcile), NOW, &mut adapter)
        .unwrap();
    let mut state = adapter.into_hypervisor();
    state.guests.get_mut(&id).unwrap().identity.owner.token = [2; 32];
    let mut adapter = LocalVm::open(fixture.definition, state).unwrap();
    assert!(
        ledger
            .provision(&make("foreign-dispose", Action::Destroy), NOW, &mut adapter)
            .is_err()
    );
    assert!(adapter.into_hypervisor().disposals.is_empty());
}

#[test]
fn explicit_exports_cannot_be_inside_the_configured_home() {
    const CHILD: &str = "TIX_TEST_LOCAL_VM_CONFINED_EXPORTS";
    if std::env::var_os(CHILD).is_some() {
        let fixture = Fixture::new();
        let home = std::env::home_dir().unwrap();
        let mut definition = fixture.definition;
        let export = std::env::var_os("TIX_TEST_LOCAL_VM_REAL_HOME_EXPORT")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("export"));
        definition.export_root = Some(export);
        assert!(matches!(
            LocalVm::open(definition, Sim::default()).unwrap().prepare(),
            Err(tixology_agent_localvm::Error::Material)
        ));
        return;
    }
    let fixture = Fixture::new();
    let home = fixture.root.path().join("home");
    let export = home.join("export");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "explicit_exports_cannot_be_inside_the_configured_home",
        ])
        .env(CHILD, "1")
        .env("HOME", home);
    let child = command.output().unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );

    let real_home = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .unwrap()
        .unwrap()
        .dir
        .canonicalize()
        .unwrap();
    let real_export = tempfile::Builder::new()
        .prefix(".tix-vm-export-test-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(real_home)
        .unwrap();
    let child = command
        .env("TIX_TEST_LOCAL_VM_REAL_HOME_EXPORT", real_export.path())
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
}

#[test]
fn signed_synchronous_destroy_checks_quiescence_at_disposal() {
    for wake_before_disposal in [false, true] {
        let fixture = Fixture::new();
        let definition = fixture.definition.clone();
        let policy = fixture.policy(&definition);
        let mut ledger = fixture.ledger(&policy);
        let mut adapter = LocalVm::open(definition.clone(), Sim::default()).unwrap();
        adapter.prepare().unwrap();
        let make = |nonce, action| auth(&policy, "job", nonce, action, NOW);
        ledger
            .reserve(&make("reserve", Action::Reserve(demand("job"))), NOW)
            .unwrap();
        let created = ledger
            .provision(&make("create", Action::Create), NOW, &mut adapter)
            .unwrap();
        let resource = created.resource.unwrap();
        ledger
            .lifecycle(&make("drain", Action::Drain), NOW)
            .unwrap();
        let mut state = adapter.into_hypervisor();
        state.guests.get_mut(&resource.id).unwrap().drained = true;
        let mut adapter = LocalVm::open(definition.clone(), state).unwrap();
        ledger
            .reconcile(&make("drained", Action::Reconcile), NOW, &mut adapter)
            .unwrap();
        let mut state = adapter.into_hypervisor();
        state
            .guests
            .get_mut(&resource.id)
            .unwrap()
            .isolation
            .memory_mib += 1;
        state.synchronous_dispose = true;
        state.wake_before_disposal = wake_before_disposal;
        let mut adapter = LocalVm::open(definition, state).unwrap();
        let result = ledger.provision(&make("destroy", Action::Destroy), NOW, &mut adapter);
        let vm = adapter.into_hypervisor();
        if wake_before_disposal {
            assert!(matches!(
                result,
                Err(tixology_agent_provider::Error::Unknown)
            ));
            assert!(vm.disposals.is_empty());
            assert!(vm.guests.contains_key(&resource.id));
            assert_eq!(vm.overlays.len(), 1);
        } else {
            let disposed = result.unwrap();
            assert_eq!(disposed.phase, Phase::Absent);
            assert_eq!(disposed.resource, Some(resource.clone()));
            assert_eq!(vm.disposals, [resource.id]);
            assert!(vm.guests.is_empty() && vm.overlays.is_empty());
        }
    }
}
