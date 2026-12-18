use tixology_agent_host::*;
use tixology_identity::public_key;

fn secret(seed: u8) -> String {
    format!("{seed:064x}")
}

fn enrollment(seed: u8, id: &str, account: &str, os: Os, arch: Arch) -> Enrollment {
    Enrollment {
        project: "fleet".into(),
        host: HostSpec {
            id: id.into(),
            dedicated_account: account.into(),
            public_key: public_key(&secret(seed)).unwrap(),
            os,
            arch,
            maximum: Budget {
                slots: 4,
                cpu_millis: 4000,
                memory_mib: 4096,
            },
            sandboxes: [Sandbox::Container].into(),
            runtimes: [(Runtime::Codex, "1.0".into())].into(),
            capabilities: [Capability::Build, Capability::Test].into(),
            operations: [
                Operation::Admit,
                Operation::Drain,
                Operation::Maintain,
                Operation::Return,
                Operation::Retire,
            ]
            .into(),
        },
    }
}

#[test]
fn enrollment_accepts_only_pinned_operator_and_distinct_host_identities() {
    let mut registry = Registry::new("fleet", &public_key(&secret(1)).unwrap()).unwrap();
    let mac = enrollment(2, "mac", "runner-mac", Os::Macos, Arch::Aarch64);
    let linux = enrollment(3, "linux", "runner-linux", Os::Linux, Arch::X86_64);
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(2), mac.clone()).unwrap()),
        Err(Error::Signature)
    );
    registry
        .enroll(&sign_enrollment(&secret(1), mac.clone()).unwrap())
        .unwrap();
    registry
        .enroll(&sign_enrollment(&secret(1), linux.clone()).unwrap())
        .unwrap();
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(1), mac.clone()).unwrap()),
        Err(Error::Conflict)
    );
    let mut reused = linux;
    reused.host.id = "other".into();
    reused.host.public_key = public_key(&secret(4)).unwrap();
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(1), reused.clone()).unwrap()),
        Err(Error::Conflict)
    );
    reused.host.dedicated_account = "runner-other".into();
    reused.host.public_key = mac.host.public_key;
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(1), reused).unwrap()),
        Err(Error::Conflict)
    );
}

fn provision() -> (Registry, Enrollment, Enrollment) {
    let mut registry = Registry::new("fleet", &public_key(&secret(1)).unwrap()).unwrap();
    let mac = enrollment(2, "mac", "runner-mac", Os::Macos, Arch::Aarch64);
    let linux = enrollment(3, "linux", "runner-linux", Os::Linux, Arch::X86_64);
    for record in [&mac, &linux] {
        registry
            .enroll(&sign_enrollment(&secret(1), record.clone()).unwrap())
            .unwrap();
    }
    (registry, mac, linux)
}

fn capacity(host: &Enrollment, generation: u64, sequence: u64, at: u64) -> Capacity {
    Capacity {
        project: host.project.clone(),
        host: host.host.id.clone(),
        generation,
        sequence,
        issued_at: at,
        expires_at: at + 60,
        total: host.host.maximum,
    }
}

fn lifecycle(host: &Enrollment, generation: u64, sequence: u64, operation: Operation) -> Lifecycle {
    Lifecycle {
        project: host.project.clone(),
        host: host.host.id.clone(),
        generation,
        sequence,
        operation,
        issued_at: 110,
        expires_at: 170,
    }
}

fn requirement(host: &Enrollment, slots: u16) -> Requirement {
    Requirement {
        budget: Budget {
            slots,
            cpu_millis: 1000 * u32::from(slots),
            memory_mib: 1024 * u32::from(slots),
        },
        os: host.host.os.clone(),
        arch: host.host.arch.clone(),
        sandbox: Sandbox::Container,
        runtime: Runtime::Codex,
        capabilities: [Capability::Build].into(),
    }
}

#[test]
fn signed_capacity_checks_identity_budget_time_and_sequence_on_both_hosts() {
    let (mut registry, mac, linux) = provision();
    let report = capacity(&mac, 1, 1, 100);
    let signed = sign_capacity(&secret(2), report.clone()).unwrap();
    assert_eq!(registry.available("mac", 100), Err(Error::Stale));
    assert_eq!(
        registry.update_capacity(&sign_capacity(&secret(3), report.clone()).unwrap(), 100),
        Err(Error::Signature)
    );
    assert_eq!(registry.update_capacity(&signed, 99), Err(Error::Clock));
    assert_eq!(registry.update_capacity(&signed, 160), Err(Error::Expired));
    let mut tampered = signed.clone();
    tampered.value.total.slots = 2;
    assert_eq!(
        registry.update_capacity(&tampered, 100),
        Err(Error::Signature)
    );
    let mut corrupt_signature = signed.clone();
    corrupt_signature
        .authorization
        .signature
        .replace_range(..1, "z");
    assert_eq!(
        registry.update_capacity(&corrupt_signature, 100),
        Err(Error::Signature)
    );
    let mut wrong_project = report.clone();
    wrong_project.project = "other".into();
    assert_eq!(
        registry.update_capacity(&sign_capacity(&secret(2), wrong_project).unwrap(), 100),
        Err(Error::Scope)
    );
    let mut too_long = report.clone();
    too_long.expires_at = too_long.issued_at + MAX_TTL_MS + 1;
    assert_eq!(
        registry.update_capacity(&sign_capacity(&secret(2), too_long).unwrap(), 100),
        Err(Error::Clock)
    );
    let mut oversized = report.clone();
    oversized.total.memory_mib += 1;
    assert_eq!(
        registry.update_capacity(&sign_capacity(&secret(2), oversized).unwrap(), 100),
        Err(Error::Capacity)
    );
    registry.update_capacity(&signed, 100).unwrap();
    registry
        .update_capacity(
            &sign_capacity(&secret(3), capacity(&linux, 1, 1, 100)).unwrap(),
            100,
        )
        .unwrap();
    assert_eq!(registry.update_capacity(&signed, 101), Err(Error::Sequence));
    let mut collision = report;
    collision.total.slots = 3;
    assert_eq!(
        registry.update_capacity(&sign_capacity(&secret(2), collision).unwrap(), 101),
        Err(Error::Sequence)
    );
    assert_eq!(
        registry.admit("linux", "wrong-arch", &requirement(&mac, 1), 101),
        Err(Error::Unsupported)
    );
    assert_eq!(
        registry.available("linux", 159).unwrap(),
        linux.host.maximum
    );
    assert_eq!(registry.available("linux", 160), Err(Error::Stale));
    assert_eq!(
        registry.admit("linux", "expired", &requirement(&linux, 1), 160),
        Err(Error::Stale)
    );

    let reservation = registry
        .admit("mac", "build", &requirement(&mac, 2), 101)
        .unwrap();
    assert_eq!(registry.available("mac", 101).unwrap().slots, 2);
    let mut smaller = capacity(&mac, 1, 2, 102);
    smaller.total.slots = 1;
    assert_eq!(
        registry.update_capacity(&sign_capacity(&secret(2), smaller).unwrap(), 102),
        Err(Error::Capacity)
    );
    registry.release("mac", "build", reservation, 102).unwrap();
    let again = registry
        .admit("mac", "build", &requirement(&mac, 2), 102)
        .unwrap();
    assert_eq!(
        registry.release("mac", "build", reservation, 103),
        Err(Error::Conflict)
    );
    registry.release("mac", "build", again, 103).unwrap();
}

#[test]
fn operator_controls_all_lifecycle_transitions_and_return_changes_generation() {
    let (mut registry, mac, linux) = provision();
    let old_report = sign_capacity(&secret(2), capacity(&mac, 1, 1, 100)).unwrap();
    registry.update_capacity(&old_report, 100).unwrap();
    let reservation = registry
        .admit("mac", "build", &requirement(&mac, 1), 100)
        .unwrap();
    let event = |generation, sequence, operation| {
        sign_lifecycle(&secret(1), lifecycle(&mac, generation, sequence, operation)).unwrap()
    };
    assert_eq!(
        registry.transition(&event(1, 1, Operation::Retire), 110),
        Err(Error::Lifecycle)
    );
    assert_eq!(
        registry.transition(&event(1, 2, Operation::Drain), 110),
        Err(Error::Sequence)
    );
    let drain = event(1, 1, Operation::Drain);
    let wrong_actor = sign_lifecycle(&secret(2), drain.value.clone()).unwrap();
    assert_eq!(
        registry.transition(&wrong_actor, 110),
        Err(Error::Signature)
    );
    let mut wrong_scope = drain.value.clone();
    wrong_scope.project = "other".into();
    assert_eq!(
        registry.transition(&sign_lifecycle(&secret(1), wrong_scope).unwrap(), 110),
        Err(Error::Scope)
    );
    let cross_domain = Signed {
        authorization: sign_enrollment(&secret(1), mac.clone())
            .unwrap()
            .authorization,
        value: drain.value.clone(),
    };
    assert_eq!(
        registry.transition(&cross_domain, 110),
        Err(Error::Signature)
    );
    registry.transition(&drain, 110).unwrap();
    assert_eq!(registry.host("mac").unwrap().state(), HostState::Draining);
    assert_eq!(registry.transition(&drain, 110), Err(Error::Sequence));
    assert_eq!(registry.available("mac", 110), Err(Error::Lifecycle));
    for operation in [Operation::Maintain, Operation::Retire, Operation::Return] {
        assert_eq!(
            registry.transition(&event(1, 2, operation), 110),
            Err(Error::Lifecycle)
        );
    }
    registry.release("mac", "build", reservation, 111).unwrap();
    registry
        .transition(&event(1, 2, Operation::Maintain), 111)
        .unwrap();
    assert_eq!(
        registry.host("mac").unwrap().state(),
        HostState::Maintenance
    );
    registry
        .transition(&event(1, 3, Operation::Return), 112)
        .unwrap();
    let returned = registry.host("mac").unwrap();
    assert_eq!(returned.generation(), 2);
    assert_eq!(returned.lifecycle_sequence(), 3);
    assert_eq!(returned.spec(), &mac.host);
    assert_eq!(registry.available("mac", 112), Err(Error::Stale));
    let predicted = sign_capacity(&secret(2), capacity(&mac, 2, 1, 111)).unwrap();
    assert_eq!(registry.update_capacity(&predicted, 112), Err(Error::Clock));
    assert_eq!(
        registry.update_capacity(&old_report, 112),
        Err(Error::Generation)
    );
    registry
        .update_capacity(
            &sign_capacity(&secret(2), capacity(&mac, 2, 1, 112)).unwrap(),
            112,
        )
        .unwrap();
    assert_eq!(registry.available("mac", 112), Ok(mac.host.maximum));
    registry
        .transition(&event(2, 4, Operation::Drain), 113)
        .unwrap();
    registry
        .transition(&event(2, 5, Operation::Return), 113)
        .unwrap();
    registry
        .transition(&event(3, 6, Operation::Drain), 114)
        .unwrap();
    registry
        .transition(&event(3, 7, Operation::Maintain), 114)
        .unwrap();
    registry
        .transition(&event(3, 8, Operation::Retire), 114)
        .unwrap();
    assert_eq!(registry.host("mac").unwrap().state(), HostState::Retired);
    assert_eq!(
        registry.transition(&event(3, 9, Operation::Return), 114),
        Err(Error::Lifecycle)
    );
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(1), mac).unwrap()),
        Err(Error::Conflict)
    );
    for (sequence, operation) in [(1, Operation::Drain), (2, Operation::Retire)] {
        let event = sign_lifecycle(&secret(1), lifecycle(&linux, 1, sequence, operation)).unwrap();
        registry.transition(&event, 114).unwrap();
    }
    assert_eq!(registry.host("linux").unwrap().state(), HostState::Retired);
}

#[test]
fn operator_signed_checkpoint_and_external_anchor_protect_restart() {
    let (mut registry, mac, linux) = provision();
    let operator = public_key(&secret(1)).unwrap();
    registry
        .update_capacity(
            &sign_capacity(&secret(2), capacity(&mac, 1, 1, 100)).unwrap(),
            100,
        )
        .unwrap();
    let old = registry.checkpoint();
    let old_bytes = serde_json::to_vec(&sign_checkpoint(&secret(1), old.clone()).unwrap()).unwrap();
    let reservation = registry
        .admit("mac", "build", &requirement(&mac, 1), 102)
        .unwrap();
    let checkpoint = registry.checkpoint();
    let anchor = checkpoint.anchor().unwrap();
    let bytes =
        serde_json::to_vec(&sign_checkpoint(&secret(1), checkpoint.clone()).unwrap()).unwrap();
    let restore = |value| Registry::restore("fleet", &operator, &anchor, value, 102);
    assert_eq!(restore(None).err(), Some(Error::MissingCheckpoint));
    assert_eq!(
        restore(Some(b"broken")).err(),
        Some(Error::InvalidCheckpoint)
    );
    assert_eq!(restore(Some(&old_bytes)).err(), Some(Error::Rollback));
    let wrong_key = serde_json::to_vec(&sign_checkpoint(&secret(2), checkpoint).unwrap()).unwrap();
    assert_eq!(restore(Some(&wrong_key)).err(), Some(Error::Signature));
    assert_eq!(
        Registry::restore("other", &operator, &anchor, Some(&bytes), 102).err(),
        Some(Error::Scope)
    );
    assert_eq!(
        Registry::restore("fleet", &operator, &anchor, Some(&bytes), 101).err(),
        Some(Error::Clock)
    );

    let mut fork = Registry::restore(
        "fleet",
        &operator,
        &old.anchor().unwrap(),
        Some(&old_bytes),
        102,
    )
    .unwrap();
    fork.update_capacity(
        &sign_capacity(&secret(3), capacity(&linux, 1, 1, 102)).unwrap(),
        102,
    )
    .unwrap();
    let diverged = fork.checkpoint();
    assert_eq!(diverged.anchor().unwrap().revision, anchor.revision);
    let fork_bytes = serde_json::to_vec(&sign_checkpoint(&secret(1), diverged).unwrap()).unwrap();
    assert_eq!(restore(Some(&fork_bytes)).err(), Some(Error::Rollback));

    let mut reopened = restore(Some(&bytes)).unwrap();
    let mut shrunk = capacity(&mac, 1, 2, 103);
    shrunk.total.slots = 0;
    assert_eq!(
        reopened.update_capacity(&sign_capacity(&secret(2), shrunk).unwrap(), 103),
        Err(Error::Capacity)
    );
    reopened.release("mac", "build", reservation, 103).unwrap();
    let late = Registry::restore("fleet", &operator, &anchor, Some(&bytes), 160).unwrap();
    assert_eq!(late.available("mac", 160), Err(Error::Stale));
    assert_eq!(late.available("mac", 159), Err(Error::Clock));
}

#[test]
fn operation_permissions_and_sandbox_are_applied() {
    let mut registry = Registry::new("fleet", &public_key(&secret(1)).unwrap()).unwrap();
    let mut mac = enrollment(2, "mac", "runner-mac", Os::Macos, Arch::Aarch64);
    mac.host.operations.remove(&Operation::Drain);
    mac.host.sandboxes.insert(Sandbox::Namespaces);
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(1), mac.clone()).unwrap()),
        Err(Error::Unsupported)
    );
    mac.host.sandboxes.remove(&Sandbox::Namespaces);
    registry
        .enroll(&sign_enrollment(&secret(1), mac.clone()).unwrap())
        .unwrap();
    assert_eq!(
        registry.transition(
            &sign_lifecycle(&secret(1), lifecycle(&mac, 1, 1, Operation::Drain)).unwrap(),
            110
        ),
        Err(Error::Unsupported)
    );
}

#[test]
#[ignore = "opt-in release profile at maximum host and reservation counts"]
fn profile_registry_limits() {
    use std::time::Instant;

    let operator = public_key(&secret(1)).unwrap();
    let mut registry = Registry::new("fleet", &operator).unwrap();
    let mut enrollment_samples = Vec::new();
    let mut report_samples = Vec::new();
    let mut admit_samples = Vec::new();
    for index in 0..MAX_HOSTS {
        let seed = u8::try_from(index + 2).unwrap();
        let mut host = enrollment(
            seed,
            &format!("host-{index}"),
            &format!("user-{index}"),
            Os::Linux,
            Arch::Aarch64,
        );
        host.host.maximum = Budget::MAX;
        let signed = sign_enrollment(&secret(1), host.clone()).unwrap();
        let start = Instant::now();
        registry.enroll(&signed).unwrap();
        enrollment_samples.push(start.elapsed());

        let signed = sign_capacity(&secret(seed), capacity(&host, 1, 1, 100)).unwrap();
        let start = Instant::now();
        registry.update_capacity(&signed, 100).unwrap();
        report_samples.push(start.elapsed());

        let request = requirement(&host, 1);
        for slot in 0..Budget::MAX.slots {
            let work = format!("work-{slot}");
            let start = Instant::now();
            registry.admit(&host.host.id, &work, &request, 100).unwrap();
            admit_samples.push(start.elapsed());
        }
        assert_eq!(registry.available(&host.host.id, 100).unwrap().slots, 0);
    }
    let extra = enrollment(66, "extra", "runner-extra", Os::Linux, Arch::Aarch64);
    assert_eq!(
        registry.enroll(&sign_enrollment(&secret(1), extra).unwrap()),
        Err(Error::Limit)
    );
    let p99 = |mut samples: Vec<std::time::Duration>| {
        samples.sort_unstable();
        samples[(samples.len() * 99).div_ceil(100) - 1]
    };
    let state = registry.checkpoint();
    let anchor = state.anchor().unwrap();
    let bytes = serde_json::to_vec(&sign_checkpoint(&secret(1), state).unwrap()).unwrap();
    let start = Instant::now();
    let restored = Registry::restore("fleet", &operator, &anchor, Some(&bytes), 100).unwrap();
    let restored_in = start.elapsed();
    assert_eq!(restored.revision(), registry.revision());
    eprintln!(
        "hosts={} reservations={} checkpoint={}B enrollment_p99={:?} capacity_p99={:?} admission_p99={:?} restore={:?}",
        MAX_HOSTS,
        admit_samples.len(),
        bytes.len(),
        p99(enrollment_samples),
        p99(report_samples),
        p99(admit_samples),
        restored_in,
    );
}
