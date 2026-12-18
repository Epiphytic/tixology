use super::*;

#[test]
fn live_work_id_has_one_reservation_across_the_project() {
    let (mut registry, mac, linux) = provision();
    for (seed, host) in [(2, &mac), (3, &linux)] {
        registry
            .update_capacity(
                &sign_capacity(&secret(seed), capacity(host, 1, 1, 100)).unwrap(),
                100,
            )
            .unwrap();
    }
    let mac_work = requirement(&mac, 1);
    let linux_work = requirement(&linux, 1);
    let reservation = registry.admit("mac", "build", &mac_work, 100).unwrap();
    assert_eq!(
        registry.admit("linux", "build", &linux_work, 100),
        Err(Error::Conflict)
    );
    registry.release("mac", "build", reservation, 101).unwrap();
    registry.admit("linux", "build", &linux_work, 101).unwrap();
    assert_eq!(
        registry.admit("mac", "build", &mac_work, 101),
        Err(Error::Conflict)
    );
}

#[test]
fn checkpoint_rejects_duplicates_even_with_valid_operator_signature() {
    let (mut registry, mac, linux) = provision();
    for (seed, host) in [(2, &mac), (3, &linux)] {
        registry
            .update_capacity(
                &sign_capacity(&secret(seed), capacity(host, 1, 1, 100)).unwrap(),
                100,
            )
            .unwrap();
    }
    registry
        .admit("mac", "build", &requirement(&mac, 1), 100)
        .unwrap();
    registry
        .admit("linux", "test", &requirement(&linux, 1), 100)
        .unwrap();
    let mut altered = serde_json::to_value(registry.checkpoint()).unwrap();
    let linux_work = altered["hosts"]["linux"]["work"].as_object_mut().unwrap();
    let reservation = linux_work.remove("test").unwrap();
    linux_work.insert("build".into(), reservation);
    let altered: Checkpoint = serde_json::from_value(altered).unwrap();
    let anchor = altered.anchor().unwrap();
    let record = serde_json::to_vec(&sign_checkpoint(&secret(1), altered).unwrap()).unwrap();
    assert_eq!(
        Registry::restore(
            "fleet",
            &public_key(&secret(1)).unwrap(),
            &anchor,
            Some(&record),
            100
        )
        .err(),
        Some(Error::InvalidCheckpoint)
    );
}

#[test]
fn native_sandbox_support_matches_the_target_host() {
    let (mut registry, mac, linux) = provision();
    for (seed, host, incompatible) in [(2, mac, Sandbox::Namespaces), (3, linux, Sandbox::Seatbelt)]
    {
        registry
            .update_capacity(
                &sign_capacity(&secret(seed), capacity(&host, 1, 1, 100)).unwrap(),
                100,
            )
            .unwrap();
        let work = requirement(&host, 1);
        let mut wrong = work.clone();
        wrong.sandbox = incompatible;
        assert_eq!(
            registry.admit(&host.host.id, "unsupported", &wrong, 100),
            Err(Error::Unsupported)
        );
        registry
            .admit(&host.host.id, &format!("job-{seed}"), &work, 100)
            .unwrap();

        let mut wrong_enrollment = host;
        wrong_enrollment.host.sandboxes.insert(wrong.sandbox);
        assert_eq!(
            registry.enroll(&sign_enrollment(&secret(1), wrong_enrollment).unwrap()),
            Err(Error::Unsupported)
        );
    }
}
