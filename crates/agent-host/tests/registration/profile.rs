use super::*;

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
            let work = format!("work-{index}-{slot}");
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
