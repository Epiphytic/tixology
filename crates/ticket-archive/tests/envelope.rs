use tixology_ticket_archive::{ArchiveKeys, ArchiveRecord, MAX_PAYLOAD};

#[test]
fn restores_only_the_expected_record_and_key_version() {
    let keys = ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap();
    let other_keys = ArchiveKeys::new(2, [3; 32], [4; 32]).unwrap();
    let record = ArchiveRecord::new("project", "ticket", 5, b"payload").unwrap();
    let wrong_record = ArchiveRecord::new("different", "ticket", 5, b"payload").unwrap();
    let (reference, sealed) = keys.seal(&record, b"payload").unwrap();
    assert_eq!(keys.open(&record, &reference, &sealed).unwrap(), b"payload");
    assert!(keys.open(&wrong_record, &reference, &sealed).is_err());
    assert!(other_keys.open(&record, &reference, &sealed).is_err());
    assert!(keys.open(&record, &reference, &sealed[..25]).is_err());
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(keys.open(&record, &reference, &tampered).is_err());
    assert!(keys.seal(&record, b"different").is_err());
    assert!(ArchiveRecord::new("project", "ticket", 5, &vec![0; MAX_PAYLOAD + 1]).is_err());
}

#[test]
fn rotation_keeps_prior_key_versions_recoverable() {
    let old = ArchiveKeys::new(3, [1; 32], [2; 32]).unwrap();
    let current = ArchiveKeys::new(4, [3; 32], [4; 32]).unwrap();
    let record = ArchiveRecord::new("project", "ticket", 5, b"").unwrap();
    let (old_ref, old_bytes) = old.seal(&record, b"").unwrap();
    let (current_ref, current_bytes) = current.seal(&record, b"").unwrap();
    assert_ne!(old_ref.key, current_ref.key);
    assert_eq!(old_ref.key_version, 3);
    assert_eq!(current_ref.key_version, 4);
    assert!(old.open(&record, &old_ref, &old_bytes).unwrap().is_empty());
    assert!(
        current
            .open(&record, &current_ref, &current_bytes)
            .unwrap()
            .is_empty()
    );
    assert!(current.open(&record, &old_ref, &old_bytes).is_err());
    let mut wrong_version = current_bytes;
    wrong_version[0] = 0;
    assert!(current.open(&record, &current_ref, &wrong_version).is_err());
}

#[test]
fn writes_only_with_the_active_version_and_recovers_from_a_separate_backup() {
    use tixology_ticket_archive::{ArchiveError, ArchiveKeyRing};

    let record = ArchiveRecord::new("project", "ticket", 5, b"payload").unwrap();
    let v1 = || ArchiveKeys::from_readers(1, &[1; 32][..], &[2; 32][..]).unwrap();
    let v2 = || ArchiveKeys::from_readers(2, &[3; 32][..], &[4; 32][..]).unwrap();
    let first = ArchiveKeyRing::new(Some(1), [v1()]).unwrap();
    let (old_reference, old_envelope) = first.seal(&record, b"payload").unwrap();
    let rotated = ArchiveKeyRing::new(Some(2), [v1(), v2()]).unwrap();
    let (new_reference, new_envelope) = rotated.seal(&record, b"payload").unwrap();
    assert_eq!(new_reference.key_version, 2);
    assert_eq!(
        rotated
            .open(&record, &old_reference, &old_envelope)
            .unwrap(),
        b"payload"
    );
    drop(rotated);
    let incomplete = ArchiveKeyRing::new(None, [v1()]).unwrap();
    assert_eq!(
        incomplete.open(&record, &new_reference, &new_envelope),
        Err(ArchiveError::MissingKey)
    );
    let backup = ArchiveKeyRing::new(None, [v1(), v2()]).unwrap();
    assert_eq!(
        backup.seal(&record, b"payload"),
        Err(ArchiveError::MissingKey)
    );
    assert_eq!(
        backup
            .recover(&record, &new_reference, &new_envelope[..])
            .unwrap(),
        b"payload"
    );
    assert!(ArchiveKeyRing::new(Some(2), [v1()]).is_err());
    assert!(ArchiveKeyRing::new(Some(1), [v1(), v1()]).is_err());
    for (encryption, naming) in [([5; 32], [4; 32]), ([3; 32], [5; 32]), ([4; 32], [3; 32])] {
        let wrong =
            ArchiveKeyRing::new(None, [ArchiveKeys::new(2, encryption, naming).unwrap()]).unwrap();
        assert_eq!(
            wrong.recover(&record, &new_reference, &new_envelope[..]),
            Err(ArchiveError::Integrity)
        );
    }
}

#[test]
fn separate_key_inputs_must_contain_exactly_one_key_each() {
    assert!(ArchiveKeys::from_readers(1, &[1; 31][..], &[2; 32][..]).is_err());
    assert!(ArchiveKeys::from_readers(1, &[1; 33][..], &[2; 32][..]).is_err());
    assert!(ArchiveKeys::from_readers(1, &[1; 32][..], &[1; 32][..]).is_err());
}

#[test]
fn offline_recovery_bounds_input_and_authenticates_before_returning_bytes() {
    use std::io;
    use tixology_ticket_archive::{ArchiveError, ArchiveKeyRing};

    let record = ArchiveRecord::new("project", "ticket", 5, b"payload").unwrap();
    let key = || ArchiveKeys::new(3, [1; 32], [2; 32]).unwrap();
    let (reference, sealed) = key().seal(&record, b"payload").unwrap();
    let backup = ArchiveKeyRing::new(None, [key()]).unwrap();
    assert_eq!(
        backup.recover(&record, &reference, &sealed[..]).unwrap(),
        b"payload"
    );
    assert_eq!(
        backup.recover(&record, &reference, io::repeat(0)),
        Err(ArchiveError::Integrity)
    );
    let mut wrong = reference;
    wrong.key_version += 1;
    assert_eq!(
        backup.recover(&record, &wrong, io::empty()),
        Err(ArchiveError::MissingKey)
    );
}

#[test]
#[ignore = "run explicitly to measure a local recovery batch"]
fn profile_rotated_recovery() {
    use std::time::Instant;
    use tixology_ticket_archive::ArchiveKeyRing;

    let keys = || {
        [
            ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap(),
            ArchiveKeys::new(2, [3; 32], [4; 32]).unwrap(),
        ]
    };
    let bytes = [7; 4096];
    let old =
        ArchiveKeyRing::new(Some(1), [ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap()]).unwrap();
    let current = ArchiveKeyRing::new(Some(2), keys()).unwrap();
    let start = Instant::now();
    let objects: Vec<_> = (0..32)
        .map(|i| {
            let record = ArchiveRecord::new("profile", &i.to_string(), 1, &bytes).unwrap();
            let ring = if i < 16 { &old } else { &current };
            let (reference, encrypted) = ring.seal(&record, &bytes).unwrap();
            (record, reference, encrypted)
        })
        .collect();
    let staged = start.elapsed();
    drop(current);
    drop(old);
    let backup = ArchiveKeyRing::new(None, keys()).unwrap();
    let start = Instant::now();
    for (record, reference, ciphertext) in &objects {
        assert_eq!(
            backup.recover(record, reference, &ciphertext[..]).unwrap(),
            bytes
        );
    }
    println!(
        "32 x 4096-byte objects, {} encrypted bytes, stage {:?}, offline recover {:?}",
        objects
            .iter()
            .map(|(_, _, ciphertext)| ciphertext.len())
            .sum::<usize>(),
        staged,
        start.elapsed()
    );
}
