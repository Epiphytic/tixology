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
