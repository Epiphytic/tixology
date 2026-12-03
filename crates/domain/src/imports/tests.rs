use super::*;

#[test]
fn last_updated_compares_instants_and_rejects_different_ties() {
    let earlier = parse_time("2026-12-03T03:00:00.125001Z").unwrap();
    let same = parse_time("2026-12-02T19:00:00.125001-08:00").unwrap();
    let later = parse_time("2026-12-03T03:00:00.125002Z").unwrap();
    assert_eq!(earlier, same);
    assert_eq!(later, earlier + 1);
    assert!(parse_time("2026-12-03T03:00:00").is_err());
    assert!(decide(Policy::LastUpdated, false, true, Some(earlier), Some(same)).is_err());
    assert!(decide(Policy::LastUpdated, false, true, Some(earlier), None).is_err());
    assert!(matches!(
        decide(Policy::LastUpdated, false, true, Some(later), Some(earlier)),
        Ok(Outcome::Updated)
    ));
    assert!(matches!(
        decide(Policy::LastUpdated, false, true, Some(earlier), Some(later)),
        Ok(Outcome::Skipped)
    ));
}

#[test]
fn policies_only_differ_when_an_existing_projection_changes() {
    for policy in [
        Policy::ConflictOnChange,
        Policy::TrustImport,
        Policy::TrustTixology,
        Policy::LastUpdated,
    ] {
        assert!(matches!(
            decide(policy, false, false, None, None),
            Ok(Outcome::Created)
        ));
        assert!(matches!(
            decide(policy, true, true, None, None),
            Ok(Outcome::Skipped)
        ));
    }
    assert!(decide(Policy::ConflictOnChange, false, true, None, None).is_err());
    assert!(matches!(
        decide(Policy::TrustImport, false, true, None, None),
        Ok(Outcome::Updated)
    ));
    assert!(matches!(
        decide(Policy::TrustTixology, false, true, None, None),
        Ok(Outcome::Skipped)
    ));
}

#[test]
fn import_ids_are_scoped_and_unambiguous() {
    let id = import_id("project", "/task/", "ab", "c");
    assert!(tixology::validate_id(&id).is_ok());
    assert!(tixology::validate_path(&format!("/task/{id}/")).is_ok());
    assert_eq!(id, import_id("project", "/task/", "ab", "c"));
    assert_ne!(id, import_id("project", "/task/", "a", "bc"));
    assert_ne!(id, import_id("project", "/task/other/", "ab", "c"));
    assert_ne!(id, import_id("other", "/task/", "ab", "c"));
}
