use super::*;

#[test]
fn registered_profiles_require_a_separate_explicit_hold_capability() {
    for profile in [
        StagedProfile::Phase,
        StagedProfile::BuilderClaim,
        StagedProfile::Working,
    ] {
        assert!(!profile.supports_explicit_integration_hold());
    }
}

#[test]
fn hold_availability_requires_both_exact_held_rework_exits() {
    let legacy = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../workflow/packages/predetermined-tree-lifecycle-working-preview.ttl"
    ));
    let successor = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
    ));
    assert!(!supports_held_rework(
        &Package::parse_turtle(legacy).unwrap()
    ));
    assert!(supports_held_rework(
        &Package::parse_turtle(successor).unwrap()
    ));
    let without_independent_exit = successor.replace(
        "build:invalidate-confirmed-integration-hold-head-transition a w:Transition",
        "build:noncanonical-confirmed-hold-head-transition a w:Transition",
    );
    assert!(!supports_held_rework(
        &Package::parse_turtle(&without_independent_exit).unwrap()
    ));
    let requires_old_approval = successor.replace(
        "w:independentMaintainer, w:reworkAvailable, w:freshEvent ;",
        "w:independentMaintainer, w:reworkAvailable, w:freshEvent, w:integrationAuthorized ;",
    );
    assert_ne!(requires_old_approval, successor);
    assert!(!supports_held_rework(
        &Package::parse_turtle(&requires_old_approval).unwrap()
    ));
}

#[test]
fn explicit_hold_deadline_distinguishes_force_expiry_and_retirement() {
    let active = WorkingLease {
        generation: 1,
        recorded_at: 10,
        effective_expires_at: 20,
        event_id: "claim".into(),
        active_until: 20,
    };
    assert!(Action::Request.check_clock(&active, 9).is_err());
    assert!(Action::Force.check_clock(&active, 19).is_ok());
    assert!(Action::Ack.check_clock(&active, 19).is_ok());
    assert!(Action::Expire.check_clock(&active, 19).is_err());
    assert!(Action::Force.check_clock(&active, 20).is_err());
    assert!(Action::Ack.check_clock(&active, 20).is_err());
    assert!(Action::Expire.check_clock(&active, 20).is_ok());
    let retired = WorkingLease {
        active_until: 15,
        ..active
    };
    assert!(Action::Resume.check_clock(&retired, 15).is_ok());
    assert!(Action::Invalidate.check_clock(&retired, 15).is_ok());
    assert!(Action::Force.check_clock(&retired, 15).is_err());
    assert!(Action::Expire.check_clock(&retired, 15).is_err());
}

#[test]
fn the_checkpoint_hash_covers_the_exact_utf8_notes() {
    let mut checkpoint = Checkpoint {
        notes: "Paused after reviewing café changes.".into(),
        sha256: "de6529db18955bc685c5f1c8be26881ffc652844d5f7e3ba67b004872f048ef9".into(),
    };
    assert!(validate_checkpoint(&checkpoint).is_ok());
    checkpoint.notes.push('\n');
    assert!(validate_checkpoint(&checkpoint).is_err());
}

#[test]
fn provider_observation_refuses_old_future_and_pre_hold_clocks() {
    let now = 1_000_000_000;
    assert!(!fresh_observation(100, now - FRESH_FOR, now));
    assert!(fresh_observation(100, now - FRESH_FOR + 1, now));
    assert!(!fresh_observation(now - 1, now - 2, now));
    assert!(!fresh_observation(now - 1, now + 1, now));
}

#[test]
fn open_evidence_changes_only_the_head_and_keeps_exact_provider_identity() {
    let approved = json!({
        "id": "9007199254740995", "number": "7", "base_repository_id": "23",
        "head_repository_id": "23", "target_ref": "refs/heads/main", "state": "open",
        "base": "a".repeat(40), "head": "b".repeat(40),
    });
    let mut observation = approved.clone();
    observation["merged"] = json!(false);
    observation["draft"] = json!(false);
    let mut pull = serde_json::from_value(observation).unwrap();
    assert_eq!(open_kind(&pull, &approved).unwrap(), "open");
    pull.head = "f".repeat(40);
    assert_eq!(open_kind(&pull, &approved).unwrap(), "changed");
    pull.head_repository_id = "24".into();
    assert!(open_kind(&pull, &approved).is_err());
    pull.head_repository_id = "23".into();
    pull.head = "0".repeat(40);
    assert!(open_kind(&pull, &approved).is_err());
}
