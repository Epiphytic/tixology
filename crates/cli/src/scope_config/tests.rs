use super::*;

#[test]
fn a_recreated_weak_worktree_cannot_reuse_the_previous_binding() {
    let fixture = tempfile::tempdir().unwrap();
    let git_dir = fixture.path().join("gitdir");
    let root = fixture.path().join("checkout");
    let scopes = fixture.path().join("scopes");
    fs::create_dir(&git_dir).unwrap();
    fs::create_dir(&root).unwrap();
    fs::create_dir(&scopes).unwrap();
    let marker = git_dir.join("tixology-worktree-enrollment");
    fs::write(&marker, format!("v1:{}\n", "a".repeat(64))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let weak_binding = |metadata: &fs::Metadata| {
        worktree_id(&git_dir, &root, metadata, None)
            .unwrap()
            .map(|digest| scopes.join(format!("{digest}.json")))
    };
    let metadata = fs::metadata(&git_dir).unwrap();
    let original = weak_binding(&metadata).unwrap();
    let binding = Binding {
        origin: "http://127.0.0.1:1".into(),
        project: "fixture".into(),
        profile: "fixture-worker".into(),
        public_key: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9".into(),
        checkout_root: None,
    };
    binding.write(&original).unwrap();

    // Removing the marker while holding the path and metadata constant
    // simulates the old registration's directory being recycled.
    fs::remove_file(&marker).unwrap();
    assert!(weak_binding(&metadata).is_none_or(|path| Binding::read(&path).unwrap().is_none()));
    assert!(!marker.exists());
    assert!(Binding::read(&original).unwrap().is_some());

    let trace_id =
        scope_id_with_metadata("worktree", &git_dir, Some(&root), &metadata, None, None).unwrap();
    worktree_generation::ensure(&git_dir).unwrap();
    let replacement = weak_binding(&metadata).unwrap();
    assert_ne!(replacement, original);
    assert!(Binding::read(&replacement).unwrap().is_none());
    assert_eq!(
        trace_id,
        scope_id_with_metadata("worktree", &git_dir, Some(&root), &metadata, None, None).unwrap()
    );
    assert_ne!(
        weak_binding(&fs::metadata(&root).unwrap()).unwrap(),
        replacement
    );
}

#[test]
fn a_birth_time_enrollment_uses_the_existing_scope_id() {
    let fixture = tempfile::tempdir().unwrap();
    let git_dir = fixture.path();
    let metadata = fs::metadata(git_dir).unwrap();
    let created = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
    let expected = scope_id_with_metadata(
        "worktree",
        git_dir,
        Some(git_dir),
        &metadata,
        Some(created),
        None,
    )
    .unwrap();
    assert_eq!(
        worktree_id(git_dir, git_dir, &metadata, Some(created)).unwrap(),
        Some(expected)
    );
    assert!(!git_dir.join(worktree_generation::MARKER).exists());
}

#[test]
fn linked_binding_displays_repository_target_without_inheriting_signer() {
    let checkout = Checkout {
        root: "/fixtures/linked".into(),
        git_dir: "/fixtures/repo/.git/worktrees/linked".into(),
        common_dir: "/fixtures/repo/.git".into(),
    };
    let repo = Binding {
        origin: "http://127.0.0.1:1".into(),
        project: "fixture".into(),
        profile: "never-inherit".into(),
        public_key: "unused-test-key".into(),
        checkout_root: None,
    };
    let result = binding_report(Some(&checkout), None, Some(&repo), true);
    assert_eq!(result["state"], "unconfigured_linked_worktree");
    assert!(
        result["next_action"]
            .as_str()
            .unwrap()
            .contains("outside the signing session")
    );
    let unavailable = binding_report(Some(&checkout), None, None, false);
    assert_eq!(unavailable["state"], "configuration_directory_unavailable");
    assert_eq!(unavailable["checkout"]["kind"], "linked");
    assert!(
        unavailable["next_action"]
            .as_str()
            .unwrap()
            .contains("XDG_CONFIG_HOME")
    );

    assert_eq!(result["checkout"]["root"], "/fixtures/linked");
    assert_eq!(result["repository_target"]["project"], "fixture");
    assert!(result["binding"].is_null());
    assert!(!result.to_string().contains("never-inherit"));
    let result = binding_report(Some(&checkout), Some(&repo), None, true);
    assert_eq!(result["binding"]["profile"], "never-inherit");
}
