use super::*;
use std::io::Cursor;

fn bundle() -> Vec<Entry> {
    bundled_entries().unwrap()
}

fn newer(baseline: &Entry, change: impl FnOnce(String) -> String) -> Entry {
    Entry::parse(
        change(baseline.source.replace("\"1.0.0\"", "\"1-next\"")),
        OFFICIAL,
    )
    .unwrap()
}

fn prepare(directory: &Path, official: &[Entry]) {
    bootstrap(directory).unwrap();
    Consent::enabled(official).save(directory).unwrap();
}

#[test]
fn upgrade_uses_exact_baseline_and_preserves_catalog_and_selection() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let official = bundle();
    prepare(dir, &official);
    let path = dir.join(super::super::NAME);
    let mut catalog = Catalog::read(&path, &official).unwrap();
    let local = official[0].source.replace(
        "https://tixology.dev/workflows/predetermined-tree",
        "urn:local:test",
    );
    catalog.entries.push(Entry::parse(local, LOCAL).unwrap());
    catalog.save(dir, &path).unwrap();
    let before = fs::read(&path).unwrap();
    let selection = dir.join("workflow-preferences.json");
    let selection_bytes = serde_json::to_vec(&json!({
        "format_version": 1,
        "selections": [{
            "origin": "http://127.0.0.1:8787",
            "project": "fixture",
            "iri": official[0].id,
            "version": official[0].version,
            "digest": official[0].digest,
        }],
    }))
    .unwrap();
    fs::write(&selection, &selection_bytes).unwrap();
    fs::write(dir.join(".workflow-catalog.stage-crashed"), b"incomplete").unwrap();
    let next = vec![
        newer(&official[0], |source| source),
        newer(&official[1], |source| {
            source.replace("w:submitArtifact", "w:integrate")
        }),
    ];
    assert_ne!(
        parse_source(&official[1].source).unwrap().contract_digest(),
        parse_source(&next[1].source).unwrap().contract_digest()
    );
    let preview = upgrade_with(dir, &next, true).unwrap();
    assert_eq!(preview["entries"][0]["status"], "eligible");
    assert_eq!(preview["entries"][1]["status"], "skipped");
    assert_eq!(fs::read(&path).unwrap(), before);
    let report = upgrade_with(dir, &next, false).unwrap();
    assert_eq!(report["entries"][0]["status"], "installed");
    assert_eq!(report["entries"][1]["status"], "skipped");
    let after = Catalog::read(&path, &next).unwrap();
    assert_eq!(after.entries.len(), 4);
    for (old, kept) in catalog.entries.iter().zip(&after.entries) {
        assert_eq!(old.metadata(), kept.metadata());
    }
    assert_eq!(fs::read(&selection).unwrap(), selection_bytes);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(
        upgrade_with(dir, &next, false).unwrap()["entries"][0]["status"],
        "installed_already"
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn wrong_authority_and_missing_baseline_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let official = bundle();
    prepare(dir, &official);
    let path = dir.join(super::super::NAME);
    let before = fs::read(&path).unwrap();
    let unknown = newer(&official[0], |source| {
        source.replace(
            "https://tixology.dev/workflows/predetermined-tree",
            "https://tixology.dev/workflows/new-workflow",
        )
    });
    let next = vec![
        newer(&official[0], |source| source),
        Entry::parse(official[1].source.clone(), OFFICIAL).unwrap(),
        unknown,
    ];
    for field in ["publisher", "source"] {
        let mut value = serde_json::to_value(Consent::enabled(&official)).unwrap();
        value[field] = json!("untrusted");
        fs::write(dir.join(CONSENT_NAME), serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(upgrade_with(dir, &next, false).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    let mut consent = Consent::enabled(&official);
    consent.baselines[0].digest = "0".repeat(64);
    consent.save(dir).unwrap();
    let report = upgrade_with(dir, &next, false).unwrap();
    for index in [0, 2] {
        assert_eq!(report["entries"][index]["status"], "skipped");
    }
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn prompt_persists_only_explicit_answers_and_revoke_suppresses_upgrade() {
    let official = bundle();
    for (interactive, answer, expected) in [
        (false, "yes\n", None),
        (true, "", None),
        (true, "yes", None),
        (true, "invalid\n", None),
        (true, "no\n", Some(Status::Declined)),
        (true, "yes\n", Some(Status::Enabled)),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let mut reader = Cursor::new(answer);
        offer(dir, &official, interactive, &mut reader, &mut Vec::new()).unwrap();
        if !interactive {
            assert_eq!(reader.position(), 0);
        }
        assert_eq!(
            Consent::read(dir).unwrap().map(|consent| consent.status),
            expected
        );
        if expected.is_none() {
            offer(
                dir,
                &official,
                true,
                &mut Cursor::new("yes\n"),
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(Consent::read(dir).unwrap().unwrap().status, Status::Enabled);
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    prepare(dir, &official);
    let path = dir.join(super::super::NAME);
    let before = fs::read(&path).unwrap();
    let next = vec![
        newer(&official[0], |source| source),
        newer(&official[1], |source| source),
    ];
    run(dir, &Command::Revoke).unwrap();
    assert_eq!(
        upgrade_with(dir, &next, false).unwrap()["entries"][0]["status"],
        "skipped"
    );
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn capacity_failure_preserves_the_complete_catalog() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let official = bundle();
    prepare(dir, &official);
    let path = dir.join(super::super::NAME);
    let mut full = Catalog::read(&path, &official).unwrap();
    while full.entries.len() < MAX_ENTRIES - 1 {
        let source = official[0]
            .source
            .replace("\"1.0.0\"", &format!("\"0-{}\"", full.entries.len()));
        full.entries.push(Entry::parse(source, OFFICIAL).unwrap());
    }
    full.save(dir, &path).unwrap();
    let before = fs::read(&path).unwrap();
    let next = vec![
        newer(&official[0], |source| source),
        newer(&official[1], |source| source),
    ];
    assert!(upgrade_with(dir, &next, false).is_err());
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn incompatible_baselines_and_declined_consent_leave_candidates_uninstalled() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let official = bundle();
    prepare(dir, &official);
    let path = dir.join(NAME);
    let before = fs::read(&path).unwrap();
    let next = vec![
        newer(&official[0], |source| source),
        newer(&official[1], |source| source),
    ];
    let mut consent = Consent::enabled(&official);
    consent.baselines[0].engine_version += 1;
    consent.baselines[1].vocabulary.push_str("future");
    consent.save(dir).unwrap();
    let report = upgrade_with(dir, &next, false).unwrap();
    assert!(report["entries"].as_array().unwrap().iter().all(|entry| {
        entry["reason"]
            .as_str()
            .unwrap()
            .contains("engine or vocabulary")
    }));

    Consent::new(Status::Declined, Vec::new())
        .save(dir)
        .unwrap();
    let report = upgrade_with(dir, &next, false).unwrap();
    assert!(
        report["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| { entry["reason"].as_str().unwrap().contains("declined") })
    );
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn catalog_lock_does_not_block_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let official = bundle();
    prepare(dir, &official);
    let path = dir.join(NAME);
    let before = fs::read(&path).unwrap();
    let lock = lock_for_write(dir, &path, &dir.join(LOCK_NAME)).unwrap();
    let next = vec![
        newer(&official[0], |source| source),
        newer(&official[1], |source| source),
    ];
    assert!(upgrade_with(dir, &next, true).is_ok());
    assert!(upgrade_with(dir, &next, false).is_err());
    run(dir, &Command::Revoke).unwrap();
    drop(lock);
    assert_eq!(
        upgrade_with(dir, &next, false).unwrap()["entries"][0]["status"],
        "skipped"
    );
    assert_eq!(fs::read(path).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn staging_failure_keeps_the_previous_catalog() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let official = bundle();
    prepare(dir, &official);
    let path = dir.join(NAME);
    let before = fs::read(&path).unwrap();
    // Create both lock files before denying creation of the staging file.
    drop(lock_consent(dir).unwrap());
    let next = vec![
        newer(&official[0], |source| source),
        newer(&official[1], |source| source),
    ];
    let permissions = fs::metadata(dir).unwrap().permissions();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    // Root can write to the directory regardless of its mode.
    let denied = tempfile::tempfile_in(dir).is_err();
    let result = denied.then(|| upgrade_with(dir, &next, false));
    fs::set_permissions(dir, permissions).unwrap();
    if let Some(result) = result {
        assert!(result.is_err());
        assert_eq!(fs::read(path).unwrap(), before);
    }
}
