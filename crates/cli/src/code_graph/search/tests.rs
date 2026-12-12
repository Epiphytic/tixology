use super::*;
use crate::code_graph::search::{Status, query, query_with};

fn initialized() -> tempfile::TempDir {
    let temp = fixture(&[
        ("a.py", "def same(): pass\n"),
        ("b.md", "# same\n"),
        ("c.py", "def other(): pass\n"),
    ]);
    let root = temp.path();
    git(
        root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
    );
    run(root, Mode::Refresh, Path::new("unused")).unwrap();
    temp
}

#[test]
fn warm_aliases_and_restored_mtime() {
    let temp = initialized();
    let root = temp.path();
    let mut reads = Vec::<String>::new();
    let mut lookup = || {
        query_with(root, "same", |root, path| {
            reads.push(path.into());
            Ok(fs::read(root.join(path)).unwrap())
        })
    };
    assert_eq!(lookup().status, Status::Current);
    let current = lookup();
    assert_eq!(
        current
            .results
            .iter()
            .map(|hit| hit.path.as_str())
            .collect::<Vec<_>>(),
        ["a.py", "b.md"]
    );
    assert!(
        current
            .results
            .iter()
            .all(|hit| hit.ambiguous && hit.excerpt.is_some())
    );
    assert_eq!(reads, ["a.py", "b.md", "c.py", "a.py", "b.md"]);
    let path = root.join("c.py");
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    fs::write(&path, "def newer(): pass\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    let stale = query(root, "same");
    assert_eq!(stale.status, Status::Stale);
    assert!(stale.results.is_empty());
}

#[test]
fn refresh_records_and_corrupt_cache() {
    let temp = initialized();
    let root = temp.path();
    assert_eq!(query(root, "same").results.len(), 2);
    fs::write(root.join("a.py"), "def renamed(): pass\n").unwrap();
    assert_eq!(query(root, "same").status, Status::Stale);
    run(root, Mode::Refresh, Path::new("unused")).unwrap();
    assert_eq!(query(root, "same").results.len(), 1);
    let cache = root.join(".git/tix-code-search-v2.cache");
    fs::write(&cache, "corrupt").unwrap();
    assert_eq!(query(root, "renamed").results[0].path, "a.py");
    assert_ne!(fs::read(cache).unwrap(), b"corrupt");
}

#[test]
fn rejects_staged_ita_and_missing_artifact() {
    let temp = initialized();
    let root = temp.path();
    fs::write(root.join("later.py"), "def later(): pass").unwrap();
    for args in [&["add", "-N", "later.py"][..], &["add", "later.py"]] {
        git(root, args);
        assert_eq!(query(root, "same").status, Status::Stale);
    }
    git(root, &["reset", "-q", "HEAD", "--", "later.py"]);
    fs::remove_file(root.join(OUTPUT).join("index.ttl")).unwrap();
    assert_eq!(query(root, "same").status, Status::Unavailable);
}

#[test]
fn root_change_during_query_never_serves_excerpts() {
    let temp = initialized();
    let root = temp.path();
    let report = query_with(root, "same", |root, path| {
        fs::write(root.join(OUTPUT).join(manifest::ROOT), "replaced").unwrap();
        Ok(fs::read(root.join(path)).unwrap())
    });
    assert_eq!(report.status, Status::Stale);
}

#[test]
fn v2_metadata_is_bounded_and_reuses_warm_shards() {
    let temp = initialized();
    let root = temp.path();
    let prose = (0..90)
        .map(|i| format!("term{i:03}"))
        .collect::<Vec<_>>()
        .join(" ");
    fs::write(root.join("b.md"), format!("# same\n\n{prose}")).unwrap();
    run(root, Mode::Refresh, Path::new("unused")).unwrap();
    let v1 = root.join(".git/tix-code-search-v1.cache");
    fs::write(&v1, "old cache").unwrap();
    let report = || serde_json::to_value(query(root, "same")).unwrap();
    let cold = report();
    assert_eq!(cold["version"], 2);
    assert!(
        cold["results"][0]["signatures"][0]
            .as_str()
            .unwrap()
            .starts_with("def same")
    );
    assert_eq!(cold["results"][1]["terms"].as_array().unwrap().len(), 64);
    assert_eq!(cold["results"][1]["metadata_truncated"], true);
    assert!(cold["coverage"]["reparsed_modules"].as_u64().unwrap() > 0);
    assert_eq!(report()["coverage"]["reparsed_modules"], 0);
    assert_eq!(fs::read_to_string(v1).unwrap(), "old cache");
}
