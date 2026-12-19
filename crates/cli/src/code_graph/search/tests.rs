use super::*;
use crate::code_graph::search::{Status, query, request};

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
        request(root, "same", None, |root, path| {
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
    let coarse = coarse_paths(root);
    let mut expected = vec!["a.py", "b.md", "c.py"];
    expected.extend(&coarse);
    expected.extend(["a.py", "b.md"]);
    if coarse.contains(&"c.py") {
        expected.push("c.py");
    }
    expected.extend(coarse);
    assert_eq!(reads, expected);
    rewrite_preserving_mtime(&root.join("c.py"), "def newer(): pass\n");
    let stale = query(root, "same");
    assert_eq!(stale.status, Status::Stale);
    assert!(stale.results.is_empty());
}

#[cfg(unix)]
#[test]
fn coarse_change_time_revalidates_warm_non_matches() {
    use crate::code_graph::search::COARSE_CHANGE_TIME;

    let temp = initialized();
    let root = temp.path();
    COARSE_CHANGE_TIME.with(|flag| flag.set(true));
    let initial = query(root, "same");
    rewrite_preserving_mtime(&root.join("c.py"), "def newer(): pass\n");
    let changed = query(root, "same");
    COARSE_CHANGE_TIME.with(|flag| flag.set(false));
    assert_eq!(initial.status, Status::Current);
    assert_eq!(changed.status, Status::Stale);
    assert!(changed.results.is_empty());
}

#[cfg(unix)]
#[test]
fn coarse_change_time_rechecks_sources_after_capture() {
    use crate::code_graph::search::COARSE_CHANGE_TIME;

    let temp = initialized();
    let root = temp.path();
    COARSE_CHANGE_TIME.with(|flag| flag.set(true));
    let mut rewritten = false;
    let report = request(root, "same", None, |root, path| {
        let actual = root.join(path);
        let bytes = fs::read(&actual).unwrap();
        if path == "a.py" && !rewritten {
            rewrite_preserving_mtime(&actual, "def gone(): pass\n");
            rewritten = true;
        }
        Ok(bytes)
    });
    COARSE_CHANGE_TIME.with(|flag| flag.set(false));
    assert!(rewritten);
    assert_eq!(report.status, Status::Stale);
    assert!(report.results.is_empty());
}

fn coarse_paths(root: &Path) -> Vec<&'static str> {
    let paths = ["a.py", "b.md", "c.py"];
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        paths
            .into_iter()
            .filter(|path| fs::metadata(root.join(path)).unwrap().ctime_nsec() == 0)
            .collect()
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        paths.to_vec()
    }
}

fn rewrite_preserving_mtime(path: &Path, contents: &str) {
    let modified = fs::metadata(path).unwrap().modified().unwrap();
    fs::write(path, contents).unwrap();
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), modified);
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
    let report = request(root, "same", None, |root, path| {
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

#[derive(clap::Parser)]
struct Cli {
    #[command(subcommand)]
    command: CodeCommand,
}

#[test]
fn ranked_command_limits() {
    use clap::Parser;
    let parse = |args: &[&str]| {
        Cli::try_parse_from(["code", "search"].into_iter().chain(args.iter().copied()))
    };
    assert!(
        parse(&[
            "term", "--lang", "rust", "--path", "./src", "--limit", "100"
        ])
        .is_ok()
    );
    assert!(parse(&["term", "--json"]).is_ok());
    for bad in [
        ["--limit", "0"],
        ["--limit", "101"],
        ["--lang", "java"],
        ["--path", "/root"],
        ["--path", "a/../b"],
        ["--path", ""],
        ["--path", "C:\\dir"],
    ] {
        assert!(parse(&["term", bad[0], bad[1]]).is_err());
    }
    for bad in ["", "a b c d e f g h i", &"x".repeat(257)] {
        assert!(parse(&[bad]).is_err());
    }
}

#[test]
fn position_and_language() {
    let temp = initialized();
    let root = temp.path();
    fs::write(root.join("a.py"), "# café\r\n\r\ndef same(): pass\r\n").unwrap();
    run(root, Mode::Refresh, Path::new("unused")).unwrap();
    let rows = serde_json::to_value(query(root, "same")).unwrap();
    let a = &rows["results"][0];
    assert_eq!(a["language"], "python");
    assert_eq!(a["name"], "same");
    assert_eq!(a["line"], 3);
    assert_eq!(a["column"], 1);
}

#[test]
fn ranked_sources_and_order() {
    let temp = initialized();
    let root = temp.path();
    fs::write(
        root.join("a.py"),
        "def HTTPServer(socket_address): pass\ndef server(): pass\n",
    )
    .unwrap();
    fs::write(root.join("b.md"), "# Server Guide\n\nQuasar luminosity\n").unwrap();
    run(root, Mode::Refresh, Path::new("unused")).unwrap();
    let names = |q: &str| {
        ranked(root, q, &[], |root, path| {
            Ok(fs::read(root.join(path)).unwrap())
        })
        .results
        .into_iter()
        .map(|h| h.label)
        .collect::<Vec<_>>()
    };
    assert_eq!(names("server"), ["server", "HTTPServer", "Server Guide"]);
    for text in ["http serv", "HTTP srever", "socket address", "ver socket"] {
        assert_eq!(names(text), ["HTTPServer"], "{text}");
    }
    assert_eq!(names("quasar"), ["Server Guide"]);
    assert_eq!(names("c.py"), ["other"]);
    assert!(names("quasar missing").is_empty());
}

#[test]
fn warm_ranked_limit_and_filters_before_excerpts() {
    let temp = initialized();
    let root = temp.path();
    query(root, "same");
    for (args, expected) in [
        (vec!["--limit", "1"], "a.py"),
        (vec!["--path", "./b"], "b.md"),
        (vec!["--lang", "markdown"], "b.md"),
    ] {
        let mut paths = Vec::new();
        let report = ranked(root, "same", &args, |root, path| {
            paths.push(path.to_string());
            Ok(fs::read(root.join(path)).unwrap())
        });
        let coarse = coarse_paths(root);
        let mut expected_reads = coarse.clone();
        if !expected_reads.contains(&expected) {
            expected_reads.push(expected);
            expected_reads.sort_unstable();
        }
        expected_reads.extend(coarse);
        assert_eq!(paths, expected_reads);
        assert!(report.results[0].ambiguous);
    }
}

fn ranked(
    root: &Path,
    q: &str,
    args: &[&str],
    read: impl FnMut(&Path, &str) -> Result<Vec<u8>>,
) -> search::Query {
    use clap::Parser;
    let cli = Cli::parse_from(
        ["code", "search", q]
            .into_iter()
            .chain(args.iter().copied()),
    );
    let CodeCommand::Search(opts) = cli.command else {
        unreachable!()
    };
    request(root, q, Some(&opts), read)
}

#[cfg(unix)]
#[test]
#[ignore = "profile warm search with fine and whole-second change times"]
fn profile_warm_source_revalidation() {
    use crate::code_graph::search::COARSE_CHANGE_TIME;

    let inputs = (0..96)
        .map(|n| {
            (
                format!("file_{n:03}.py"),
                format!("def symbol_{n:03}(): pass\n# {}\n", "x".repeat(32 * 1024)),
            )
        })
        .collect::<Vec<_>>();
    let refs = inputs
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect::<Vec<_>>();
    let temp = fixture(&refs);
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
            "profile",
        ],
    );
    run(root, Mode::Refresh, Path::new("unused")).unwrap();

    for coarse in [false, true] {
        COARSE_CHANGE_TIME.with(|flag| flag.set(coarse));
        assert_eq!(query(root, "symbol_000").status, Status::Current);
        let mut calls = 0;
        let mut bytes = 0;
        let start = std::time::Instant::now();
        for _ in 0..12 {
            let report = request(root, "symbol_000", None, |root, path| {
                let data = fs::read(root.join(path)).unwrap();
                calls += 1;
                bytes += data.len();
                Ok(data)
            });
            assert_eq!(report.status, Status::Current);
            assert_eq!(report.results.len(), 1);
            assert_eq!(report.coverage.unwrap().reparsed_modules, 0);
        }
        eprintln!(
            "96 sources, 12 warm searches, forced coarse={coarse}: {calls} source reads, {bytes} bytes, {:?}",
            start.elapsed()
        );
        if coarse {
            assert_eq!(calls, 96 * 12 * 2);
        }
    }
    COARSE_CHANGE_TIME.with(|flag| flag.set(false));
}
