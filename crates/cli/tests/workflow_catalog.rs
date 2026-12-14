use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

fn tix(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home)
        .current_dir(home)
        .args(args)
        .output()
        .unwrap()
}

fn catalog(home: &Path, action: &str) -> Output {
    tix(home, &["workflow", "catalog", action])
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn install(home: &Path) -> Value {
    success(catalog(home, "install"));
    serde_json::from_slice(&fs::read(home.join("tixology/workflow-catalog.json")).unwrap()).unwrap()
}

#[test]
fn installs_and_inspects_offline_without_rewriting() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let missing: Value = serde_json::from_slice(&success(catalog(home, "inspect"))).unwrap();
    assert_eq!(missing["entries"], json!([]));
    assert!(!home.join("tixology").exists());

    install(home);
    let path = home.join("tixology/workflow-catalog.json");
    let before = fs::read(&path).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let summary: Value = serde_json::from_slice(&success(catalog(home, "inspect"))).unwrap();
    let entries = summary["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| entry.get("source").is_none()));
    let tree = entries
        .iter()
        .find(|entry| entry["id"] == "https://tixology.dev/workflows/predetermined-tree")
        .unwrap();
    assert_eq!(tree["version"], "1.0.0");
    assert_eq!(
        tree["digest"],
        "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c"
    );
    assert_eq!(tree["provenance"], "official");
    assert_eq!(tree["engine_version"], 1);
    assert_eq!(tree["vocabulary"], "https://tixology.dev/workflow/v1#");
    success(catalog(home, "install"));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn refuses_invalid_catalogs_without_overwriting() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let valid = install(home);
    let path = home.join("tixology/workflow-catalog.json");
    let mut invalid = vec![b"{".to_vec(), vec![b' '; 17 * 1024 * 1024]];
    for (field, value) in [
        ("digest", json!("0".repeat(64))),
        ("source", json!(" ".repeat(128 * 1024 + 1))),
        ("engine_version", json!(2)),
        ("vocabulary", json!("https://tixology.dev/workflow/v2#")),
        ("provenance", json!("local")),
    ] {
        let mut changed = valid.clone();
        changed["entries"][0][field] = value;
        invalid.push(serde_json::to_vec(&changed).unwrap());
    }
    let mut future = valid.clone();
    future["format_version"] = json!(2);
    invalid.push(serde_json::to_vec(&future).unwrap());
    let mut duplicate = valid.clone();
    duplicate["entries"]
        .as_array_mut()
        .unwrap()
        .push(valid["entries"][0].clone());
    invalid.push(serde_json::to_vec(&duplicate).unwrap());

    for bytes in invalid {
        fs::write(&path, &bytes).unwrap();
        for action in ["inspect", "install"] {
            let output = catalog(home, action);
            assert!(
                !output.status.success(),
                "accepted invalid catalog on {action}"
            );
            assert!(output.stdout.is_empty());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_directory_and_leaves() {
    use std::os::unix::fs::symlink;

    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let dir = home.join("tixology");
    let target = home.join("target");
    fs::create_dir(&target).unwrap();
    symlink(&target, &dir).unwrap();
    for action in ["inspect", "install"] {
        let output = catalog(home, action);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("workflow catalog"));
    }
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    fs::remove_file(&dir).unwrap();
    fs::create_dir(&dir).unwrap();

    for leaf in ["workflow-catalog.json", "workflow-catalog.json.lock"] {
        let link = dir.join(leaf);
        let missing = target.join(leaf);
        symlink(&missing, &link).unwrap();
        for action in ["inspect", "install"] {
            let output = catalog(home, action);
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("workflow catalog"));
        }
        assert!(link.is_symlink());
        assert!(!missing.exists());
        fs::remove_file(link).unwrap();
    }
}

#[test]
fn retains_engine_compatible_versions_and_rejects_mutation() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let valid = install(home);
    let path = home.join("tixology/workflow-catalog.json");
    let current = &valid["entries"][0];
    let original = current["source"].as_str().unwrap();
    let fixture = home.join("fixture.ttl");
    for (version, installed) in [("0.9.0", true), ("1.0.0", false), ("1.1.0", true)] {
        let source = if version == "1.0.0" {
            original.replace("build:closeout-ready", "build:renamed-closeout-ready")
        } else {
            original.replace("w:version \"1.0.0\"", &format!("w:version \"{version}\""))
        };
        fs::write(&fixture, &source).unwrap();
        let parsed: Value = serde_json::from_slice(&success(tix(
            home,
            &["workflow", "validate", fixture.to_str().unwrap()],
        )))
        .unwrap();
        assert_eq!(parsed["version"], version);
        assert_ne!(parsed["digest"], current["digest"]);
        let mut entry = current.clone();
        entry["version"] = parsed["version"].clone();
        entry["digest"] = parsed["digest"].clone();
        entry["source"] = json!(source);
        let mut old = valid.clone();
        old["entries"][0] = entry.clone();
        let bytes = serde_json::to_vec(&old).unwrap();
        fs::write(&path, &bytes).unwrap();
        if installed {
            let mut previous = fs::File::open(&path).unwrap();
            fs::write(
                path.with_file_name(".workflow-catalog.stage-interrupted"),
                b"{",
            )
            .unwrap();
            let upgraded = install(home);
            let entries = upgraded["entries"].as_array().unwrap();
            assert_eq!(entries.len(), 3);
            assert!(entries.contains(&entry));
            assert!(entries.contains(current));
            let mut old_snapshot = Vec::new();
            previous.read_to_end(&mut old_snapshot).unwrap();
            assert_eq!(old_snapshot, bytes);
        } else {
            for action in ["inspect", "install"] {
                assert!(!catalog(home, action).status.success());
                assert_eq!(fs::read(&path).unwrap(), bytes);
            }
        }
    }
}

#[test]
fn install_respects_the_catalog_write_lock() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    install(home);
    let path = home.join("tixology/workflow-catalog.json");
    let before = fs::read(&path).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path.with_extension("json.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let output = catalog(home, "install");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("lock"));
    success(catalog(home, "inspect"));
    assert_eq!(fs::read(path).unwrap(), before);
}

fn local_init(home: &Path) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home)
        .env(
            "TIXOLOGY_SECRET_KEY",
            "0000000000000000000000000000000000000000000000000000000000000003",
        )
        .current_dir(home)
        .args(["--project", "fixture", "init"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = child.stdin.take().unwrap().write_all(b"yes\n");
    if let Err(error) = written {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.stderr.is_empty());
    let stdout = success(output);
    assert!(String::from_utf8_lossy(&stdout).starts_with("Configured project fixture"));
    assert!(!String::from_utf8_lossy(&stdout).contains("format_version"));
}

fn global_init_without_keychain(home: &Path) {
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home)
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .current_dir(home)
        .args([
            "--origin",
            "http://127.0.0.1:1",
            "--profile",
            "fixture",
            "init",
            "--global",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("global init did not exit without a keychain");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("fixture requires an explicit keychain")
            || stderr.contains("Secret Service")
            || stderr.contains("native signing key storage requires"),
        "{stderr}"
    );
}

fn assert_first_setup(init: fn(&Path)) {
    let expected = tempfile::tempdir().unwrap();
    install(expected.path());
    let expected = fs::read(expected.path().join("tixology/workflow-catalog.json")).unwrap();

    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let path = home.join("tixology/workflow-catalog.json");
    init(home);
    let before = fs::read(&path).expect("first init must create the workflow catalog");
    assert_eq!(before, expected);
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(path.with_extension("json.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    init(home);
    drop(lock);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);

    let mut older: Value = serde_json::from_slice(&before).unwrap();
    let mut entry = older["entries"][0].clone();
    let source = entry["source"]
        .as_str()
        .unwrap()
        .replace("w:version \"1.0.0\"", "w:version \"0.9.0\"");
    let fixture = home.join("prior.ttl");
    fs::write(&fixture, &source).unwrap();
    let parsed: Value = serde_json::from_slice(&success(tix(
        home,
        &["workflow", "validate", fixture.to_str().unwrap()],
    )))
    .unwrap();
    assert_eq!(parsed["version"], "0.9.0");
    entry["source"] = json!(source);
    entry["version"] = parsed["version"].clone();
    entry["digest"] = parsed["digest"].clone();
    older["entries"] = json!([entry]);
    let prior = serde_json::to_vec(&older).unwrap();
    fs::write(&path, &prior).unwrap();
    success(catalog(home, "inspect"));
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    init(home);
    assert_eq!(fs::read(&path).unwrap(), prior);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
}

#[test]
fn local_init_bootstraps_catalog_once() {
    assert_first_setup(|home| {
        local_init(home);
        assert!(!home.join("tixology/workflow-catalog-consent.json").exists());
    });
}

#[test]
fn global_init_bootstraps_catalog_once_without_keychain() {
    assert_first_setup(global_init_without_keychain);
}

#[test]
fn rejected_named_site_setup_leaves_catalog_absent() {
    for (origin, authorizing_root, expected) in [
        (
            "https://fixture-mismatch.example",
            "fixture-cold",
            "origin differs",
        ),
        ("https://fixture.example", "older-cold", "cold root changed"),
    ] {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        fs::create_dir_all(home.join("deploy/cloudflare")).unwrap();
        fs::write(home.join("deploy/cloudflare/deploy.sh"), "").unwrap();
        fs::write(
            home.join(".env"),
            format!(
                "DEV_HOSTNAME=fixture.example\nDEV_EPOCH_PROFILE=fixture-w2b-absent\nDEV_COLD_ROOT=fixture-cold\nDEV_AUTHORIZING_ROOT={authorizing_root}\n"
            ),
        ).unwrap();
        let output = tix(
            home,
            &["--site", "dev", "--origin", origin, "init", "--global"],
        );
        assert!(!output.status.success());
        assert!(
            !home.join("tixology/workflow-catalog.json").exists(),
            "invalid site setup initialized the workflow catalog"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[test]
fn rejected_local_setup_leaves_catalog_absent() {
    for args in [
        ["--origin", "invalid-origin", "init"],
        ["--project", "invalid/project", "init"],
        ["--profile", "invalid profile", "init"],
    ] {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        assert!(!tix(home, &args).status.success());
        assert!(!home.join("tixology/workflow-catalog.json").exists());
    }
}

const LOCAL_ID: &str = "https://example.test/workflows/tree";
const OFFICIAL_ID: &str = "https://tixology.dev/workflows/predetermined-tree";

fn local_source() -> String {
    include_str!("../../workflow/packages/predetermined-tree.ttl").replace(OFFICIAL_ID, LOCAL_ID)
}

fn add(home: &Path, source: impl AsRef<[u8]>) -> Output {
    fs::write(home.join("local.ttl"), source).unwrap();
    tix(home, &["workflow", "catalog", "add", "local.ttl"])
}

fn add_stdin(home: &Path, source: &str) -> Output {
    use std::{io::Write, process::Stdio};

    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home)
        .current_dir(home)
        .args(["workflow", "catalog", "add", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = child.stdin.take().unwrap().write_all(source.as_bytes());
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        written.unwrap();
    }
    output
}

fn rejected(output: Output, expected: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "{stderr}");
}

#[test]
fn local_add_preserves_version_identity_offline() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let source = local_source();
    let first: Value = serde_json::from_slice(&success(add(home, &source))).unwrap();
    let entry = &first["entries"][0];
    assert_eq!(first["entries"].as_array().unwrap().len(), 1);
    assert_eq!(entry["id"], LOCAL_ID);
    assert_eq!(entry["version"], "1.0.0");
    assert_eq!(entry["provenance"], "local");
    assert!(entry.get("source").is_none());

    let path = home.join("tixology/workflow-catalog.json");
    let before = fs::read(&path).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let equivalent = source.replace("build:", "renamed:");
    let repeated: Value = serde_json::from_slice(&success(add_stdin(home, &equivalent))).unwrap();
    assert_eq!(repeated, first);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    let mutation = source.replace("build:closeout-ready", "build:renamed-closeout-ready");
    rejected(add(home, mutation), "digest conflicts");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);

    let upgrade = source.replace("w:version \"1.0.0\"", "w:version \"1.1.0\"");
    success(add(home, upgrade));
    let summary: Value = serde_json::from_slice(&success(catalog(home, "inspect"))).unwrap();
    let entries = summary["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.contains(entry));
    assert!(entries.iter().any(|entry| entry["version"] == "1.1.0"));
    assert_eq!(fs::read_dir(home.join("tixology")).unwrap().count(), 2);

    let combined = install(home);
    let entries = combined["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries
            .iter()
            .filter(|e| e["provenance"] == "local")
            .count(),
        2
    );
    let before = fs::read(&path).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    local_init(home);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
}

#[test]
fn local_add_rejects_invalid_sources_before_creating_catalog() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let source = local_source();
    for (bytes, expected) in [
        (
            source.replace(LOCAL_ID, OFFICIAL_ID).into_bytes(),
            "reserved",
        ),
        (
            source
                .replace(LOCAL_ID, "https://tixology.dev/workflows/unbundled")
                .into_bytes(),
            "reserved",
        ),
        (
            source
                .replace(LOCAL_ID, "https://tixology.dev/workflow/v1#local")
                .into_bytes(),
            "reserved",
        ),
        (
            source
                .replace(LOCAL_ID, "https://tixology.dev/workflow/v2#local")
                .into_bytes(),
            "reserved",
        ),
        (vec![b' '; 128 * 1024 + 1], "limit"),
        (vec![0xff], "utf-8"),
        (b"{".to_vec(), "Turtle"),
    ] {
        rejected(add(home, bytes), expected);
        assert!(!home.join("tixology").exists());
    }
}

#[test]
fn local_catalog_records_validate_on_read() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    success(add(home, local_source()));
    let path = home.join("tixology/workflow-catalog.json");
    let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (field, value) in [
        ("digest", json!("0".repeat(64))),
        ("version", json!("1.2.0")),
        ("source", json!("{")),
        ("engine_version", json!(2)),
        ("provenance", json!("official")),
        ("provenance", json!("unknown")),
    ] {
        let mut changed = original.clone();
        changed["entries"][0][field] = value;
        let bytes = serde_json::to_vec(&changed).unwrap();
        fs::write(&path, &bytes).unwrap();
        assert!(!catalog(home, "inspect").status.success());
        assert!(!add(home, local_source()).status.success());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn local_add_respects_the_catalog_write_lock() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    install(home);
    let path = home.join("tixology/workflow-catalog.json");
    let before = fs::read(&path).unwrap();
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(path.with_extension("json.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    rejected(add(home, local_source()), "lock");
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn consent_commands_are_offline_and_independent_of_catalog_validation() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let consent = |action| tix(home, &["workflow", "catalog", "consent", action]);
    let inspect = || serde_json::from_slice::<Value>(&success(consent("inspect"))).unwrap();
    assert_eq!(inspect()["status"], "absent");
    assert!(!home.join("tixology").exists());
    let installed = install(home);
    let path = home.join("tixology/workflow-catalog.json");
    fs::write(&path, "{").unwrap();
    success(consent("enable"));
    let enabled = inspect();
    assert_eq!(enabled["status"], "enabled");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let record = home.join("tixology/workflow-catalog-consent.json");
        assert_eq!(
            fs::metadata(record).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for (baseline, entry) in enabled["baselines"]
        .as_array()
        .unwrap()
        .iter()
        .zip(installed["entries"].as_array().unwrap())
    {
        for field in ["id", "version", "digest", "engine_version", "vocabulary"] {
            assert_eq!(baseline[field], entry[field]);
        }
    }
    success(consent("revoke"));
    assert_eq!(inspect()["status"], "revoked");
    assert_eq!(fs::read(&path).unwrap(), b"{");
}

#[test]
fn catalog_upgrade_preview_and_absent_consent_leave_no_files() {
    let home = tempfile::tempdir().unwrap();
    for flags in [&["--preview"][..], &[][..]] {
        let mut args = vec!["workflow", "catalog", "upgrade"];
        args.extend_from_slice(flags);
        let report: Value = serde_json::from_slice(&success(tix(home.path(), &args))).unwrap();
        assert!(
            report["entries"].as_array().unwrap().iter().all(|entry| {
                entry["consent_eligible"] == false && entry["status"] == "skipped"
            })
        );
        assert!(!home.path().join("tixology").exists());
    }
}

fn previous_release(home: &Path) -> Value {
    let installed = install(home);
    let mut prior = installed.clone();
    let mut entry = installed["entries"][0].clone();
    let source = entry["source"]
        .as_str()
        .unwrap()
        .replace("w:version \"1.0.0\"", "w:version \"0.9.0\"");
    let fixture = home.join("previous-release.ttl");
    fs::write(&fixture, &source).unwrap();
    let parsed: Value = serde_json::from_slice(&success(tix(
        home,
        &["workflow", "validate", fixture.to_str().unwrap()],
    )))
    .unwrap();
    entry["source"] = json!(source);
    entry["digest"] = parsed["digest"].clone();
    entry["version"] = parsed["version"].clone();
    prior["entries"][0] = entry;
    fs::write(
        home.join("tixology/workflow-catalog.json"),
        serde_json::to_vec(&prior).unwrap(),
    )
    .unwrap();
    prior
}

fn installed_consent(home: &Path, prior: &Value) {
    let mut consent: Value = serde_json::from_slice(&success(tix(
        home,
        &["workflow", "catalog", "consent", "enable"],
    )))
    .unwrap();
    for field in ["version", "digest"] {
        consent["baselines"][0][field] = prior["entries"][0][field].clone();
    }
    fs::write(
        home.join("tixology/workflow-catalog-consent.json"),
        serde_json::to_vec(&consent).unwrap(),
    )
    .unwrap();
}

fn pubkey(home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home)
        .env(
            "TIXOLOGY_SECRET_KEY",
            "0000000000000000000000000000000000000000000000000000000000000003",
        )
        .current_dir(home)
        .arg("pubkey")
        .output()
        .unwrap()
}

#[test]
fn ordinary_cli_use_applies_only_preapproved_bundle_updates() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let prior = previous_release(home);
    let path = home.join("tixology/workflow-catalog.json");
    let original = fs::read(&path).unwrap();
    let key = success(pubkey(home));
    assert_eq!(fs::read(&path).unwrap(), original);

    success(tix(
        home,
        &[
            "--origin",
            "https://example.test",
            "--project",
            "p",
            "workflow",
            "catalog",
            "select",
            OFFICIAL_ID,
            "0.9.0",
        ],
    ));
    let preferences = home.join("tixology/workflow-preferences.json");
    let pinned = fs::read(&preferences).unwrap();

    installed_consent(home, &prior);
    assert!(!tix(home, &["pubkey"]).status.success());
    success(catalog(home, "inspect"));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(success(pubkey(home)), key);
    let upgraded: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let entries = upgraded["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert!(entries.contains(&prior["entries"][0]));
    assert_eq!(entries[2]["version"], "1.0.0");
    assert_eq!(fs::read(preferences).unwrap(), pinned);
}

#[test]
fn ordinary_cli_use_survives_failed_updates_and_respects_revocation() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let prior = previous_release(home);
    installed_consent(home, &prior);
    let path = home.join("tixology/workflow-catalog.json");
    let original = fs::read(&path).unwrap();
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(path.with_extension("json.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let output = pubkey(home);
    assert!(String::from_utf8_lossy(&output.stderr).contains("workflow catalog"));
    let key = success(output);
    assert_eq!(fs::read(&path).unwrap(), original);
    drop(lock);

    success(tix(home, &["workflow", "catalog", "consent", "revoke"]));
    assert_eq!(success(pubkey(home)), key);
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn discovers_preview_handoff_without_installing_or_contacting_a_provider() {
    use std::net::TcpListener;

    let home = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .env("XDG_CONFIG_HOME", home.path())
            .env(
                "TIXOLOGY_ORIGIN",
                format!("http://{}", listener.local_addr().unwrap()),
            )
            .env("TIXOLOGY_PROJECT", "discovery-probe")
            .env("TIXOLOGY_RECOVERY_RUN_ID", "d1-read-only-fixture")
            .current_dir(home.path())
            .args(["workflow", "catalog", "discover"])
            .output()
            .unwrap()
    };
    let bytes = success(run());
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["execution_authorized"], false);
    let packages = report["contracts"].as_array().unwrap();
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0]["package"]["version"], "0.5.0-preview");
    assert_eq!(packages[1]["package"]["version"], "0.3.0-preview");
    // Independently calculated from compact JSON with sorted keys (Python json.dumps).
    assert_eq!(
        packages[0]["composition_digest"],
        "e81b062e93f81445fcd69faf37b4d451b584ada880aca3fc62e974d8ad9d4c22"
    );
    assert_eq!(
        packages[1]["composition_digest"],
        "30a51b3c255d9e5e0b0f849c86aa09bc490e69688fbb2b9b589af87de88ea280"
    );
    assert_eq!(
        packages[0]["outputs"][0]["shape"],
        packages[1]["inputs"][0]["shape"]
    );
    assert_eq!(packages[0]["outputs"][0], packages[1]["inputs"][0]);
    assert_eq!(
        packages[0]["outputs"][0]["fields"],
        json!([
            "task_id",
            "workflow_digest",
            "work_revision",
            "attempt",
            "artifact_event_id",
            "artifact_sha256",
            "base",
            "head",
            "dispatch_event_id"
        ])
    );
    assert!(packages.iter().all(|contract| contract["preview"] == true));
    let review = packages[1]["steps"].as_array().unwrap();
    assert!(
        review
            .iter()
            .any(|step| step["operation"] == "reviewTechnical")
    );
    assert!(review.iter().all(|step| step["operation"] != "reviewTix"));
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);

    let installed = install(home.path());
    let catalog_path = home.path().join("tixology/workflow-catalog.json");
    let modified = fs::metadata(&catalog_path).unwrap().modified().unwrap();
    let files_before = fs::read_dir(catalog_path.parent().unwrap())
        .unwrap()
        .count();
    assert_eq!(success(run()), bytes);
    assert_eq!(
        fs::read_dir(catalog_path.parent().unwrap())
            .unwrap()
            .count(),
        files_before
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&catalog_path).unwrap()).unwrap(),
        installed
    );
    assert_eq!(
        fs::metadata(&catalog_path).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn resolves_and_verifies_canonical_preview_lock_offline() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let run = |args: &[&str]| {
        let mut command = vec!["workflow", "catalog"];
        command.extend_from_slice(args);
        tix(home, &command)
    };
    let template = success(run(&["resolve", "--template"]));
    let request = home.join("request.json");
    fs::write(&request, &template).unwrap();
    let lock = success(run(&["resolve", "request.json"]));
    let report: Value = serde_json::from_slice(&lock).unwrap();
    assert_eq!(report["execution_authorized"], false);
    assert_eq!(report["packages"].as_array().unwrap().len(), 2);
    assert_eq!(report["providers"].as_array().unwrap().len(), 4);
    let mut shuffled: Value = serde_json::from_slice(&template).unwrap();
    for name in ["packages", "providers", "connections", "external_inputs"] {
        shuffled[name].as_array_mut().unwrap().reverse();
    }
    for provider in shuffled["providers"].as_array_mut().unwrap() {
        for field in ["allowed_actions", "allowed_operations"] {
            provider[field].as_array_mut().unwrap().reverse();
        }
    }
    fs::write(request, serde_json::to_vec_pretty(&shuffled).unwrap()).unwrap();
    assert_eq!(success(run(&["lock", "request.json"])), lock);

    let lock_for = |request: &Value| {
        fs::write(
            home.join("request.json"),
            serde_json::to_vec(request).unwrap(),
        )
        .unwrap();
        serde_json::from_slice::<Value>(&success(run(&["resolve", "request.json"]))).unwrap()
    };
    let mut gated = shuffled.clone();
    gated["approval_gate_enabled"] = json!(true);
    let gated_report = lock_for(&gated);
    assert_ne!(
        gated_report["effective_policy_digest"],
        report["effective_policy_digest"]
    );
    assert!(
        gated_report["packages"][1]["outputs"][0]["state"]
            .as_str()
            .unwrap()
            .ends_with("#approval-request-ready")
    );
    assert!(
        report["packages"][1]["outputs"][0]["state"]
            .as_str()
            .unwrap()
            .ends_with("#ready-to-push")
    );

    let mut prioritized = shuffled.clone();
    prioritized["providers"][0]["priority"] = json!(5);
    let prioritized_report = lock_for(&prioritized);
    assert_eq!(prioritized_report["packages"], report["packages"]);
    assert_eq!(
        prioritized_report["effective_policy"]["operations"],
        report["effective_policy"]["operations"]
    );
    assert_eq!(
        prioritized_report["effective_policy"]["ordered_providers"][3]["priority"],
        5
    );
    assert_ne!(
        prioritized_report["effective_policy_digest"],
        report["effective_policy_digest"]
    );
    assert_ne!(prioritized_report["lock_digest"], report["lock_digest"]);
    assert_eq!(lock_for(&shuffled), report);

    fs::write(home.join("composition.lock"), &lock).unwrap();
    success(run(&["verify", "request.json", "composition.lock"]));
    fs::write(home.join("composition.lock"), [&lock[..], b"\n"].concat()).unwrap();
    let changed = run(&["verify", "request.json", "composition.lock"]);
    assert!(!changed.status.success());
    assert!(changed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("lock bytes do not match"));
    assert_eq!(fs::read_dir(home).unwrap().count(), 2);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn refuses_invalid_preview_composition_requests() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let request = home.join("request.json");
    let template: Value = serde_json::from_slice(&success(tix(
        home,
        &["workflow", "catalog", "resolve", "--template"],
    )))
    .unwrap();
    let reject = |input: &Value, expected: &str| {
        let bytes = serde_json::to_vec(input).unwrap();
        fs::write(&request, &bytes).unwrap();
        let output = tix(home, &["workflow", "catalog", "resolve", "request.json"]);
        assert!(
            !output.status.success(),
            "accepted invalid request for {expected}"
        );
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "expected {expected:?}, got {stderr}"
        );
        assert_eq!(fs::read(&request).unwrap(), bytes);
        assert!(!home.join("tixology").exists());
    };
    let reverse = json!({
        "from": template["connections"][0]["to"],
        "to": template["connections"][0]["from"],
        "shape": template["connections"][0]["shape"],
    });
    let mut cycle = template.clone();
    cycle["connections"].as_array_mut().unwrap().push(reverse);
    reject(&cycle, "composition dependency cycle");
    let mut ambiguous = template.clone();
    ambiguous["providers"]
        .as_array_mut()
        .unwrap()
        .push(template["providers"][0].clone());
    reject(&ambiguous, "ambiguous composition provider");
    let mut missing_provider = template.clone();
    missing_provider["providers"].as_array_mut().unwrap().pop();
    reject(&missing_provider, "missing required composition provider");
    let mut unused_provider = template.clone();
    unused_provider["packages"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    unused_provider["connections"] = json!([]);
    let providers = unused_provider["providers"].as_array_mut().unwrap();
    providers.retain(|provider| {
        provider["capability"]
            .as_str()
            .unwrap()
            .starts_with("tix.workflow.artifact.")
    });
    fs::write(&request, serde_json::to_vec(&unused_provider).unwrap()).unwrap();
    success(tix(
        home,
        &["workflow", "catalog", "resolve", "request.json"],
    ));
    let review = template["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["capability"] == "tix.workflow.review.technical")
        .unwrap();
    unused_provider["providers"]
        .as_array_mut()
        .unwrap()
        .push(review.clone());
    reject(
        &unused_provider,
        "undeclared or incomplete provider authority",
    );
    let mut extra_action = template.clone();
    extra_action["providers"][0]["allowed_actions"]
        .as_array_mut()
        .unwrap()
        .push(json!("grant"));
    reject(&extra_action, "undeclared or incomplete provider authority");
    let mut missing_operation = template.clone();
    missing_operation["providers"][0]["allowed_operations"] = json!([]);
    reject(
        &missing_operation,
        "undeclared or incomplete provider authority",
    );
    let mut unknown_mode = template.clone();
    unknown_mode["providers"][0]["mode"] = json!("unchecked");
    reject(&unknown_mode, "unsupported provider mode");
    let mut provider_pin = template.clone();
    provider_pin["providers"][0]["origin"] = json!("https://example.test/other-origin");
    reject(&provider_pin, "unapproved provider pin");
    let mut wrong_engine = template.clone();
    wrong_engine["engine_version"] = json!(2);
    reject(&wrong_engine, "unsupported composition engine");
    let mut old_package = template.clone();
    old_package["packages"][0]["version"] = json!("1.0.0");
    reject(&old_package, "unapproved package pin");
    let mut duplicate_package = template.clone();
    duplicate_package["packages"]
        .as_array_mut()
        .unwrap()
        .push(template["packages"][0].clone());
    reject(&duplicate_package, "duplicate composition package");
    let mut unknown_package = template.clone();
    unknown_package["packages"][0]["id"] = json!("urn:example:unknown-package");
    reject(&unknown_package, "unknown composition package");
    let mut changed_source = template.clone();
    changed_source["packages"][0]["source_sha256"] = json!("0".repeat(64));
    reject(&changed_source, "unapproved package pin");
    let mut wrong_port = template.clone();
    wrong_port["connections"][0]["shape"] = json!("dispatched-artifact/v2");
    reject(&wrong_port, "missing composition port");
    let mut missing_input = template.clone();
    missing_input["connections"] = json!([]);
    reject(&missing_input, "missing composition input");
    missing_input["external_inputs"] = json!([{
        "package": template["connections"][0]["to"],
        "shape": template["connections"][0]["shape"],
    }]);
    reject(&missing_input, "incompatible composition port");
    let mut duplicate_input = template.clone();
    duplicate_input["connections"]
        .as_array_mut()
        .unwrap()
        .push(template["connections"][0].clone());
    reject(&duplicate_input, "multiple sources for composition input");
    let mut execution = template.clone();
    execution["execution_authorized"] = json!(true);
    reject(&execution, "composition request cannot authorize execution");
    let mut unknown = template;
    unknown["script"] = json!("unused");
    reject(&unknown, "unknown field `script`");
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn rehearses_offline_composition_install_and_rollback_with_pins() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let run = |args: &[&str]| {
        let mut command = vec!["workflow", "catalog"];
        command.extend_from_slice(args);
        tix(home, &command)
    };
    let inspect =
        || -> Value { serde_json::from_slice(&success(run(&["rehearse", "inspect"]))).unwrap() };
    assert_eq!(inspect()["generation"], 0);
    assert_eq!(fs::read_dir(home).unwrap().count(), 0);
    install(home);
    success(tix(
        home,
        &[
            "--origin",
            "https://example.test",
            "--project",
            "offline-test",
            "workflow",
            "catalog",
            "select",
            "https://tixology.dev/workflows/predetermined-tree",
            "1.0.0",
        ],
    ));
    let preference_path = home.join("tixology/workflow-preferences.json");
    let catalog_path = home.join("tixology/workflow-catalog.json");
    let preferences = fs::read(&preference_path).unwrap();
    let catalog = fs::read(&catalog_path).unwrap();

    let request: Value = serde_json::from_slice(&success(run(&["resolve", "--template"]))).unwrap();
    let make_candidate = |stem: &str, gate: bool| {
        let mut request = request.clone();
        request["approval_gate_enabled"] = json!(gate);
        let input = format!("{stem}.json");
        let lock = format!("{stem}.lock");
        let qualification = format!("{stem}.qualification");
        fs::write(home.join(&input), serde_json::to_vec(&request).unwrap()).unwrap();
        let bytes = success(run(&["resolve", &input]));
        let report: Value = serde_json::from_slice(&bytes).unwrap();
        fs::write(home.join(&lock), bytes).unwrap();
        let bytes = success(run(&["rehearse", "qualify", &input, &lock]));
        let qualified: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(qualified["execution_authorized"], false);
        assert_eq!(qualified["lock_digest"], report["lock_digest"]);
        let trials = qualified["trials"].as_array().unwrap();
        assert_eq!(trials.len(), 2);
        for (trial, gate_name) in trials
            .iter()
            .zip(["#ready-to-push", "#approval-request-ready"])
        {
            assert!(
                trial["handoff_state"]
                    .as_str()
                    .unwrap()
                    .ends_with("#ontology-ready")
            );
            assert!(trial["output_state"].as_str().unwrap().ends_with(gate_name));
            assert_eq!(trial["transitions"].as_array().unwrap().len(), 6);
        }
        fs::write(home.join(&qualification), bytes).unwrap();
        (
            input,
            lock,
            qualification,
            report["lock_digest"].as_str().unwrap().to_owned(),
        )
    };
    let baseline = make_candidate("baseline", false);
    let successor = make_candidate("successor", true);
    let install_candidate = |candidate: &(String, String, String, String), generation: &str| {
        run(&[
            "rehearse",
            "install",
            &candidate.0,
            &candidate.1,
            &candidate.2,
            "--expected-lock-digest",
            &candidate.3,
            "--expected-generation",
            generation,
        ])
    };
    success(install_candidate(&baseline, "0"));
    let state_before_invalid = inspect();
    for artifact in [&successor.1, &successor.2] {
        let path = home.join(artifact);
        let original = fs::read(&path).unwrap();
        fs::write(&path, [&original[..], b"\n"].concat()).unwrap();
        let output = install_candidate(&successor, "1");
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("bytes do not match"));
        assert_eq!(inspect(), state_before_invalid);
        fs::write(path, original).unwrap();
    }
    let mut wrong_review = successor.clone();
    wrong_review.3 = baseline.3.clone();
    let refused = install_candidate(&wrong_review, "1");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("reviewed digest"));
    assert_eq!(inspect(), state_before_invalid);

    success(run(&[
        "rehearse",
        "pin",
        "existing-trial",
        "--expected-generation",
        "1",
    ]));
    success(install_candidate(&successor, "1"));
    let refused = run(&[
        "rehearse",
        "pin",
        "existing-trial",
        "--expected-generation",
        "2",
    ]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("pin is immutable"));
    assert!(!install_candidate(&baseline, "1").status.success());
    success(run(&[
        "rehearse",
        "pin",
        "new-trial",
        "--expected-generation",
        "2",
    ]));
    success(run(&["rehearse", "rollback", "--expected-generation", "2"]));
    let before = inspect();
    assert_eq!(before["generation"], 3);
    assert_eq!(before["active"], baseline.3);
    assert_eq!(before["pins"]["existing-trial"]["lock_digest"], baseline.3);
    assert_eq!(before["pins"]["new-trial"]["lock_digest"], successor.3);
    success(install_candidate(&baseline, "3"));
    assert_eq!(inspect(), before);
    assert_eq!(fs::read(&preference_path).unwrap(), preferences);
    assert_eq!(fs::read(&catalog_path).unwrap(), catalog);
}
