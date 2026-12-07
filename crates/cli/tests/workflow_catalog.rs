use std::{
    fs,
    io::Read,
    path::Path,
    process::{Command, Output},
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
