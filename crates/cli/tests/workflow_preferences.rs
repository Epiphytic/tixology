use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const ORIGIN: &str = "https://fixture.example";
const TREE: &str = "https://tixology.dev/workflows/predetermined-tree";
const POOL: &str = "https://tixology.dev/workflows/suggestion-pool";
const LOCAL: &str = "https://fixture.example/workflows/tree";

struct Fixture {
    home: TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
        }
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
        command
            .env_clear()
            .env("XDG_CONFIG_HOME", self.home.path())
            .env("PATH", std::env::var_os("PATH").unwrap())
            .current_dir(cwd)
            .args(["workflow", "catalog"])
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(self.home.path(), args).output().unwrap()
    }

    fn target(&self, origin: &str, project: &str, args: &[&str]) -> Output {
        self.command(self.home.path(), args)
            .args(["--origin", origin, "--project", project])
            .output()
            .unwrap()
    }

    fn preferences(&self) -> PathBuf {
        self.home.path().join("tixology/workflow-preferences.json")
    }

    fn catalog(&self) -> PathBuf {
        self.preferences().with_file_name("workflow-catalog.json")
    }
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn rejected(output: Output, expected: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "{stderr}");
}

#[test]
fn selections_are_canonical_and_independent_by_origin_project_and_iri() {
    let fixture = Fixture::new();
    let catalog = success(fixture.run(&["install"]));
    let tree = catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == TREE)
        .unwrap();
    success(fixture.target(
        "https://fixture.example/",
        "one",
        &["select", TREE, "1.0.0"],
    ));
    success(fixture.target(ORIGIN, "one", &["select", POOL, "1.0.0"]));

    let selected = success(fixture.target(ORIGIN, "one", &["selected"]));
    assert_eq!(selected["scope"], "local");
    assert_eq!(selected["origin"], ORIGIN);
    assert_eq!(selected["project"], "one");
    let entries = selected["selections"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.contains(&json!({"iri": TREE, "version": "1.0.0", "digest": tree["digest"]})));
    assert!(entries.iter().any(|entry| entry["iri"] == POOL));
    for (origin, project) in [(ORIGIN, "two"), ("https://other.example", "one")] {
        assert_eq!(
            success(fixture.target(origin, project, &["selected"]))["selections"],
            json!([])
        );
    }
}

#[test]
fn install_preserves_local_pin_and_select_can_roll_back() {
    let fixture = Fixture::new();
    let old_source =
        include_str!("../../workflow/packages/predetermined-tree.ttl").replace(TREE, LOCAL);
    let source_path = fixture.home.path().join("local.ttl");
    fs::write(&source_path, &old_source).unwrap();
    let add = ["add", source_path.to_str().unwrap()];
    let catalog = success(fixture.run(&add));
    let old = catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == LOCAL)
        .unwrap();
    let first = success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.0.0"]));
    assert_eq!(first["selections"][0]["digest"], old["digest"]);

    let path = fixture.preferences();
    let before = fs::read(&path).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    fs::write(
        &source_path,
        old_source.replace("w:version \"1.0.0\"", "w:version \"1.1.0\""),
    )
    .unwrap();
    let updated = success(fixture.run(&add));
    let new = updated["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == LOCAL && e["version"] == "1.1.0")
        .unwrap();
    let installed = success(fixture.run(&["install"]));
    assert_eq!(installed["entries"].as_array().unwrap().len(), 4);
    assert_eq!(success(fixture.target(ORIGIN, "one", &["selected"])), first);
    assert_eq!(
        success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.0.0"])),
        first
    );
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

    let newer = success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.1.0"]));
    assert_eq!(newer["selections"][0]["digest"], new["digest"]);
    assert_ne!(newer["selections"][0]["digest"], old["digest"]);
    assert_eq!(
        success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.0.0"])),
        first
    );
}

#[test]
fn selection_rejects_uninstalled_choices_before_writing() {
    let fixture = Fixture::new();
    rejected(
        fixture.target(ORIGIN, "one", &["select", TREE, "1.0.0"]),
        "not installed",
    );
    rejected(
        fixture.target(ORIGIN, "one", &["selected"]),
        "not installed",
    );
    assert!(!fixture.catalog().parent().unwrap().exists());
    success(fixture.run(&["install"]));
    for (iri, version) in [("invalid", "1.0.0"), (TREE, "latest"), (TREE, "1.2.0")] {
        rejected(
            fixture.target(ORIGIN, "one", &["select", iri, version]),
            "not installed",
        );
    }
    assert!(!fixture.preferences().exists());
    assert!(!fixture.preferences().with_extension("json.lock").exists());
}

#[test]
fn selection_rejects_partial_environment_targets_and_sites() {
    let fixture = Fixture::new();
    success(fixture.run(&["install"]));
    for args in [vec!["selected"], vec!["select", TREE, "1.0.0"]] {
        rejected(
            fixture
                .command(fixture.home.path(), &args)
                .env("TIXOLOGY_PROJECT", "one")
                .output()
                .unwrap(),
            "--origin and --project",
        );
        rejected(
            fixture
                .command(fixture.home.path(), &args)
                .env("TIXOLOGY_SITE", "dev")
                .output()
                .unwrap(),
            "--site",
        );
    }
    assert!(!fixture.preferences().exists());
    let result = success(
        fixture
            .command(fixture.home.path(), &["select", TREE, "1.0.0"])
            .env("TIXOLOGY_ORIGIN", ORIGIN)
            .env("TIXOLOGY_PROJECT", "one")
            .env("TIXOLOGY_PROFILE", "missing-signer")
            .env("TIXOLOGY_IDENTITY_FILE", "/missing-identity")
            .output()
            .unwrap(),
    );
    assert_eq!(result["project"], "one");
}

fn git(cwd: &Path, args: &[&str]) {
    let output = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn linked_worktree_inherits_pin_and_rejects_environment_conflicts() {
    let fixture = Fixture::new();
    success(fixture.run(&["install"]));
    let home = fixture.home.path();
    let primary = home.join("primary");
    let linked = home.join("linked");
    git(home, &["init", "primary"]);
    git(
        &primary,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    git(
        &primary,
        &["worktree", "add", "--detach", linked.to_str().unwrap()],
    );
    let primary = fs::canonicalize(primary).unwrap();
    let git_dir = primary.join(".git");
    let metadata = fs::metadata(&git_dir).unwrap();
    let mut id = Sha256::new();
    id.update(b"repository\0");
    id.update(git_dir.as_os_str().as_encoded_bytes());
    if let Ok(created) = metadata.created() {
        id.update(b"\0birth\0");
        id.update(
            created
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                .to_be_bytes(),
        );
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            id.update(b"\0inode\0");
            id.update(metadata.dev().to_be_bytes());
            id.update(metadata.ino().to_be_bytes());
        }
    }
    let scopes = home.join("tixology/scopes");
    fs::create_dir(&scopes).unwrap();
    fs::write(
        scopes.join(format!("{}.json", hex::encode(id.finalize()))),
        json!({
            "origin": ORIGIN,
            "project": "one",
            "profile": "missing-signer",
            "public_key": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "checkout_root": primary
        })
        .to_string(),
    )
    .unwrap();

    let selected = success(
        fixture
            .command(&primary, &["select", TREE, "1.0.0"])
            .output()
            .unwrap(),
    );
    assert_eq!(
        success(fixture.command(&linked, &["selected"]).output().unwrap()),
        selected
    );
    for (name, value, expected) in [
        ("TIXOLOGY_PROJECT", "other", "project conflicts"),
        (
            "TIXOLOGY_ORIGIN",
            "https://other.example",
            "origin conflicts",
        ),
    ] {
        for args in [vec!["selected"], vec!["select", TREE, "1.0.0"]] {
            rejected(
                fixture
                    .command(&linked, &args)
                    .env(name, value)
                    .output()
                    .unwrap(),
                expected,
            );
        }
    }
}

#[test]
fn selection_fails_closed_on_bad_or_orphan_preferences() {
    let fixture = Fixture::new();
    success(fixture.run(&["install"]));
    success(fixture.target(ORIGIN, "one", &["select", TREE, "1.0.0"]));
    let path = fixture.preferences();
    let good = fs::read(&path).unwrap();
    let valid: Value = serde_json::from_slice(&good).unwrap();
    let mut future = valid.clone();
    future["format_version"] = json!(2);
    let mut unknown = valid.clone();
    unknown["selections"][0]["extra"] = json!(true);
    let mut orphan = valid.clone();
    orphan["selections"][0]["version"] = json!("8.0.0");
    let mut wrong_digest = valid.clone();
    wrong_digest["selections"][0]["digest"] = json!("0".repeat(64));
    let mut duplicate = valid.clone();
    duplicate["selections"]
        .as_array_mut()
        .unwrap()
        .push(valid["selections"][0].clone());
    for (bytes, error) in [
        (b"{".to_vec(), "malformed"),
        (vec![b' '; 1024 * 1024 + 1], "size limit"),
        (serde_json::to_vec(&future).unwrap(), "format version"),
        (serde_json::to_vec(&unknown).unwrap(), "malformed"),
        (serde_json::to_vec(&duplicate).unwrap(), "duplicate"),
        (serde_json::to_vec(&orphan).unwrap(), "not installed"),
        (serde_json::to_vec(&wrong_digest).unwrap(), "digest"),
    ] {
        fs::write(&path, &bytes).unwrap();
        rejected(fixture.target(ORIGIN, "one", &["selected"]), error);
        rejected(
            fixture.target(ORIGIN, "one", &["select", POOL, "1.0.0"]),
            error,
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    fs::write(&path, &good).unwrap();
    fs::remove_file(fixture.catalog()).unwrap();
    rejected(
        fixture.target(ORIGIN, "one", &["selected"]),
        "not installed",
    );
    fs::write(fixture.catalog(), b"{").unwrap();
    for args in [vec!["selected"], vec!["select", TREE, "1.0.0"]] {
        rejected(fixture.target(ORIGIN, "one", &args), "malformed catalog");
    }
    assert_eq!(fs::read(&path).unwrap(), good);
}

#[cfg(unix)]
#[test]
fn selection_rejects_symlinks_and_respects_preferences_lock() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    success(fixture.run(&["install"]));
    let path = fixture.preferences();
    let select = ["select", TREE, "1.0.0"];
    let outside = fixture.home.path().join("outside");
    fs::write(&outside, b"outside").unwrap();
    symlink(&outside, &path).unwrap();
    rejected(fixture.target(ORIGIN, "one", &["selected"]), "file type");
    rejected(fixture.target(ORIGIN, "one", &select), "file type");
    assert_eq!(fs::read(&outside).unwrap(), b"outside");
    fs::remove_file(&path).unwrap();

    success(fixture.target(ORIGIN, "one", &select));
    let lock_path = path.with_extension("json.lock");
    let lock = fs::OpenOptions::new().write(true).open(&lock_path).unwrap();
    lock.try_lock().unwrap();
    rejected(
        fixture.target(ORIGIN, "one", &["select", POOL, "1.0.0"]),
        "lock",
    );
    let selected = success(fixture.target(ORIGIN, "one", &["selected"]));
    assert_eq!(selected["selections"].as_array().unwrap().len(), 1);
    drop(lock);

    fs::remove_file(&lock_path).unwrap();
    symlink(&outside, &lock_path).unwrap();
    rejected(fixture.target(ORIGIN, "one", &select), "lock");
    assert_eq!(fs::read(outside).unwrap(), b"outside");
}

#[test]
fn stale_preferences_are_project_scoped_and_replaceable() {
    let fixture = Fixture::new();
    let source_path = fixture.home.path().join("local.ttl");
    let source =
        include_str!("../../workflow/packages/predetermined-tree.ttl").replace(TREE, LOCAL);
    fs::write(&source_path, &source).unwrap();
    success(fixture.run(&["add", source_path.to_str().unwrap()]));
    success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.0.0"]));
    fs::remove_file(fixture.catalog()).unwrap();
    success(fixture.run(&["install"]));
    rejected(
        fixture.target(ORIGIN, "one", &["selected"]),
        "not installed",
    );
    assert_eq!(
        success(fixture.target(ORIGIN, "two", &["selected"]))["selections"],
        json!([])
    );
    success(fixture.target(ORIGIN, "two", &["select", TREE, "1.0.0"]));

    let replacement = source.replace("w:version \"1.0.0\"", "w:version \"1.1.0\"");
    fs::write(&source_path, replacement).unwrap();
    success(fixture.run(&["add", source_path.to_str().unwrap()]));
    let repaired = success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.1.0"]));
    assert_eq!(repaired["selections"][0]["version"], "1.1.0");
    assert_eq!(
        success(fixture.target(ORIGIN, "one", &["selected"])),
        repaired
    );
    assert_eq!(
        success(fixture.target(ORIGIN, "two", &["selected"]))["selections"][0]["iri"],
        TREE
    );
}

#[test]
fn export_uses_the_exact_selected_package_and_rejects_unpinned_workflows() {
    let fixture = Fixture::new();
    success(fixture.run(&["install"]));
    rejected(
        fixture.target(ORIGIN, "one", &["export", TREE]),
        "no local selection",
    );

    let source =
        include_str!("../../workflow/packages/predetermined-tree.ttl").replace(TREE, LOCAL);
    let path = fixture.home.path().join("custom.ttl");
    fs::write(&path, &source).unwrap();
    let add = ["add", path.to_str().unwrap()];
    success(fixture.run(&add));
    success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.0.0"]));
    let newer = source.replace("w:version \"1.0.0\"", "w:version \"1.1.0\"");
    fs::write(&path, &newer).unwrap();
    success(fixture.run(&add));

    let export = |expected: &str| {
        let output = fixture.target(ORIGIN, "one", &["export", LOCAL]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected.as_bytes());
    };
    export(&source);
    success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.1.0"]));
    export(&newer);
    success(fixture.target(ORIGIN, "one", &["select", LOCAL, "1.0.0"]));
    export(&source);

    let path = fixture.preferences();
    let mut preferences: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    preferences["selections"][0]["digest"] = json!("0".repeat(64));
    fs::write(path, serde_json::to_vec(&preferences).unwrap()).unwrap();
    rejected(
        fixture.target(ORIGIN, "one", &["export", LOCAL]),
        "selection digest",
    );
}
