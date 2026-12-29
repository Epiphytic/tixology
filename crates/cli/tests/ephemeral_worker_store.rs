#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn cli(state: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tixology"));
    cmd.env_clear()
        .env("HOME", state)
        .env("XDG_STATE_HOME", state)
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1");
    cmd
}

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn secret_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn report(state: &Path, cmd: &str) -> Value {
    let output = cli(state).args(["credentials", cmd]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fixture(state: &Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let namespace = hex::encode(Sha256::digest(b""));
    let tixology = state.join("tixology");
    let credentials = tixology.join("credentials");
    fs::create_dir_all(&credentials).unwrap();
    let root = tixology.join("worker-credentials");
    let provider = root.join(&namespace);
    let workers = provider.join("workers");
    let leases = provider.join("leases");
    for dir in [&root, &provider, &workers, &leases] {
        private_dir(dir);
    }

    (
        credentials.join(format!("{namespace}.json")),
        workers,
        leases,
    )
}

#[test]
fn gc_removes_private_workers_and_lease_without_native_storage() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path();
    let (inventory_path, workers, leases) = fixture(state);
    let worker = "agent-0123456789abcdef0123456789";
    let tree = "tree-0123456789abcdef01234567";
    let lease = "ab".repeat(32);
    let secret = [1; 32];
    let public = tixology_identity::public_key(&hex::encode(secret)).unwrap();
    secret_file(&workers.join(worker), &secret);
    secret_file(&workers.join(tree), &[3; 32]);
    let tree_public = tixology_identity::public_key(&hex::encode([3; 32])).unwrap();
    let common_dir = state.join("repo/.git");
    let scopes = common_dir.join("tixology/scopes");
    fs::create_dir_all(&scopes).unwrap();
    secret_file(&leases.join(&lease), &[2; 32]);
    let mut inventory = json!({
        "workers": {
            worker: {"created":0, "processes":{}, "public_key": public},
            tree: {"created":0, "processes":{}, "public_key": tree_public, "worktree": {
                "root": state.join("retired-checkout"),
                "registration": scopes.join(format!("{}.json", "ab".repeat(32))),
                "git_dir": common_dir.join("worktrees/retired"),
                "common_dir": common_dir,
            }}
        },
        "leases": {format!("lease:{lease}"): {"owner": public, "expires":0}}
    });
    let pending: Vec<_> = (0..25)
        .map(|id| {
            let mut worker =
                json!({"created":0, "processes":{}, "public_key": format!("legacy-{id}")});
            let profile = if id % 2 == 0 {
                format!("agent-{id:026x}")
            } else {
                let mut worktree = inventory["workers"][tree]["worktree"].clone();
                worktree["registration"] = json!(scopes.join(format!("{id:064x}.json")));
                worker["worktree"] = worktree;
                format!("tree-{id:024x}")
            };
            inventory["workers"][&profile] = worker;
            json!({
                "kind":"worker", "reference": profile,
                "stage":"worker_removal", "reason":"locked_or_denied"
            })
        })
        .collect();
    inventory["cleanup_pending"] = json!(pending);
    fs::write(inventory_path, serde_json::to_vec(&inventory).unwrap()).unwrap();

    let before = report(state, "cleanup-status");
    assert_eq!(before["legacy_pending_count"], 25);
    assert_eq!(before["blocks_automated_workers"], false);
    assert_eq!(before["pending"][0]["legacy"], true);

    let gc = report(state, "gc");
    assert_eq!(gc["removed"], 3);
    assert_eq!(gc["legacy_pending"], 25);
    assert!(!workers.join(worker).exists());
    assert!(!workers.join(tree).exists());
    assert!(!leases.join(lease).exists());
    let status = report(state, "cleanup-status");
    assert_eq!(status["legacy_pending_count"], 25);
    assert_eq!(status["blocks_automated_workers"], false);
    assert_eq!(status["summary"][0]["legacy"], true);
    assert_eq!(status["summary"][0]["reason"], "locked_or_denied");
    assert_eq!(status["summary"][0]["count"], 25);
}

#[test]
fn operator_profile_requires_native_storage() {
    let state = tempfile::tempdir().unwrap();
    let output = cli(state.path())
        .args(["--profile", "operator", "pubkey"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    if cfg!(target_os = "macos") {
        assert!(
            stderr.contains("noninteractive fixture requires an explicit keychain"),
            "{stderr}"
        );
    } else {
        assert!(stderr.contains("Secret Service"), "{stderr}");
    }
    assert!(!state.path().join("tixology/worker-credentials").exists());
}

#[test]
fn revoke_sweeps_retired_worker() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        time::Duration,
    };

    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path();
    let (inventory, workers, _) = fixture(state);
    let worker = "agent-0123456789abcdef0123456789";
    let secret = [1; 32];
    let public = tixology_identity::public_key(&hex::encode(secret)).unwrap();
    secret_file(&workers.join(worker), &secret);
    fs::write(
        inventory,
        json!({
            "workers": {worker: {"created":0, "processes":{}, "public_key":public}},
            "leases": {}
        })
        .to_string(),
    )
    .unwrap();
    let stub = std::thread::spawn(move || {
        let (mut conn, _) = server.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(&mut conn);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.starts_with("POST ") && line.contains("/revoke"),
            "{line}"
        );
        while !line.trim().is_empty() {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        }
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .unwrap();
    });
    let out = cli(state)
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 2))
        .args([
            "--origin",
            &origin,
            "--project",
            "test",
            "subagent",
            "revoke",
            &public,
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    stub.join().unwrap();
    assert!(!workers.join(worker).exists());
}

#[test]
fn gc_retries_after_private_credentials_have_already_been_unlinked() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path();
    let (path, _, _) = fixture(state);
    let worker = "agent-0123456789abcdef0123456789";
    let lease = format!("lease:{}", "ab".repeat(32));
    let public = tixology_identity::public_key(&hex::encode([1; 32])).unwrap();
    fs::write(
        &path,
        json!({
            "workers": {worker: {
                "created": 0, "processes": {}, "public_key": public, "private_store": true
            }},
            "leases": {lease: {"owner": public, "expires": 0, "private_store": true}}
        })
        .to_string(),
    )
    .unwrap();

    assert_eq!(
        report(state, "gc"),
        json!({"removed": 2, "legacy_pending": 0})
    );
    let inventory: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(inventory["workers"], json!({}));
    assert_eq!(inventory["leases"], json!({}));
    assert!(inventory["cleanup_pending"].is_null() || inventory["cleanup_pending"] == json!([]));
    assert_eq!(report(state, "cleanup-status")["legacy_pending_count"], 0);
}

#[test]
fn gc_sweeps_private_temps_without_an_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path();
    let (inventory, workers, leases) = fixture(state);
    let live = workers.join("agent-0123456789abcdef0123456789");
    let stale = workers.join(format!(".tmp-{}", "ab".repeat(16)));
    let hard_link = workers.join(format!(".tmp-{}", "bc".repeat(16)));
    let symlink = workers.join(format!(".tmp-{}", "cd".repeat(16)));
    let directory = workers.join(format!(".tmp-{}", "de".repeat(16)));
    let lease_temp = leases.join(format!(".tmp-{}", "ef".repeat(16)));
    let secret = [1; 32];
    secret_file(&live, &secret);
    secret_file(&stale, &[2; 32]);
    secret_file(&lease_temp, &[3; 32]);
    fs::hard_link(&live, &hard_link).unwrap();
    std::os::unix::fs::symlink(&live, &symlink).unwrap();
    private_dir(&directory);

    assert_eq!(
        report(state, "gc"),
        json!({"removed": 0, "legacy_pending": 0})
    );
    for removed in [stale, hard_link, lease_temp] {
        assert!(!removed.exists(), "{} still exists", removed.display());
    }
    assert_eq!(fs::read(live).unwrap(), secret);
    assert!(symlink.is_symlink());
    assert!(directory.is_dir());
    assert!(!inventory.exists());
}
