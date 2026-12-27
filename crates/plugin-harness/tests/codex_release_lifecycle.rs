//! Mutable locked Codex release registry lifecycle tests plus immutable policy,
//! mode parsing, marketplace guard, and inventory lock verification.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt, symlink},
        io::AsRawFd,
    },
    path::Path,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_plugin_harness::{
    CodexLaunchRequest, CodexScope, MockProcessInspector, SystemProcessInspector,
    codex_inventory_lock,
    codex_release::{
        bind, cancel, collect, finish, hook_marketplace_bytes, mark_good, reject, remember_session,
        repair_current, reserve, session_receipt, verify_hook_marketplace,
    },
    codex_releases_policy, marketplace_guard, parse_codex_mode, select_codex_launch,
    verify_trusted_hooks,
};

const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const THIRD: &str = "cccccccccccccccccccccccccccccccccccccccc";
const SESSION: &str = "9236aaf1-71ca-4f3b-93ed-f9d6e3ed182b";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn private_tempdir() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let home = fs::canonicalize(tmp.path()).unwrap();
    (tmp, home)
}

fn ensure_private_dir_all(dir: &Path) {
    let mut missing = Vec::new();
    let mut cur = dir;
    while fs::symlink_metadata(cur).is_err() {
        missing.push(cur.to_path_buf());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    for p in missing.into_iter().rev() {
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    ensure_private_dir_all(path.parent().unwrap());
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .unwrap();
    f.set_permissions(fs::Permissions::from_mode(mode)).unwrap();
    std::io::Write::write_all(&mut f, bytes).unwrap();
}

fn stage_release(home: &Path, sha: &str, tag: &str, plugin_version: &str) -> String {
    let state = home.join("tixology-releases");
    ensure_private_dir_all(&state);
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let candidate_name = format!("release-{sha}");
    let root = state.join(&candidate_name);
    ensure_private_dir_all(&root);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let plugin_json = serde_json::to_vec(&json!({
        "name": "agent-turn",
        "version": plugin_version
    }))
    .unwrap();
    let hooks_json = serde_json::to_vec(&json!({
        "hooks": {
            "Stop": [{ "hooks": [{ "type": "command", "command": "tix turn update stop" }] }]
        }
    }))
    .unwrap();
    let marketplace = format!("tixology-release-{}", &sha[..12]);
    let mp_json = serde_json::to_vec(&json!({
        "name": marketplace,
        "plugins": [{ "name": "agent-turn" }]
    }))
    .unwrap();

    write_mode(
        &root.join("integrations/agent-turn/plugin.json"),
        &plugin_json,
        0o644,
    );
    write_mode(
        &root.join("integrations/agent-turn/hooks/hooks.json"),
        &hooks_json,
        0o644,
    );
    write_mode(
        &root.join(".agents/plugins/marketplace.json"),
        &mp_json,
        0o644,
    );

    let manifest_bytes = serde_json::to_vec(&json!({
        "format": 1,
        "tag": tag,
        "commit": sha,
        "plugin_version": plugin_version,
        "codex_versions": ["0.177.4", "0.179.0"],
        "files": {
            "plugin.json": { "mode": 0o644, "sha256": sha256_hex(&plugin_json) },
            "hooks/hooks.json": { "mode": 0o644, "sha256": sha256_hex(&hooks_json) }
        }
    }))
    .unwrap();
    let manifest_sha = sha256_hex(&manifest_bytes);
    write_mode(&root.join("manifest.json"), &manifest_bytes, 0o600);

    let bundle_sha = sha256_hex(format!("{tag}:{sha}").as_bytes());
    let pending = serde_json::to_vec(&json!({
        "format": 1,
        "status": "pending",
        "tag": tag,
        "commit": sha,
        "plugin_version": plugin_version,
        "bundle_sha256": bundle_sha,
        "candidate": candidate_name,
        "marketplace": marketplace
    }))
    .unwrap();
    write_mode(&state.join("pending.json"), &pending, 0o600);

    let anchor = serde_json::to_vec(&json!({
        "format": 1,
        "status": "pending",
        "tag": tag,
        "commit": sha,
        "plugin_version": plugin_version,
        "bundle_sha256": bundle_sha,
        "candidate": candidate_name,
        "marketplace": marketplace,
        "manifest_sha256": manifest_sha,
        "marketplace_sha256": sha256_hex(&mp_json)
    }))
    .unwrap();
    write_mode(&state.join(format!("release-{sha}.json")), &anchor, 0o600);
    manifest_sha
}

fn test_scope(ws: &Path) -> CodexScope {
    CodexScope {
        origin: "https://example.invalid".to_owned(),
        project: "sample".to_owned(),
        signer: "1".repeat(64),
        workspace: fs::canonicalize(ws).unwrap().to_string_lossy().into_owned(),
    }
}

#[test]
fn embedded_codex_releases_policy_decodes_cleanly() {
    let policy = codex_releases_policy();
    assert_eq!(policy.schema_version, 1);
    assert_eq!(policy.canonical_plugin_id, "agent-turn@tixology");
    assert_eq!(policy.builder_allowed_config_keys.len(), 11);
    assert!(
        policy
            .compatible_codex_versions
            .contains(&"0.179.0".to_owned())
    );
}

#[test]
fn full_locked_lifecycle_reserve_bind_pin_reject_session_collect_and_repair() {
    let (_tmp, home) = private_tempdir();
    let ws = home.join("ws");
    ensure_private_dir_all(&ws);
    let scope = test_scope(&ws);
    let uid = unsafe { libc::getuid() };
    let launcher_start = format!("{uid} Thu Dec 24 12:00:00 2026");
    let host_start = format!("{uid} Thu Dec 24 12:00:01 2026");
    let inspector = MockProcessInspector::default()
        .with_live(100, launcher_start.clone())
        .with_live(200, host_start.clone());

    let m1 = stage_release(&home, FIRST, "v1.2.3", "0.27.0");
    let sel1 = reserve(&home, &scope, "0.177.4", None, false, None, 100, &inspector)
        .unwrap()
        .unwrap();
    assert_eq!(sel1.receipt.commit, FIRST);
    assert!(sel1.pending);
    let cache_root = home.join("tixology-releases/native-cache").join(FIRST);
    for rel in ["cache", "cache/agent-turn", "cache/agent-turn/0.27.0"] {
        let mode = fs::symlink_metadata(cache_root.join(rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o700, "expected 0o700 for {rel}, got {mode:#o}");
    }
    assert!(mark_good(&home, &sel1.reference).unwrap());
    let current = repair_current(&home).unwrap().unwrap();
    assert!(current.ends_with(&format!("release-{FIRST}")));

    // Bind host process and pin session.
    bind(&home, &sel1.reference, 100, 200, false, &inspector).unwrap();
    remember_session(&home, &sel1.reference, SESSION, None).unwrap();

    // Stage SECOND; default picks SECOND while explicit pin picks FIRST.
    let _m2 = stage_release(&home, SECOND, "v1.3.0", "0.28.0");
    let sel2 = reserve(&home, &scope, "0.177.4", None, false, None, 100, &inspector)
        .unwrap()
        .unwrap();
    assert_eq!(sel2.receipt.commit, SECOND);

    let pin = format!("{FIRST}:{m1}");
    let pinned = reserve(
        &home,
        &scope,
        "0.177.4",
        None,
        false,
        Some(&pin),
        100,
        &inspector,
    )
    .unwrap()
    .unwrap();
    assert_eq!(pinned.receipt.commit, FIRST);

    // Invalid pins fail closed.
    for bad in [
        "",
        FIRST,
        &format!("{FIRST}:{}", "0".repeat(64)),
        &format!("{THIRD}:{}", "0".repeat(64)),
    ] {
        assert!(
            reserve(
                &home,
                &scope,
                "0.177.4",
                None,
                false,
                Some(bad),
                100,
                &inspector
            )
            .is_err()
        );
    }

    // Session resume returns exact receipt pinned to FIRST.
    let saved = session_receipt(&home, SESSION).unwrap().unwrap();
    assert_eq!(saved.commit, FIRST);
    let mut bad_scope = scope.clone();
    bad_scope.project = "other".to_owned();
    assert!(
        reserve(
            &home,
            &bad_scope,
            "0.177.4",
            Some(&saved),
            false,
            None,
            100,
            &inspector
        )
        .is_err()
    );

    // Live host prevents retirement.
    assert!(collect(&home, &inspector).unwrap().removed.is_empty());

    // Reject SECOND rolls current back to FIRST and blocks future launches of SECOND.
    reject(&home, &sel2.reference).unwrap();
    assert!(cancel(&home, &sel2.reference, 100, &inspector).unwrap());
    let after_reject = reserve(&home, &scope, "0.177.4", None, false, None, 100, &inspector)
        .unwrap()
        .unwrap();
    assert_eq!(after_reject.receipt.commit, FIRST);

    // Exited host + live flock on SECOND manifest retains SECOND until unlocked.
    let dead_inspector = MockProcessInspector::default()
        .with_live(100, launcher_start)
        .with_exited(200);
    let sec_manifest = home.join(format!("tixology-releases/release-{SECOND}/manifest.json"));
    let lease = File::open(&sec_manifest).unwrap();
    assert_eq!(
        unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let report_locked = collect(&home, &dead_inspector).unwrap();
    assert!(!report_locked.removed.contains(&format!("release-{SECOND}")));
    drop(lease);

    let report_unlocked = collect(&home, &dead_inspector).unwrap();
    assert!(
        report_unlocked
            .removed
            .contains(&format!("release-{SECOND}"))
    );

    // Finish pinned & original references cleanly.
    finish(&home, &pinned.reference, false, 100, &dead_inspector).unwrap();
    finish(&home, &after_reject.reference, false, 100, &dead_inspector).unwrap();
    finish(&home, &sel1.reference, false, 100, &dead_inspector).unwrap();
    assert!(session_receipt(&home, SESSION).unwrap().is_none());

    // Tampered file digest fails verification.
    let path = home.join(format!(
        "tixology-releases/release-{FIRST}/integrations/agent-turn/plugin.json"
    ));
    fs::write(&path, b"{\"name\":\"tampered\"}").unwrap();
    assert!(
        reserve(
            &home,
            &scope,
            "0.177.4",
            None,
            false,
            None,
            100,
            &dead_inspector
        )
        .is_err()
    );
}

#[test]
fn mode_parser_marketplace_guard_trusted_hooks_and_inventory_lock() {
    let args = vec!["exec".to_owned(), "--json".to_owned(), "prompt".to_owned()];
    assert!(parse_codex_mode(&args, false).unwrap().eligible);
    assert!(!parse_codex_mode(&args, false).unwrap().interactive);
    let non_switch_args = vec![
        "exec".to_owned(),
        "--ephemeral".to_owned(),
        "prompt".to_owned(),
    ];
    assert!(!parse_codex_mode(&non_switch_args, false).unwrap().eligible);

    let builder_args = vec![
        "exec".to_owned(),
        "-c".to_owned(),
        "default_permissions=\"builder\"".to_owned(),
        "--enable".to_owned(),
        "network_proxy".to_owned(),
        "task".to_owned(),
    ];
    assert!(parse_codex_mode(&builder_args, true).unwrap().eligible);
    assert!(!parse_codex_mode(&builder_args, false).unwrap().eligible);

    let bad_resume = vec!["resume".to_owned(), "not-a-uuid".to_owned()];
    assert!(parse_codex_mode(&bad_resume, false).is_err());

    // Marketplace guard shields canonical Git source.
    let (_tmp, home) = private_tempdir();
    write_mode(
        &home.join("config.toml"),
        b"[marketplaces.tixology]\nsource_type = \"git\"\nsource = \"https://github.com/Epiphytic/tixology.git\"\n[plugins.\"agent-turn@tixology\"]\nenabled = true\n",
        0o600,
    );
    write_mode(
        &home.join(".tmp/marketplaces/tixology/.agents/plugins/marketplace.json"),
        &hook_marketplace_bytes(),
        0o644,
    );
    let (opts, pinned) = marketplace_guard(&home).unwrap();
    assert!(!pinned);
    assert!(opts.iter().any(|o| o.contains("source_type=\"local\"")));

    // Trusted hooks check.
    let hooks_path = home.join("hooks.json");
    write_mode(
        &hooks_path,
        &serde_json::to_vec(&json!({
            "hooks": { "Stop": [{ "hooks": [{ "type": "command", "command": "x" }] }] }
        }))
        .unwrap(),
        0o644,
    );
    let ws = home.join("ws");
    ensure_private_dir_all(&ws);
    let sel = tixology_plugin_harness::LaunchSelection {
        receipt: tixology_plugin_harness::codex_release::SelectionReceipt {
            format: 1,
            reference: "a".repeat(32),
            home: home.to_string_lossy().into_owned(),
            scope: test_scope(&ws),
            commit: FIRST.to_owned(),
            manifest_sha256: "b".repeat(64),
        },
        options: Vec::new(),
        plugin_id: "agent-turn@tixology-release-aaaaaaaaaaaa".to_owned(),
        hook_path: hooks_path.clone(),
        reference: "a".repeat(32),
        pending: true,
    };
    let rpc_ok: Value = json!({
        "data": [{
            "cwd": ws,
            "errors": [],
            "hooks": [{
                "source": "plugin",
                "pluginId": sel.plugin_id,
                "enabled": true,
                "trustStatus": "trusted",
                "eventName": "Stop",
                "sourcePath": hooks_path
            }]
        }]
    });
    assert!(verify_trusted_hooks(&rpc_ok, &ws, &sel, true).unwrap());

    // Inventory lock verification rejects symlinks and bad modes, accepts 0700 dir + 0600 0-byte lock.
    let cred_dir = home.join("state/tixology/credentials");
    ensure_private_dir_all(&cred_dir);
    fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let ns = "d".repeat(64);
    let lock_file = cred_dir.join(format!("{ns}.lock"));
    write_mode(&lock_file, b"", 0o600);
    let mut env = BTreeMap::new();
    env.insert("TIXOLOGY_SESSION_SOCKET".to_owned(), "/tmp/sock".to_owned());
    env.insert("TIXOLOGY_SESSION_CAPABILITY".to_owned(), "cap".to_owned());
    env.insert("TIXOLOGY_SESSION_INVENTORY".to_owned(), ns.clone());
    env.insert(
        "XDG_STATE_HOME".to_owned(),
        home.join("state").to_string_lossy().into_owned(),
    );
    assert_eq!(codex_inventory_lock(&env).unwrap(), lock_file);

    let sym = cred_dir.join("sym.lock");
    symlink(&lock_file, &sym).unwrap();
    fs::set_permissions(&lock_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(codex_inventory_lock(&env).is_err());
}

fn python_json_bytes(value: &Value, trailing_newline: bool) -> Vec<u8> {
    let mut s = tixology_turn_policy::execution_brief::python_json_dumps(value).unwrap();
    if trailing_newline {
        s.push('\n');
    }
    s.into_bytes()
}

fn stage_python_compatible_release(
    home: &Path,
    sha: &str,
    tag: &str,
    plugin_version: &str,
    candidate_name: &str,
    marketplace_bytes: &[u8],
    write_pending: bool,
) -> String {
    let state = home.join("tixology-releases");
    ensure_private_dir_all(&state);
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let root = state.join(candidate_name);
    ensure_private_dir_all(&root);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let plugin_json = python_json_bytes(
        &json!({
            "name": "agent-turn",
            "version": plugin_version
        }),
        true,
    );
    let hooks_json = python_json_bytes(
        &json!({
            "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "tix turn update stop" }] }]
            }
        }),
        true,
    );
    let marketplace = format!("tixology-release-{}", &sha[..12]);

    write_mode(
        &root.join("integrations/agent-turn/plugin.json"),
        &plugin_json,
        0o644,
    );
    write_mode(
        &root.join("integrations/agent-turn/hooks/hooks.json"),
        &hooks_json,
        0o644,
    );
    write_mode(
        &root.join(".agents/plugins/marketplace.json"),
        marketplace_bytes,
        0o644,
    );

    let manifest_bytes = python_json_bytes(
        &json!({
            "format": 1,
            "tag": tag,
            "commit": sha,
            "plugin_version": plugin_version,
            "codex_versions": ["0.177.4", "0.179.0"],
            "files": {
                "plugin.json": { "mode": 0o644, "sha256": sha256_hex(&plugin_json) },
                "hooks/hooks.json": { "mode": 0o644, "sha256": sha256_hex(&hooks_json) }
            }
        }),
        true,
    );
    let manifest_sha = sha256_hex(&manifest_bytes);
    write_mode(&root.join("manifest.json"), &manifest_bytes, 0o600);

    let bundle_sha = sha256_hex(format!("{tag}:{sha}").as_bytes());
    if write_pending {
        let pending = python_json_bytes(
            &json!({
                "format": 1,
                "status": "pending",
                "tag": tag,
                "commit": sha,
                "plugin_version": plugin_version,
                "bundle_sha256": bundle_sha,
                "candidate": candidate_name,
                "marketplace": marketplace
            }),
            true,
        );
        write_mode(&state.join("pending.json"), &pending, 0o600);

        let anchor = python_json_bytes(
            &json!({
                "format": 1,
                "status": "pending",
                "tag": tag,
                "commit": sha,
                "plugin_version": plugin_version,
                "bundle_sha256": bundle_sha,
                "candidate": candidate_name,
                "marketplace": marketplace,
                "manifest_sha256": manifest_sha,
                "marketplace_sha256": sha256_hex(marketplace_bytes)
            }),
            true,
        );
        write_mode(&state.join(format!("release-{sha}.json")), &anchor, 0o600);
    }
    manifest_sha
}

fn run_python_registry(script: &str, home: &Path, extra_args: &[&str]) -> String {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let scripts_dir = repo_root.join("integrations/agent-turn/scripts");
    let out = std::process::Command::new("python3")
        .env("PYTHONPATH", &scripts_dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(script)
        .arg(home)
        .args(extra_args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python3 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn python_and_rust_share_codex_home_for_reserve_mark_good_hook_marketplace_and_retire() {
    let (_tmp, home) = private_tempdir();
    let ws = home.join("ws");
    ensure_private_dir_all(&ws);
    let scope = test_scope(&ws);
    let scope_json = serde_json::to_string(&scope).unwrap();
    let my_pid = std::process::id();
    let inspector = SystemProcessInspector;

    // 1. Compare HOOK_MARKETPLACE bytes directly against Python.
    let py_hook_hex = run_python_registry(
        "import codex_release_registry as r; print(r.HOOK_MARKETPLACE.hex())",
        &home,
        &[],
    );
    assert_eq!(hex::encode(hook_marketplace_bytes()), py_hook_hex);

    // 2. Stage FIRST and have Python reserve -> mark_good, then Rust reserve & verify_hook_marketplace.
    let mp_first = python_json_bytes(
        &json!({
            "name": format!("tixology-release-{}", &FIRST[..12]),
            "plugins": [{ "name": "agent-turn" }]
        }),
        true,
    );
    stage_python_compatible_release(
        &home,
        FIRST,
        "v1.2.3",
        "0.27.0",
        &format!("release-{FIRST}"),
        &mp_first,
        true,
    );

    let py_ref1 = run_python_registry(
        r#"
import json, os, sys, codex_release_registry as r
from pathlib import Path
home = Path(sys.argv[1])
scope = json.loads(sys.argv[2])
sel = r.reserve(home, scope=scope, codex_version="0.177.4")
assert sel is not None
assert r.mark_good(home, sel.reference)
r.bind(home, sel.reference, os.getpid())
print(sel.reference)
"#,
        &home,
        &[&scope_json],
    );
    assert_eq!(py_ref1.len(), 32);

    // Rust reserve on Python-built cache must succeed cleanly.
    let rust_sel1 = reserve(
        &home, &scope, "0.177.4", None, false, None, my_pid, &inspector,
    )
    .unwrap()
    .unwrap();
    assert_eq!(rust_sel1.receipt.commit, FIRST);
    assert!(mark_good(&home, &rust_sel1.reference).unwrap());

    // 3. Stage hook-marketplace copy for FIRST and verify from both Rust and Python.
    let hook_dir_name = format!("hook-marketplace-{FIRST}");
    let hook_mp_bytes = hook_marketplace_bytes();
    stage_python_compatible_release(
        &home,
        FIRST,
        "v1.2.3",
        "0.27.0",
        &hook_dir_name,
        &hook_mp_bytes,
        false,
    );
    let hook_dir_str = home
        .join("tixology-releases")
        .join(&hook_dir_name)
        .to_string_lossy()
        .into_owned();
    assert!(verify_hook_marketplace(&home, "local", &hook_dir_str).unwrap());
    let py_hook_ok = run_python_registry(
        r#"
import sys, codex_release_registry as r
from pathlib import Path
ok = r.hook_marketplace(Path(sys.argv[1]), {"source_type": "local", "source": sys.argv[2]})
print("true" if ok else "false")
"#,
        &home,
        &[&hook_dir_str],
    );
    assert_eq!(py_hook_ok, "true");

    // 4. Stage SECOND and have Rust reserve -> mark_good, then Python reserve & mark_good.
    let mp_second = python_json_bytes(
        &json!({
            "name": format!("tixology-release-{}", &SECOND[..12]),
            "plugins": [{ "name": "agent-turn" }]
        }),
        true,
    );
    stage_python_compatible_release(
        &home,
        SECOND,
        "v1.3.0",
        "0.28.0",
        &format!("release-{SECOND}"),
        &mp_second,
        true,
    );

    let rust_sel2 = reserve(
        &home, &scope, "0.177.4", None, false, None, my_pid, &inspector,
    )
    .unwrap()
    .unwrap();
    assert_eq!(rust_sel2.receipt.commit, SECOND);
    assert!(mark_good(&home, &rust_sel2.reference).unwrap());

    let py_ref2 = run_python_registry(
        r#"
import json, sys, codex_release_registry as r
from pathlib import Path
home = Path(sys.argv[1])
scope = json.loads(sys.argv[2])
sel = r.reserve(home, scope=scope, codex_version="0.177.4")
assert sel is not None and sel.receipt["commit"] == sys.argv[3]
assert r.mark_good(home, sel.reference)
print(sel.reference)
"#,
        &home,
        &[&scope_json, SECOND],
    );
    assert_eq!(py_ref2.len(), 32);

    // 5. Stage THIRD, reserve via Rust, reject it via Rust, cancel via Python, then retire via Python.
    let mp_third = python_json_bytes(
        &json!({
            "name": format!("tixology-release-{}", &THIRD[..12]),
            "plugins": [{ "name": "agent-turn" }]
        }),
        true,
    );
    stage_python_compatible_release(
        &home,
        THIRD,
        "v1.4.0",
        "0.29.0",
        &format!("release-{THIRD}"),
        &mp_third,
        true,
    );
    let rust_sel3 = reserve(
        &home, &scope, "0.177.4", None, false, None, my_pid, &inspector,
    )
    .unwrap()
    .unwrap();
    reject(&home, &rust_sel3.reference).unwrap();
    assert!(cancel(&home, &rust_sel3.reference, my_pid, &inspector).unwrap());
    let py_collected = run_python_registry(
        r#"
import json, sys, codex_release_registry as r
from pathlib import Path
rep = r.collect(Path(sys.argv[1]))
print(json.dumps(rep["removed"]))
"#,
        &home,
        &[],
    );
    assert!(
        py_collected.contains(&format!("release-{THIRD}")),
        "Python collect failed to retire Rust-cached THIRD: {py_collected}"
    );

    // 6. Retire Python-cached FIRST via Rust collect after advancing active/previous or rejecting FIRST.
    assert!(cancel(&home, &rust_sel1.reference, my_pid, &inspector).unwrap());
    assert!(cancel(&home, &rust_sel2.reference, my_pid, &inspector).unwrap());
    let fourth = "dddddddddddddddddddddddddddddddddddddddd";
    let mp_fourth = python_json_bytes(
        &json!({
            "name": format!("tixology-release-{}", &fourth[..12]),
            "plugins": [{ "name": "agent-turn" }]
        }),
        true,
    );
    stage_python_compatible_release(
        &home,
        fourth,
        "v1.5.0",
        "0.30.0",
        &format!("release-{fourth}"),
        &mp_fourth,
        true,
    );
    let py_ref4 = run_python_registry(
        r#"
import json, sys, codex_release_registry as r
from pathlib import Path
home = Path(sys.argv[1])
scope = json.loads(sys.argv[2])
sel = r.reserve(home, scope=scope, codex_version="0.177.4")
assert sel is not None
assert r.mark_good(home, sel.reference)
print(sel.reference)
"#,
        &home,
        &[&scope_json],
    );
    assert_eq!(py_ref4.len(), 32);
    // Now active=fourth, previous=SECOND, and py_ref1 was bound to an exited Python PID,
    // so Rust collect retires Python-cached FIRST cleanly.
    let _ = py_ref1;
    let rust_collected = collect(&home, &inspector).unwrap();
    assert!(
        rust_collected.removed.contains(&format!("release-{FIRST}")),
        "Rust collect failed to retire Python-cached FIRST: {rust_collected:?}"
    );
}

#[test]
fn codex_release_review_v1_fixes_trailing_slash_debris_guard_and_launch_selection() {
    let (_tmp, home) = private_tempdir();
    let ws = home.join("ws");
    ensure_private_dir_all(&ws);
    let scope = test_scope(&ws);
    let uid = unsafe { libc::getuid() };
    let launcher_start = format!("{uid} Thu Dec 24 12:00:00 2026");
    let inspector = MockProcessInspector::default().with_live(100, launcher_start);

    // Finding #3: trailing slash in codex_home must normalize to state.parent().
    stage_release(&home, FIRST, "v1.2.3", "0.27.0");
    let home_with_slash = Path::new(&format!("{}/", home.to_string_lossy())).to_path_buf();
    let sel = reserve(
        &home_with_slash,
        &scope,
        "0.177.4",
        None,
        false,
        None,
        100,
        &inspector,
    )
    .unwrap()
    .unwrap();
    assert_eq!(sel.receipt.home, home.to_string_lossy());
    // Subsequent registry read must succeed without "invalid managed release reference".
    assert!(mark_good(&home, &sel.reference).unwrap());

    // Finding #3: trailing slash in scope.workspace must be rejected.
    let mut bad_ws_scope = scope.clone();
    bad_ws_scope.workspace = format!("{}/", ws.to_string_lossy());
    assert!(
        reserve(
            &home,
            &bad_ws_scope,
            "0.177.4",
            None,
            false,
            None,
            100,
            &inspector
        )
        .is_err()
    );

    // Finding #2: marketplace_guard propagates verification error instead of silently returning pinned.
    let (_hook_home, hh) = private_tempdir();
    let bad_hook_dir = hh.join(format!("tixology-releases/hook-marketplace-{FIRST}"));
    ensure_private_dir_all(&bad_hook_dir);
    fs::set_permissions(
        hh.join("tixology-releases"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    write_mode(
        &hh.join("config.toml"),
        format!(
            "[marketplaces.tixology]\nsource_type = \"local\"\nsource = \"{}\"\n[plugins.\"agent-turn@tixology\"]\nenabled = true\n",
            bad_hook_dir.to_string_lossy()
        )
        .as_bytes(),
        0o600,
    );
    assert!(marketplace_guard(&hh).is_err());

    // Finding #8: .cache-* debris inside native-cache/ is collected.
    let debris_dir = home.join("tixology-releases/native-cache/.cache-stale123");
    ensure_private_dir_all(&debris_dir);
    fs::set_permissions(&debris_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let rep = collect(&home, &inspector).unwrap();
    assert!(
        rep.removed.iter().any(|n| n.contains(".cache-stale123")),
        "expected .cache-stale123 in removed: {rep:?}"
    );
    assert!(!debris_dir.exists());

    // Finding #18: empty command returns clean error instead of panicking.
    let empty_req = CodexLaunchRequest {
        command: &[],
        env: &BTreeMap::new(),
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    assert!(select_codex_launch(&empty_req, &inspector, |_, _, _, _, _| Ok(true)).is_err());

    // Finding #7: TIXOLOGY_NATIVE_HELD_LAUNCH_FD keeps launch unmanaged and strips TIXOLOGY_CODEX_RELEASE_PIN.
    let cmd = vec!["codex".to_owned()];
    let mut env = BTreeMap::new();
    env.insert("TIXOLOGY_NATIVE_HELD_LAUNCH_FD".to_owned(), "7".to_owned());
    let held_req = CodexLaunchRequest {
        command: &cmd,
        env: &env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let held = select_codex_launch(&held_req, &inspector, |_, _, _, _, _| Ok(true)).unwrap();
    assert!(held.selection.is_none());

    // Held launch + pin is rejected.
    let mut held_pin_env = env.clone();
    held_pin_env.insert(
        "TIXOLOGY_CODEX_RELEASE_PIN".to_owned(),
        format!("{FIRST}:{}", "0".repeat(64)),
    );
    let held_pin_req = CodexLaunchRequest {
        command: &cmd,
        env: &held_pin_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    assert!(select_codex_launch(&held_pin_req, &inspector, |_, _, _, _, _| Ok(true)).is_err());

    // TIXOLOGY_CODEX_RELEASE_PIN is removed from child_env on launch.
    let m1 = stage_release(&home, FIRST, "v1.2.3", "0.27.0");
    let mut pin_env = BTreeMap::new();
    pin_env.insert(
        "TIXOLOGY_CODEX_RELEASE_PIN".to_owned(),
        format!("{FIRST}:{m1}"),
    );
    let pin_req = CodexLaunchRequest {
        command: &cmd,
        env: &pin_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let pinned_sel = select_codex_launch(&pin_req, &inspector, |_, _, _, _, _| Ok(true)).unwrap();
    assert!(!pinned_sel.env.contains_key("TIXOLOGY_CODEX_RELEASE_PIN"));
    assert!(pinned_sel.selection.is_some());
    assert!(
        cancel(
            &home,
            &pinned_sel.selection.unwrap().reference,
            100,
            &inspector
        )
        .unwrap()
    );

    // Finding #7: no --no-daemon when hold_options is empty.
    let clean_env = BTreeMap::new();
    let req_no_hold = CodexLaunchRequest {
        command: &cmd,
        env: &clean_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: false,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let res_no_hold =
        select_codex_launch(&req_no_hold, &inspector, |_, _, _, _, _| Ok(true)).unwrap();
    assert!(!res_no_hold.command.iter().any(|a| a == "--no-daemon"));

    // Finding #7: non-pool launch with untrusted hooks continues with existing selection instead of failing.
    let req_untrusted = CodexLaunchRequest {
        command: &cmd,
        env: &clean_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let res_untrusted =
        select_codex_launch(&req_untrusted, &inspector, |_, _, _, _, _| Ok(false)).unwrap();
    assert!(res_untrusted.selection.is_none());

    // Finding #7: failed resume on the latest release retries the recorded release.
    remember_session(&home, &sel.reference, SESSION, None).unwrap();
    let _m2 = stage_release(&home, SECOND, "v1.3.0", "0.28.0");
    let resume_cmd = vec!["codex".to_owned(), "resume".to_owned(), SESSION.to_owned()];
    let resume_req = CodexLaunchRequest {
        command: &resume_cmd,
        env: &clean_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let mut seen_commits = Vec::new();
    let resumed = select_codex_launch(&resume_req, &inspector, |_, _, _, candidate, _| {
        seen_commits.push(candidate.receipt.commit.clone());
        Ok(candidate.receipt.commit == FIRST)
    })
    .unwrap();
    assert_eq!(seen_commits, vec![SECOND.to_owned(), FIRST.to_owned()]);
    assert_eq!(resumed.selection.as_ref().unwrap().receipt.commit, FIRST);
    assert!(
        cancel(
            &home,
            &resumed.selection.unwrap().reference,
            100,
            &inspector
        )
        .unwrap()
    );
    // Re-stage FIRST as active/pending reference cleanly for the guard-break test.
    let _ = fs::remove_file(home.join("tixology-releases/pending.json"));
    let _ = stage_release(&home, FIRST, "v1.2.3", "0.27.0");

    // Finding #6: marketplace_guard error during post-review check cancels the reservation!
    let mut active_env = BTreeMap::new();
    active_env.remove("TIXOLOGY_CODEX_RELEASE_PIN");
    let config_path = home.join("config.toml");
    let req_guard_break = CodexLaunchRequest {
        command: &cmd,
        env: &active_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: true,
        launcher_pid: 100,
    };
    let err = select_codex_launch(&req_guard_break, &inspector, |_, _, _, _, _| {
        write_mode(&config_path, b"not valid toml = = =", 0o600);
        Ok(true)
    });
    assert!(err.is_err());
    // Finish the initial session-pinned reservation; if the guard-break reservation leaked, registry.json still has refs!
    let _ = fs::remove_file(&config_path);
    finish(&home, &sel.reference, false, 100, &inspector).unwrap();
    let reg_raw = fs::read_to_string(home.join("tixology-releases/registry.json")).unwrap();
    let reg_val: Value = serde_json::from_str(&reg_raw).unwrap();
    assert!(
        reg_val["refs"].as_object().unwrap().is_empty(),
        "reservation leaked after post-review marketplace_guard error: {reg_val}"
    );

    // v2 Item #5: disabled plugin with broken local marketplace copy does not fail marketplace_guard.
    let (_dis_home, dh) = private_tempdir();
    write_mode(
        &dh.join("config.toml"),
        format!(
            "[marketplaces.tixology]\nsource_type = \"local\"\nsource = \"{}\"\n[plugins.\"agent-turn@tixology\"]\nenabled = false\n",
            dh.join(format!("tixology-releases/hook-marketplace-{FIRST}"))
                .to_string_lossy()
        )
        .as_bytes(),
        0o600,
    );
    let (dis_opts, dis_pinned) = marketplace_guard(&dh).unwrap();
    assert!(dis_opts.is_empty());
    assert!(dis_pinned);

    // v2 Item #6: non-codex executable is untouched; non-codex with pin fails; unenrolled home skips mode parse.
    let bash_cmd = vec!["/bin/bash".to_owned(), "-c".to_owned(), "true".to_owned()];
    let bash_req = CodexLaunchRequest {
        command: &bash_cmd,
        env: &clean_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let bash_res = select_codex_launch(&bash_req, &inspector, |_, _, _, _, _| Ok(true)).unwrap();
    assert_eq!(bash_res.command, bash_cmd);
    assert!(bash_res.selection.is_none());

    let bash_pin_req = CodexLaunchRequest {
        command: &bash_cmd,
        env: &clean_env,
        scope: &scope,
        codex_home: &home,
        codex_version: "0.177.4",
        pin: Some("pin"),
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    assert!(select_codex_launch(&bash_pin_req, &inspector, |_, _, _, _, _| Ok(true)).is_err());

    let (_empty_home, empty_home_path) = private_tempdir();
    let bad_resume_cmd = vec![
        "codex".to_owned(),
        "resume".to_owned(),
        "not-a-uuid".to_owned(),
    ];
    let unenrolled_req = CodexLaunchRequest {
        command: &bad_resume_cmd,
        env: &clean_env,
        scope: &scope,
        codex_home: &empty_home_path,
        codex_version: "0.177.4",
        pin: None,
        allow_fresh: true,
        managed_worker: false,
        pool_admission: false,
        launcher_pid: 100,
    };
    let unenrolled_res =
        select_codex_launch(&unenrolled_req, &inspector, |_, _, _, _, _| Ok(true)).unwrap();
    assert_eq!(unenrolled_res.command, bad_resume_cmd);
}
