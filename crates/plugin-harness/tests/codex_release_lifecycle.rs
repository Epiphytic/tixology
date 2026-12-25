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
    CodexScope, MockProcessInspector, codex_inventory_lock,
    codex_release::{
        bind, cancel, collect, finish, hook_marketplace_bytes, mark_good, reject, remember_session,
        repair_current, reserve, session_receipt,
    },
    codex_releases_policy, marketplace_guard, parse_codex_mode, verify_trusted_hooks,
};

const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const THIRD: &str = "cccccccccccccccccccccccccccccccccccccccc";
const SESSION: &str = "9236aaf1-71ca-4f3b-93ed-f9d6e3ed182b";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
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
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let candidate_name = format!("release-{sha}");
    let root = state.join(&candidate_name);
    fs::create_dir_all(&root).unwrap();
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
    let tmp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(tmp.path()).unwrap();
    let ws = home.join("ws");
    fs::create_dir_all(&ws).unwrap();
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
    let tmp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(tmp.path()).unwrap();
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
    fs::create_dir_all(&ws).unwrap();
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
    fs::create_dir_all(&cred_dir).unwrap();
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
