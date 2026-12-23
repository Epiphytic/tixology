use serde_json::Value;
use std::process::{Command, Output};

const ISSUER: &str = "https://issuer.example/Realm";
const SUBJECT: &str = "CaseSensitive";

fn call(home: &std::path::Path, project: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tixology"))
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .args([
            "--origin",
            "https://example.com",
            "--project",
            project,
            "session",
            "identity",
        ])
        .args(args)
        .output()
        .unwrap()
}

fn ok(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn bindings_are_exact_scoped_and_preserved_after_retirement() {
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| call(home.path(), "project", args);
    let create = ["create", "oidc", ISSUER, SUBJECT];
    let created = ok(run(&create));
    let id = created["id"].as_str().unwrap();
    assert_eq!(id.len(), 64);
    assert_eq!(created["generation"], 1);
    assert!(!run(&create).status.success());
    ok(call(home.path(), "other", &create));
    ok(run(&["create", "oidc", ISSUER, "casesensitive"]));
    ok(run(&[
        "create",
        "oidc",
        "https://issuer.example/realm",
        SUBJECT,
    ]));
    assert!(!run(&["bind", id, "1", "nostr", "invalid"]).status.success());
    let key = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let bound = ok(run(&["bind", id, "1", "nostr", &key]));
    assert_eq!(bound["generation"], 2);
    assert_eq!(bound["bindings"][0]["credential"]["subject"], SUBJECT);
    assert_eq!(bound["bindings"][1]["credential"]["public_key"], key);
    assert!(!run(&["retire", id, "1"]).status.success());
    let retired = ok(run(&["retire", id, "2"]));
    assert!(retired["retired_at"].is_number());
    assert_eq!(retired["generation"], 3);
    assert!(
        !run(&["bind", id, "3", "oidc", ISSUER, "new"])
            .status
            .success()
    );
    assert!(!run(&["create", "nostr", &key]).status.success());
    let replacement = ok(run(&["create", "oidc", ISSUER, "new"]));
    assert_ne!(created["id"], replacement["id"]);
    assert_eq!(ok(run(&["list"]))[0], retired);
}

#[test]
fn rotation_preserves_independent_binding_history() {
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| call(home.path(), "project", args);
    let old = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let new = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    let created = ok(run(&["create", "nostr", &old]));
    let id = created["id"].as_str().unwrap();
    ok(run(&["bind", id, "1", "oidc", ISSUER, SUBJECT]));
    let unbound = ok(run(&["unbind", id, "2", "nostr", &old]));
    assert_eq!(unbound["bindings"][0]["retired_generation"], 3);
    assert!(unbound["bindings"][0]["retired_at"].is_number());
    assert!(unbound["bindings"][1]["retired_at"].is_null());
    assert!(!run(&["create", "nostr", &old]).status.success());
    ok(run(&["bind", id, "3", "nostr", &new]));
    let rotated = ok(run(&["unbind", id, "4", "oidc", ISSUER, SUBJECT]));
    assert_eq!(rotated["id"], id);
    assert_eq!(rotated["generation"], 5);
    assert!(rotated["bindings"][2]["retired_at"].is_null());
    assert_eq!(rotated["bindings"][1]["retired_generation"], 5);
    assert!(!run(&["unbind", id, "5", "nostr", &old]).status.success());
}

#[test]
fn daemon_accepts_noninteractive_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_tixology"))
        .env_clear()
        .args(["session", "daemon", "--no-prompt", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("--no-prompt"));
}
