//! CLI integration tests for AAF-04 (`tix ci release-agent` and
//! `tix ci release verify-statement`).

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use bech32::{Bech32, Hrp};
use serde_json::{Value, json};
use tixology_ci_ops::{
    process::{python_compact_ascii_json, sha256_hex},
    release_publish::{BUILD_ASSETS, export_public_statement},
};

fn gen_ed25519_pair(dir: &Path, name: &str) -> ([u8; 32], [u8; 32]) {
    let pem = dir.join(format!("{name}.pem"));
    let pub_der = dir.join(format!("{name}.pub.der"));
    let priv_der = dir.join(format!("{name}.priv.der"));
    assert!(
        Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "ED25519",
                "-out",
                pem.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "pkey",
                "-in",
                pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                priv_der.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "pkey",
                "-in",
                pem.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
                "-out",
                pub_der.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let priv_bytes = fs::read(&priv_der).unwrap();
    let pub_bytes = fs::read(&pub_der).unwrap();
    let sk: [u8; 32] = priv_bytes[priv_bytes.len() - 32..].try_into().unwrap();
    let pk: [u8; 32] = pub_bytes[pub_bytes.len() - 32..].try_into().unwrap();
    (sk, pk)
}

fn sign_ed25519(dir: &Path, name: &str, msg: &[u8]) -> [u8; 64] {
    let pem = dir.join(format!("{name}.pem"));
    let msg_p = dir.join(format!("{name}.msg"));
    let sig_p = dir.join(format!("{name}.sig"));
    fs::write(&msg_p, msg).unwrap();
    assert!(
        Command::new("openssl")
            .args([
                "pkeyutl",
                "-sign",
                "-inkey",
                pem.to_str().unwrap(),
                "-rawin",
                "-in",
                msg_p.to_str().unwrap(),
                "-out",
                sig_p.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    fs::read(&sig_p).unwrap().try_into().unwrap()
}

fn tix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tix")
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn npub(seed: u8) -> String {
    let hex_pk = tixology_identity::public_key(&format!("{:064x}", u64::from(seed))).unwrap();
    let raw: Vec<u8> = (0..hex_pk.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_pk[i..i + 2], 16).unwrap())
        .collect();
    bech32::encode::<Bech32>(Hrp::parse("npub").unwrap(), &raw).unwrap()
}

#[test]
fn release_agent_cli_resolve_grants_enrollment_cli_install_and_ledger() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();

    // Resolve from checked-in .tixology/config.toml.
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "resolve",
            "--config",
            repo_root().join(".tixology/config.toml").to_str().unwrap(),
            "--no-overlay",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resolved: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resolved["placement"], "localvm");
    assert_eq!(resolved["network_isolation_mode"], "localvm-isolated");
    assert_eq!(resolved["repository"], "epiphytic/tixology");
    assert_eq!(resolved["repository_id"], 1_481_722_192);
    assert_eq!(resolved["allow_production_deploy"], false);

    // VerifyGrants accepts valid release-tracking grant set, rejects ordinary task write.
    let ok_grants = root.join("ok-grants.json");
    fs::write(
        &ok_grants,
        json!([
            { "tree": "task", "branch": "/task/", "actions": ["read"] },
            { "tree": "task", "branch": "/task/release/", "actions": ["read", "write"] },
            { "tree": "spec", "branch": "/spec/repository/", "actions": ["read"] },
            { "tree": "history", "branch": "/history/repository/", "actions": ["read"] }
        ])
        .to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "verify-grants",
            "--grants",
            ok_grants.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bad_grants = root.join("bad-grants.json");
    fs::write(
        &bad_grants,
        json!([
            { "tree": "task", "branch": "/task/delivery/", "actions": ["read", "write"] }
        ])
        .to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "verify-grants",
            "--grants",
            bad_grants.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // VerifyEnrollment accepts disjoint isolated enrollment.
    let enroll = root.join("enroll.json");
    fs::write(
        &enroll,
        json!({
            "id": "rel-1",
            "project": "tixology",
            "audience": "tixology-release",
            "release_agent_npub": npub(1),
            "other_role_npubs": {
                "builder": npub(2),
                "reviewer": npub(3),
                "review_fixer": npub(4),
                "detached_integrator": npub(5)
            },
            "placement": "localvm",
            "network_isolation_mode": "localvm-isolated",
            "signer_ref": "secret://roles/release-agent",
            "tag_key_ref": "secret://roles/release-agent/tag-signing",
            "release_mode": "production",
            "repository": "epiphytic/tixology",
            "repository_id": 1_481_722_192,
            "egress_allowlist": ["https://api.github.com"],
            "capacity": 1,
            "max_retries": 3,
            "allow_production_deploy": false
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "verify-enrollment",
            "--enrollment",
            enroll.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // VerifyCliInstall checks both binaries.
    let install_dir = root.join("bin");
    fs::create_dir(&install_dir).unwrap();
    let tix_stub = install_dir.join("tix");
    let tixology_stub = install_dir.join("tixology");
    fs::write(&tix_stub, "#!/bin/sh\necho 'tix 1.52.0'\n").unwrap();
    fs::write(&tixology_stub, "#!/bin/sh\necho 'tixology 1.52.0'\n").unwrap();
    fs::set_permissions(&tix_stub, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&tixology_stub, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "verify-cli-install",
            "--tag",
            "v1.52.0",
            "--install-dir",
            install_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "verify-cli-install",
            "--tag",
            "v1.53.0",
            "--install-dir",
            install_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // LedgerStatus works on private 0700 dir.
    let ledger_dir = root.join("ledger");
    fs::create_dir(&ledger_dir).unwrap();
    fs::set_permissions(&ledger_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "ledger-status",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--max-retries",
            "3",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["ok"], true);
    assert_eq!(status["summary"]["total_records"], 0);
}

#[test]
fn release_verify_statement_cli_verifies_native_export() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let assets = root.join("assets");
    let archive = root.join("archive");
    let stmt_dir = root.join("stmt");
    fs::create_dir(&assets).unwrap();
    fs::create_dir(&archive).unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();

    let commit = "f".repeat(40);
    let tag = "v1.52.0";
    let repo = "disp/repo";
    let mut digests = serde_json::Map::new();
    for name in BUILD_ASSETS {
        let data = format!("cli-{name}");
        fs::write(assets.join(name), data.as_bytes()).unwrap();
        digests.insert(name.to_owned(), json!(sha256_hex(data.as_bytes())));
    }
    let orig = br#"{"type":"tix-release-original-v1"}"#;
    let orig_p = archive.join("original");
    fs::write(&orig_p, orig).unwrap();
    fs::set_permissions(&orig_p, fs::Permissions::from_mode(0o600)).unwrap();

    let (_issuer_sk, issuer_pk) = gen_ed25519_pair(&root, "issuer_key");
    let (release_sk, pin) = gen_ed25519_pair(&root, "release_key");
    let pin_p = root.join("pin");
    let issuer_p = root.join("issuer");
    let key_p = root.join("key");
    fs::write(&pin_p, pin).unwrap();
    fs::write(&issuer_p, issuer_pk).unwrap();
    fs::write(&key_p, release_sk).unwrap();
    for p in [&pin_p, &issuer_p, &key_p] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let stmt = json!({
        "type": "tix-release-approval-v1",
        "repository": repo,
        "tag": tag,
        "commit": commit,
        "sha256": Value::Object(digests),
    });
    let att = json!({
        "type": "tix-private-export-v1",
        "role": "organization-release",
        "original_sha256": sha256_hex(orig),
        "release_key_sha256": sha256_hex(&pin),
        "statement": stmt,
    });
    let sig = sign_ed25519(
        &root,
        "issuer_key",
        python_compact_ascii_json(&att).unwrap().as_bytes(),
    );
    let app_p = archive.join("approval.sig");
    fs::write(&app_p, sig).unwrap();
    fs::set_permissions(&app_p, fs::Permissions::from_mode(0o600)).unwrap();

    export_public_statement(
        tag, &commit, repo, &assets, &pin_p, &stmt_dir, &archive, &issuer_p, &key_p, None, false,
    )
    .unwrap();

    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release",
            "verify-statement",
            "--tag",
            tag,
            "--commit",
            &commit,
            "--repository",
            repo,
            "--assets-dir",
            assets.to_str().unwrap(),
            "--pin",
            pin_p.to_str().unwrap(),
            "--statement-dir",
            stmt_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["verified"], true);

    let bad = Command::new(tix_bin())
        .args([
            "ci",
            "release",
            "verify-statement",
            "--tag",
            "v1.53.0",
            "--commit",
            &commit,
            "--repository",
            repo,
            "--assets-dir",
            assets.to_str().unwrap(),
            "--pin",
            pin_p.to_str().unwrap(),
            "--statement-dir",
            stmt_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}
