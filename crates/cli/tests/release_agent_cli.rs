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

fn sign_placement_attestation(seed: u8, payload: &Value) -> Value {
    use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
    use sha2::{Digest, Sha256};

    let sk_hex = format!("{:064x}", u64::from(seed));
    let sk_bytes: [u8; 32] = hex::decode(sk_hex).unwrap().try_into().unwrap();
    let sk = SigningKey::from_bytes(&sk_bytes).unwrap();
    let canonical = python_compact_ascii_json(payload).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"tixology-release-placement-attestation-v1\0");
    hasher.update(canonical.as_bytes());
    let digest = hasher.finalize();
    let sig = sk.sign_prehash(&digest).unwrap();
    json!({
        "payload": payload,
        "provisioner_pubkey": npub(seed),
        "signature_hex": hex::encode(sig.to_bytes()),
    })
}

fn now_secs_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn local_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return "unknown".into();
    }
    let len = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).trim().to_owned()
}

fn dedicated_host_payload(gh_base: &str, shared: bool, issued_at: u64, expires_at: u64) -> Value {
    json!({
        "placement": "local",
        "network_isolation_mode": "dedicated-host",
        "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
        "host_or_guest_id": local_hostname(),
        "dedicated_host": true,
        "shared_worktree_or_pool": shared,
        "issued_at_secs": issued_at,
        "expires_at_secs": expires_at
    })
}

#[test]
fn release_agent_cli_resolve_grants_enrollment_cli_install_and_ledger() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();

    // Checked-in .tixology/config.toml ships with release_agent enabled.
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
        "expected enabled checked-in config, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Explicit disabled config fails closed with release_agent_disabled.
    let disabled_cfg = root.join("disabled-config.toml");
    let base_toml = fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    let disabled_toml = base_toml.replacen(
        "[listeners.release_agent]\nenabled = true",
        "[listeners.release_agent]\nenabled = false",
        1,
    );
    fs::write(&disabled_cfg, disabled_toml).unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "resolve",
            "--config",
            disabled_cfg.to_str().unwrap(),
            "--no-overlay",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("release_agent_disabled"),
        "expected release_agent_disabled, got: {stderr}"
    );

    // Resolve from an enabled temp config.
    let enabled_cfg = root.join("enabled-config.toml");
    fs::write(&enabled_cfg, &base_toml).unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "resolve",
            "--config",
            enabled_cfg.to_str().unwrap(),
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

#[derive(Default)]
struct StubGhState {
    repo_name: String,
    repo_id: i64,
    compare_status: String,
    workflow_event: String,
    workflow_branch: String,
    commit: String,
    author_id: i64,
    author_login: String,
    refs: std::collections::BTreeMap<String, Value>,
    tags: std::collections::BTreeMap<String, Value>,
    releases: Vec<Value>,
    assets: std::collections::BTreeMap<i64, Vec<Value>>,
    blobs: std::collections::BTreeMap<i64, Vec<u8>>,
    next_release_id: i64,
    next_asset_id: i64,
}

fn start_loopback_gh(
    state: std::sync::Arc<std::sync::Mutex<StubGhState>>,
) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let base_ret = base.clone();
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let header_end = loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(hend) = header_end else { continue };
            let header_str = String::from_utf8_lossy(&buf[..hend]).to_string();
            let mut lines = header_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let full_path = parts.next().unwrap_or("/");
            let content_len: usize = lines
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body = buf[hend..].to_vec();
            while body.len() < content_len {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                }
            }
            body.truncate(content_len);

            let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));
            let mut st = state.lock().unwrap();
            let prefix = format!("/repos/{}", st.repo_name);
            let (status, resp_bytes, content_type): (u16, Vec<u8>, &str) = if method == "GET"
                && path == prefix
            {
                (
                    200,
                    serde_json::to_vec(&json!({
                        "id": st.repo_id,
                        "full_name": st.repo_name,
                    }))
                    .unwrap(),
                    "application/json",
                )
            } else if method == "GET" && path.starts_with(&format!("{prefix}/compare/")) {
                (
                    200,
                    serde_json::to_vec(&json!({ "status": st.compare_status })).unwrap(),
                    "application/json",
                )
            } else if method == "GET"
                && path == format!("{prefix}/actions/workflows/release.yml/runs")
            {
                (
                    200,
                    serde_json::to_vec(&json!({
                        "workflow_runs": [{
                            "id": 9001,
                            "event": st.workflow_event,
                            "head_branch": st.workflow_branch,
                            "head_sha": st.commit,
                            "status": "completed",
                            "conclusion": "success",
                        }]
                    }))
                    .unwrap(),
                    "application/json",
                )
            } else if method == "GET" && path.starts_with(&format!("{prefix}/git/ref/tags/")) {
                let tag = &path[format!("{prefix}/git/ref/tags/").len()..];
                let full_ref = format!("refs/tags/{tag}");
                match st.refs.get(&full_ref) {
                    Some(v) => (200, serde_json::to_vec(v).unwrap(), "application/json"),
                    None => (404, b"{}".to_vec(), "application/json"),
                }
            } else if method == "GET" && path.starts_with(&format!("{prefix}/git/tags/")) {
                let sha = &path[format!("{prefix}/git/tags/").len()..];
                match st.tags.get(sha) {
                    Some(v) => (200, serde_json::to_vec(v).unwrap(), "application/json"),
                    None => (404, b"{}".to_vec(), "application/json"),
                }
            } else if method == "GET" && path == format!("{prefix}/releases") {
                (
                    200,
                    serde_json::to_vec(&st.releases).unwrap(),
                    "application/json",
                )
            } else if method == "GET" && path == format!("{prefix}/git/matching-refs/tags") {
                let vals: Vec<Value> = st.refs.values().cloned().collect();
                (200, serde_json::to_vec(&vals).unwrap(), "application/json")
            } else if method == "GET"
                && path.starts_with(&format!("{prefix}/git/matching-refs/tags/"))
            {
                let tag = &path[format!("{prefix}/git/matching-refs/tags/").len()..];
                let full_ref = format!("refs/tags/{tag}");
                let vals: Vec<Value> = st.refs.get(&full_ref).cloned().into_iter().collect();
                (200, serde_json::to_vec(&vals).unwrap(), "application/json")
            } else if method == "GET"
                && path.starts_with(&format!("{prefix}/releases/"))
                && path.ends_with("/assets")
            {
                let rid_s =
                    &path[format!("{prefix}/releases/").len()..path.len() - "/assets".len()];
                let rid: i64 = rid_s.parse().unwrap_or(0);
                let arr = st.assets.get(&rid).cloned().unwrap_or_default();
                (200, serde_json::to_vec(&arr).unwrap(), "application/json")
            } else if method == "GET" && path.starts_with(&format!("{prefix}/releases/assets/")) {
                let aid_s = &path[format!("{prefix}/releases/assets/").len()..];
                let aid: i64 = aid_s.parse().unwrap_or(0);
                match st.blobs.get(&aid) {
                    Some(b) => (200, b.clone(), "application/octet-stream"),
                    None => (404, b"{}".to_vec(), "application/json"),
                }
            } else if method == "GET" && path.starts_with(&format!("{prefix}/releases/")) {
                let rid_s = &path[format!("{prefix}/releases/").len()..];
                let rid: i64 = rid_s.parse().unwrap_or(0);
                match st.releases.iter().find(|r| r["id"].as_i64() == Some(rid)) {
                    Some(r) => (200, serde_json::to_vec(r).unwrap(), "application/json"),
                    None => (404, b"{}".to_vec(), "application/json"),
                }
            } else if method == "POST" && path == format!("{prefix}/git/tags") {
                let req: Value = serde_json::from_slice(&body).unwrap();
                let sha = sha256_hex(&body)[..40].to_owned();
                let message = req["message"].as_str().unwrap_or("");
                let marker = "-----BEGIN SSH SIGNATURE-----";
                let verification = if let Some((prefix_msg, sig_rest)) = message.split_once(marker)
                {
                    let sig = format!("{marker}{sig_rest}");
                    let payload = tixology_ci_ops::release_publish::build_tag_payload(
                        req["tag"].as_str().unwrap(),
                        req["object"].as_str().unwrap(),
                        req["tagger"]["name"].as_str().unwrap(),
                        req["tagger"]["email"].as_str().unwrap(),
                        1_700_000_000,
                        prefix_msg,
                    )
                    .unwrap();
                    json!({
                        "verified": true,
                        "reason": "valid",
                        "payload": String::from_utf8(payload).unwrap(),
                        "signature": sig,
                    })
                } else {
                    json!({
                        "verified": false,
                        "reason": "unsigned",
                        "payload": Value::Null,
                        "signature": Value::Null,
                    })
                };
                let rec = json!({
                    "sha": sha,
                    "tag": req["tag"],
                    "message": req["message"],
                    "tagger": req["tagger"],
                    "object": { "type": req["type"], "sha": req["object"] },
                    "verification": verification,
                });
                st.tags.insert(sha.clone(), rec.clone());
                (201, serde_json::to_vec(&rec).unwrap(), "application/json")
            } else if method == "POST" && path == format!("{prefix}/git/refs") {
                let req: Value = serde_json::from_slice(&body).unwrap();
                let rname = req["ref"].as_str().unwrap().to_owned();
                let sha = req["sha"].as_str().unwrap().to_owned();
                let rec = json!({
                    "ref": rname,
                    "object": { "type": "tag", "sha": sha },
                });
                st.refs.insert(rname, rec.clone());
                (201, serde_json::to_vec(&rec).unwrap(), "application/json")
            } else if method == "POST" && path == format!("{prefix}/releases") {
                let req: Value = serde_json::from_slice(&body).unwrap();
                let rid = st.next_release_id;
                st.next_release_id += 1;
                let rec = json!({
                    "id": rid,
                    "tag_name": req["tag_name"],
                    "name": req["name"],
                    "target_commitish": req["target_commitish"],
                    "draft": req["draft"],
                    "prerelease": req["prerelease"],
                    "body": req["body"],
                    "html_url": format!("{base}/releases/{}", req["tag_name"].as_str().unwrap()),
                    "author": { "id": st.author_id, "login": st.author_login },
                });
                st.releases.push(rec.clone());
                st.assets.insert(rid, Vec::new());
                (201, serde_json::to_vec(&rec).unwrap(), "application/json")
            } else if method == "POST"
                && path.starts_with(&format!("{prefix}/releases/"))
                && path.ends_with("/assets")
            {
                let rid_s =
                    &path[format!("{prefix}/releases/").len()..path.len() - "/assets".len()];
                let rid: i64 = rid_s.parse().unwrap_or(0);
                let name = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("name="))
                    .unwrap_or("unknown")
                    .to_owned();
                let aid = st.next_asset_id;
                st.next_asset_id += 1;
                let digest = format!("sha256:{}", sha256_hex(&body));
                st.blobs.insert(aid, body.clone());
                let rec = json!({
                    "id": aid,
                    "name": name,
                    "state": "uploaded",
                    "size": body.len(),
                    "digest": digest,
                    "uploader": { "id": st.author_id },
                });
                st.assets.entry(rid).or_default().push(rec.clone());
                (201, serde_json::to_vec(&rec).unwrap(), "application/json")
            } else if method == "PATCH" && path.starts_with(&format!("{prefix}/releases/")) {
                let rid_s = &path[format!("{prefix}/releases/").len()..];
                let rid: i64 = rid_s.parse().unwrap_or(0);
                let req: Value = serde_json::from_slice(&body).unwrap();
                if let Some(rel) = st
                    .releases
                    .iter_mut()
                    .find(|r| r["id"].as_i64() == Some(rid))
                {
                    if let Some(d) = req.get("draft") {
                        rel["draft"] = d.clone();
                    }
                    (200, serde_json::to_vec(rel).unwrap(), "application/json")
                } else {
                    (404, b"{}".to_vec(), "application/json")
                }
            } else {
                (
                    404,
                    serde_json::to_vec(&json!({ "path": path })).unwrap(),
                    "application/json",
                )
            };
            drop(st);
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        }
    });
    (base_ret, handle)
}

#[test]
fn release_agent_tick_enforces_gates_recovers_dead_pid_and_publishes_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let repo_name = "shadow-org/tixology-rehearsal";
    let repo_id = 4242_i64;
    let tag = "v1.52.0";
    let commit = "a".repeat(40);
    let agent_npub = npub(1);

    let gh_state = std::sync::Arc::new(std::sync::Mutex::new(StubGhState {
        repo_name: repo_name.into(),
        repo_id,
        compare_status: "identical".into(),
        workflow_event: "push".into(),
        workflow_branch: "main".into(),
        commit: commit.clone(),
        author_id: 777001,
        author_login: "tix-release[bot]".into(),
        next_release_id: 100,
        next_asset_id: 500,
        ..Default::default()
    }));
    let (gh_base, _gh_thread) = start_loopback_gh(gh_state.clone());

    let cfg_path = root.join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version = 1
[listeners.release_agent]
enabled = true
placement = "local"
network_isolation_mode = "dedicated-host"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
release_mode = "shadow"
repository = "{repo_name}"
repository_id = {repo_id}
max_slots = 1
max_retries = 3
base_branch = "origin/main"
egress_allowlist = ["{gh_base}", "https://tix.dev.epiphytic.org"]
verify_local_cli_install = true
allow_production_deploy = false
"#
        ),
    )
    .unwrap();

    let enroll_path = root.join("enroll.json");
    let make_enroll = |repo: &str, placement: &str, signer_ref: &str| {
        json!({
            "id": "rel-e2e-1",
            "project": "tixology",
            "audience": "tixology-release",
            "release_agent_npub": agent_npub,
            "other_role_npubs": {
                "builder": npub(2),
                "reviewer": npub(3),
                "review_fixer": npub(4),
                "detached_integrator": npub(5)
            },
            "placement": placement,
            "network_isolation_mode": if placement == "local" { "dedicated-host" } else { "localvm-isolated" },
            "signer_ref": signer_ref,
            "tag_key_ref": "secret://roles/release-agent/tag-signing",
            "release_mode": "shadow",
            "repository": repo,
            "repository_id": repo_id,
            "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
            "capacity": 1,
            "max_retries": 3,
            "allow_production_deploy": false
        })
    };
    fs::write(
        &enroll_path,
        make_enroll(repo_name, "local", "secret://roles/release-agent").to_string(),
    )
    .unwrap();

    let grants_path = root.join("grants.json");
    fs::write(
        &grants_path,
        json!([
            { "tree": "task", "branch": "/task/", "actions": ["read"] },
            { "tree": "task", "branch": "/task/release/", "actions": ["read", "write"] },
            { "tree": "spec", "branch": "/spec/repository/", "actions": ["read"] },
            { "tree": "history", "branch": "/history/repository/", "actions": ["read"] }
        ])
        .to_string(),
    )
    .unwrap();

    let now = now_secs_u64();
    let prov_npub = npub(10);
    let att_payload = dedicated_host_payload(&gh_base, false, now - 10, now + 600);
    let att_path = root.join("att.json");
    fs::write(
        &att_path,
        sign_placement_attestation(10, &att_payload).to_string(),
    )
    .unwrap();

    let item_path = root.join("item.json");
    fs::write(
        &item_path,
        json!({
            "tag": tag,
            "commit": commit,
            "release_ticket_id": "REL-152",
            "release_ticket_branch": "/task/release/v1-52-0/",
            "revision": 1,
            "kind": "PublishAndVerify",
            "notes_pr_number": null,
            "notes_branch": null
        })
        .to_string(),
    )
    .unwrap();

    let ledger_dir = root.join("ledger");
    fs::create_dir(&ledger_dir).unwrap();
    fs::set_permissions(&ledger_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Helper fake tix CLI returning real JSON for whoami, status, and comment.
    let fake_tix = root.join("fake-tix");
    let write_fake_tix = |path: &Path,
                          whoami_npub: &str,
                          ticket_path: &str,
                          empty_comment: bool| {
        let comment_body = if empty_comment {
            "exit 0".to_owned()
        } else {
            r#"printf '{"sequence":42,"task_id":"REL-152","owner":"release-agent","comment":"ok","recorded_at":1700000000,"kind":"comment"}\n'"#.to_owned()
        };
        let script = format!(
            "#!/bin/sh\nset -eu\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --origin|--profile) shift 2 ;;\n    whoami) printf '{{\"profile\":\"release\",\"public_key\":\"00\",\"npub\":\"{whoami_npub}\"}}\\n'; exit 0 ;;\n    status) printf '{{\"task\":{{\"id\":\"REL-152\",\"path\":\"{ticket_path}\",\"status\":\"ready\"}}}}\\n'; exit 0 ;;\n    comment) {comment_body} ; exit 0 ;;\n    *) exit 2 ;;\n  esac\ndone\n"
        );
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    write_fake_tix(&fake_tix, &agent_npub, "/task/release/v1-52-0/", false);

    // B1(a): Omitting --publish-inputs fails pre-reserve with zero retry burn across 4 ticks.
    for _ in 0..4 {
        let out = Command::new(tix_bin())
            .args([
                "ci",
                "release-agent",
                "tick",
                "--config",
                cfg_path.to_str().unwrap(),
                "--no-overlay",
                "--state-dir",
                ledger_dir.to_str().unwrap(),
                "--enrollment",
                enroll_path.to_str().unwrap(),
                "--grants",
                grants_path.to_str().unwrap(),
                "--work-item",
                item_path.to_str().unwrap(),
                "--placement-attestation",
                att_path.to_str().unwrap(),
                "--provisioner-pubkey",
                &prov_npub,
                "--api-base",
                &gh_base,
                "--upload-base",
                &gh_base,
                "--tix-bin",
                fake_tix.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("publish_inputs_required"),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let st_out = Command::new(tix_bin())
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
    let st: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st["summary"]["total_records"], 0);

    // B4: Mismatched enrollment field fails pre-reserve.
    let bad_enroll = root.join("bad-enroll.json");
    fs::write(
        &bad_enroll,
        make_enroll("other/repo", "local", "secret://roles/release-agent").to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            bad_enroll.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("enrollment_config_mismatch"));

    // B4: Mismatched signer npub fails pre-reserve (requires --publish-inputs so we hit signer check).
    let wrong_tix = root.join("wrong-tix");
    write_fake_tix(&wrong_tix, &npub(9), "/task/release/v1-52-0/", false);
    let placeholder_pub_inputs = root.join("placeholder-pub-inputs.json");
    fs::write(
        &placeholder_pub_inputs,
        json!({
            "pull": 12,
            "notes_path": root.join("notes.md"),
            "assets_dir": root.join("assets"),
            "statement_dir": root.join("stmt"),
            "pin_path": root.join("pin"),
            "publish_state_dir": root.join("pub-state"),
            "expected_publisher_id": 777001,
            "expected_publisher_login": "tix-release[bot]",
            "tag_key_path": root.join("tag_ed25519"),
            "allowed_signers_path": root.join("allowed_signers"),
            "tag_principal": "release-signer",
            "tagger_name": "Tix Release Bot",
            "tagger_email": "release@tixology.invalid"
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--publish-inputs",
            placeholder_pub_inputs.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            wrong_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("signer_key_mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // NB4 / B5: Signed shared_worktree_or_pool=true fails pre-reserve.
    let shared_att = root.join("shared-att.json");
    let shared_payload = dedicated_host_payload(&gh_base, true, now - 10, now + 600);
    fs::write(
        &shared_att,
        sign_placement_attestation(10, &shared_payload).to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            shared_att.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("shared_host_forbidden"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // NB4: Unsigned, tampered, self-signed, wrong-provisioner, and expired attestations fail pre-reserve.
    let unsigned_att = root.join("unsigned-att.json");
    fs::write(&unsigned_att, att_payload.to_string()).unwrap();
    let mut tampered_val = sign_placement_attestation(10, &att_payload);
    tampered_val["payload"]["host_or_guest_id"] = json!("tampered-host");
    let tampered_att = root.join("tampered-att.json");
    fs::write(&tampered_att, tampered_val.to_string()).unwrap();
    let self_signed_att = root.join("self-signed-att.json");
    fs::write(
        &self_signed_att,
        sign_placement_attestation(1, &att_payload).to_string(),
    )
    .unwrap();
    let wrong_prov_att = root.join("wrong-prov-att.json");
    fs::write(
        &wrong_prov_att,
        sign_placement_attestation(11, &att_payload).to_string(),
    )
    .unwrap();
    let expired_payload = dedicated_host_payload(&gh_base, false, now - 600, now - 10);
    let expired_att = root.join("expired-att.json");
    fs::write(
        &expired_att,
        sign_placement_attestation(10, &expired_payload).to_string(),
    )
    .unwrap();
    // V3-4: Wrong host_or_guest_id, peer-role provisioner, and >24h TTL must all fail pre-reserve.
    let mut wrong_host_payload = att_payload.clone();
    wrong_host_payload["host_or_guest_id"] = json!("not-this-machine");
    let wrong_host_att = root.join("wrong-host-att.json");
    fs::write(
        &wrong_host_att,
        sign_placement_attestation(10, &wrong_host_payload).to_string(),
    )
    .unwrap();
    let ten_year_payload =
        dedicated_host_payload(&gh_base, false, now - 10, now + 10 * 365 * 86400);
    let ten_year_att = root.join("ten-year-att.json");
    fs::write(
        &ten_year_att,
        sign_placement_attestation(10, &ten_year_payload).to_string(),
    )
    .unwrap();
    let peer_prov_att = root.join("peer-prov-att.json");
    fs::write(
        &peer_prov_att,
        sign_placement_attestation(2, &att_payload).to_string(),
    )
    .unwrap();
    for (path, prov_arg, expected_err) in [
        (
            &unsigned_att,
            prov_npub.as_str(),
            "invalid signed placement attestation",
        ),
        (
            &tampered_att,
            prov_npub.as_str(),
            "attestation_signature_invalid",
        ),
        (
            &self_signed_att,
            prov_npub.as_str(),
            "attestation_self_signed_forbidden",
        ),
        (
            &wrong_prov_att,
            prov_npub.as_str(),
            "attestation_provisioner_mismatch",
        ),
        (
            &expired_att,
            prov_npub.as_str(),
            "placement_attestation_expired",
        ),
        (&wrong_host_att, prov_npub.as_str(), "host_id_mismatch"),
        (
            &ten_year_att,
            prov_npub.as_str(),
            "placement_attestation_ttl_exceeded",
        ),
        (
            &peer_prov_att,
            prov_npub.as_str(),
            "attestation_peer_signer_forbidden",
        ),
    ] {
        let prov_override = if std::ptr::eq(path, &peer_prov_att) {
            npub(2)
        } else {
            prov_arg.to_owned()
        };
        let out = Command::new(tix_bin())
            .args([
                "ci",
                "release-agent",
                "tick",
                "--config",
                cfg_path.to_str().unwrap(),
                "--no-overlay",
                "--state-dir",
                ledger_dir.to_str().unwrap(),
                "--enrollment",
                enroll_path.to_str().unwrap(),
                "--grants",
                grants_path.to_str().unwrap(),
                "--work-item",
                item_path.to_str().unwrap(),
                "--placement-attestation",
                path.to_str().unwrap(),
                "--provisioner-pubkey",
                &prov_override,
                "--api-base",
                &gh_base,
                "--upload-base",
                &gh_base,
                "--tix-bin",
                fake_tix.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "expected {expected_err}, got stderr={stderr}"
        );
    }

    // Prepare real assets, Ed25519 statement, SSH tag key, notes, publish_inputs, and setup.sh.
    let assets_dir = root.join("assets");
    let archive_dir = root.join("archive");
    let stmt_dir = root.join("stmt");
    let pub_state = root.join("pub-state");
    let install_dir = root.join("install-bin");
    for d in [&assets_dir, &archive_dir, &pub_state, &install_dir] {
        fs::create_dir(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let host_asset = tixology_ci_ops::release_agent::host_cli_asset_name().unwrap();
    let mut digests = serde_json::Map::new();
    for name in BUILD_ASSETS {
        let data = if name == host_asset {
            format!("#!/bin/sh\nif [ \"$(basename \"$0\")\" = \"tix\" ]; then echo 'tix 1.52.0'; else echo 'tixology 1.52.0'; fi\n# {name}\n").into_bytes()
        } else {
            format!("asset-{name}").into_bytes()
        };
        let p = assets_dir.join(name);
        fs::write(&p, &data).unwrap();
        if name == host_asset {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        digests.insert(name.to_owned(), json!(sha256_hex(&data)));
    }
    let orig_bytes = serde_json::to_vec(&json!({
        "type": "tix-release-original-v1",
        "repository": repo_name,
        "tag": tag,
        "commit": commit,
        "assets": Value::Object(digests.clone()),
    }))
    .unwrap();
    let orig = orig_bytes.as_slice();
    let orig_p = archive_dir.join("original");
    fs::write(&orig_p, orig).unwrap();
    fs::set_permissions(&orig_p, fs::Permissions::from_mode(0o600)).unwrap();
    let (_issuer_sk, issuer_pk) = gen_ed25519_pair(&root, "e2e_issuer");
    let (release_sk, pin) = gen_ed25519_pair(&root, "e2e_release");
    let pin_p = root.join("e2e_pin");
    let issuer_p = root.join("e2e_issuer_pub");
    let key_p = root.join("e2e_release_sk");
    fs::write(&pin_p, pin).unwrap();
    fs::write(&issuer_p, issuer_pk).unwrap();
    fs::write(&key_p, release_sk).unwrap();
    for p in [&pin_p, &issuer_p, &key_p] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let stmt = json!({
        "type": "tix-release-approval-v1",
        "repository": repo_name,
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
        "e2e_issuer",
        python_compact_ascii_json(&att).unwrap().as_bytes(),
    );
    let app_p = archive_dir.join("approval.sig");
    fs::write(&app_p, sig).unwrap();
    fs::set_permissions(&app_p, fs::Permissions::from_mode(0o600)).unwrap();
    export_public_statement(
        tag,
        &commit,
        repo_name,
        &assets_dir,
        &pin_p,
        &stmt_dir,
        &archive_dir,
        &issuer_p,
        &key_p,
        None,
        false,
    )
    .unwrap();

    let tag_key = root.join("tag_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                tag_key.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    fs::set_permissions(&tag_key, fs::Permissions::from_mode(0o600)).unwrap();
    let tag_pub = fs::read_to_string(root.join("tag_ed25519.pub")).unwrap();
    let allowed_signers = root.join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("release-signer {}\n", tag_pub.trim()),
    )
    .unwrap();
    fs::set_permissions(&allowed_signers, fs::Permissions::from_mode(0o600)).unwrap();

    let notes_path = root.join("v1.52.0.md");
    fs::write(&notes_path, "# v1.52.0\n\nNotes.\n").unwrap();
    let token_path = root.join("token");
    fs::write(&token_path, "ghp_disposable_e2e_token\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let pub_inputs_path = root.join("publish-inputs.json");
    fs::write(
        &pub_inputs_path,
        json!({
            "pull": 12,
            "notes_path": notes_path,
            "assets_dir": assets_dir,
            "statement_dir": stmt_dir,
            "pin_path": pin_p,
            "publish_state_dir": pub_state,
            "expected_publisher_id": 777001,
            "expected_publisher_login": "tix-release[bot]",
            "tag_key_path": tag_key,
            "allowed_signers_path": allowed_signers,
            "tag_principal": "release-signer",
            "tagger_name": "Tix Release Bot",
            "tagger_email": "release@tixology.invalid",
            "tag_timestamp": 1700000000,
            "tix_archive_dir": archive_dir
        })
        .to_string(),
    )
    .unwrap();

    let setup_script = root.join("setup.sh");
    fs::write(
        &setup_script,
        format!(
            "#!/bin/sh\nset -eu\n[ \"${{TIX_EXPECTED_RELEASE_TAG:-}}\" = \"{tag}\" ]\n[ \"${{TIX_EXPECTED_RELEASE_COMMIT:-}}\" = \"{commit}\" ]\ncp \"{src}\" \"$TIX_INSTALL_DIR/tix\"\ncp \"{src}\" \"$TIX_INSTALL_DIR/tixology\"\nchmod 755 \"$TIX_INSTALL_DIR/tix\" \"$TIX_INSTALL_DIR/tixology\"\n",
            src = assets_dir.join(host_asset).display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&setup_script, fs::Permissions::from_mode(0o755)).unwrap();

    // S11: Mismatched ticket path from tix status refuses pre-reserve.
    let bad_path_tix = root.join("bad-path-tix");
    write_fake_tix(&bad_path_tix, &agent_npub, "/task/delivery/other/", false);
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--publish-inputs",
            pub_inputs_path.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            bad_path_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("ticket_branch_mismatch"));

    // NS1: Commit not yet on base_branch returns waiting_for_workflow without burning a retry.
    gh_state.lock().unwrap().compare_status = "behind".into();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--publish-inputs",
            pub_inputs_path.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wait_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(wait_val["status"], "waiting_for_workflow");
    gh_state.lock().unwrap().compare_status = "identical".into();

    // B2: Simulate a crashed dead-PID in-flight entry in the ledger and confirm automatic recovery.
    let ledger_json_path = ledger_dir.join("release-agent-ledger.json");
    let mut ledger_val: Value =
        serde_json::from_slice(&fs::read(&ledger_json_path).unwrap()).unwrap();
    let mut host_buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(host_buf.as_mut_ptr().cast(), host_buf.len()) };
    let host_len = host_buf
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(host_buf.len());
    let host_name = if rc == 0 {
        String::from_utf8_lossy(&host_buf[..host_len]).into_owned()
    } else {
        "unknown".into()
    };
    for rec in ledger_val["records"].as_object_mut().unwrap().values_mut() {
        rec["state"] = json!("in_flight");
        rec["owner_pid"] = json!(999_999);
        rec["owner_host"] = json!(host_name);
    }
    fs::write(&ledger_json_path, serde_json::to_vec(&ledger_val).unwrap()).unwrap();
    fs::set_permissions(&ledger_json_path, fs::Permissions::from_mode(0o600)).unwrap();

    // S2: Empty comment receipt (like /usr/bin/true) must fail closed even after B2 recovery!
    let empty_comment_tix = root.join("empty-comment-tix");
    write_fake_tix(
        &empty_comment_tix,
        &agent_npub,
        "/task/release/v1-52-0/",
        true,
    );
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--publish-inputs",
            pub_inputs_path.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            empty_comment_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("tracker_write_invalid"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // B1(b): Now run the final tick with valid receipt -> published_and_verified!
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--publish-inputs",
            pub_inputs_path.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "published_and_verified");
    assert_eq!(val["cli_install_verified"], true);
    assert!(val["tag_sha"].as_str().is_some());
    assert!(val["release_id"].as_i64().is_some());
}

#[test]
fn verify_workflow_release_accepts_live_v151_shape_without_statement() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let repo_name = "shadow-org/tixology-rehearsal";
    let repo_id = 4242_i64;
    let tag = "v1.51.0";
    let commit = "c".repeat(40);
    let agent_npub = npub(1);
    let prov_npub = npub(10);
    let host_asset = tixology_ci_ops::release_agent::host_cli_asset_name().unwrap();

    let mut refs = std::collections::BTreeMap::new();
    // Exact live v1.51.0 shape: lightweight commit tag (object.type == "commit").
    refs.insert(
        format!("refs/tags/{tag}"),
        json!({
            "ref": format!("refs/tags/{tag}"),
            "object": { "type": "commit", "sha": commit },
        }),
    );
    let mut blobs = std::collections::BTreeMap::new();
    let mut rel_assets = Vec::new();
    let mut host_bytes = Vec::new();
    for (idx, name) in BUILD_ASSETS.iter().enumerate() {
        let data = if *name == host_asset {
            let b = format!("#!/bin/sh\nif [ \"$(basename \"$0\")\" = \"tix\" ]; then echo 'tix 1.51.0'; else echo 'tixology 1.51.0'; fi\n# {name}\n").into_bytes();
            host_bytes = b.clone();
            b
        } else {
            format!("wf-{name}").into_bytes()
        };
        let aid = 800 + idx as i64;
        blobs.insert(aid, data.clone());
        rel_assets.push(json!({
            "id": aid,
            "name": name,
            "state": "uploaded",
            "size": data.len(),
            "digest": format!("sha256:{}", sha256_hex(&data)),
            "uploader": { "id": 41898282, "login": "github-actions[bot]" },
        }));
    }
    let mut assets = std::collections::BTreeMap::new();
    assets.insert(51, rel_assets);

    let gh_state = std::sync::Arc::new(std::sync::Mutex::new(StubGhState {
        repo_name: repo_name.into(),
        repo_id,
        compare_status: "identical".into(),
        workflow_event: "workflow_dispatch".into(),
        workflow_branch: "main".into(),
        commit: commit.clone(),
        author_id: 41898282,
        author_login: "github-actions[bot]".into(),
        refs,
        releases: vec![json!({
            "id": 51,
            "tag_name": tag,
            "name": tag,
            "target_commitish": commit,
            "draft": false,
            "prerelease": false,
            "author": { "id": 41898282, "login": "github-actions[bot]" },
        })],
        assets,
        blobs,
        next_release_id: 60,
        next_asset_id: 900,
        ..Default::default()
    }));
    let (gh_base, _gh_thread) = start_loopback_gh(gh_state.clone());

    let cfg_path = root.join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version = 1
[listeners.release_agent]
enabled = true
placement = "local"
network_isolation_mode = "dedicated-host"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
release_mode = "shadow"
repository = "{repo_name}"
repository_id = {repo_id}
max_slots = 1
max_retries = 3
base_branch = "origin/main"
egress_allowlist = ["{gh_base}", "https://tix.dev.epiphytic.org"]
verify_local_cli_install = true
allow_production_deploy = false
"#
        ),
    )
    .unwrap();
    let enroll_path = root.join("enroll.json");
    fs::write(
        &enroll_path,
        json!({
            "id": "rel-wf-1",
            "project": "tixology",
            "audience": "tixology-release",
            "release_agent_npub": agent_npub,
            "other_role_npubs": {
                "builder": npub(2),
                "reviewer": npub(3),
                "review_fixer": npub(4),
                "detached_integrator": npub(5)
            },
            "placement": "local",
            "network_isolation_mode": "dedicated-host",
            "signer_ref": "secret://roles/release-agent",
            "tag_key_ref": "secret://roles/release-agent/tag-signing",
            "release_mode": "shadow",
            "repository": repo_name,
            "repository_id": repo_id,
            "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
            "capacity": 1,
            "max_retries": 3,
            "allow_production_deploy": false
        })
        .to_string(),
    )
    .unwrap();
    let grants_path = root.join("grants.json");
    fs::write(
        &grants_path,
        json!([
            { "tree": "task", "branch": "/task/", "actions": ["read"] },
            { "tree": "task", "branch": "/task/release/", "actions": ["read", "write"] },
            { "tree": "spec", "branch": "/spec/repository/", "actions": ["read"] },
            { "tree": "history", "branch": "/history/repository/", "actions": ["read"] }
        ])
        .to_string(),
    )
    .unwrap();
    let now = now_secs_u64();
    let att_path = root.join("att.json");
    fs::write(
        &att_path,
        sign_placement_attestation(
            10,
            &dedicated_host_payload(&gh_base, false, now - 10, now + 600),
        )
        .to_string(),
    )
    .unwrap();
    let item_path = root.join("item.json");
    fs::write(
        &item_path,
        json!({
            "tag": tag,
            "commit": commit,
            "release_ticket_id": "REL-151",
            "release_ticket_branch": "/task/release/v1-51-0/",
            "revision": 1,
            "kind": "VerifyWorkflowRelease",
            "notes_pr_number": null,
            "notes_branch": null
        })
        .to_string(),
    )
    .unwrap();
    let ledger_dir = root.join("ledger");
    let install_dir = root.join("install-bin");
    for d in [&ledger_dir, &install_dir] {
        fs::create_dir(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let host_bin = root.join("host-tix");
    fs::write(&host_bin, &host_bytes).unwrap();
    fs::set_permissions(&host_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let setup_script = root.join("setup.sh");
    fs::write(
        &setup_script,
        format!(
            "#!/bin/sh\nset -eu\n[ \"${{TIX_EXPECTED_RELEASE_TAG:-}}\" = \"{tag}\" ]\n[ \"${{TIX_EXPECTED_RELEASE_COMMIT:-}}\" = \"{commit}\" ]\ncp \"{src}\" \"$TIX_INSTALL_DIR/tix\"\ncp \"{src}\" \"$TIX_INSTALL_DIR/tixology\"\nchmod 755 \"$TIX_INSTALL_DIR/tix\" \"$TIX_INSTALL_DIR/tixology\"\n",
            src = host_bin.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&setup_script, fs::Permissions::from_mode(0o755)).unwrap();
    let fake_tix = root.join("fake-tix");
    fs::write(
        &fake_tix,
        format!(
            "#!/bin/sh\nset -eu\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --origin|--profile) shift 2 ;;\n    whoami) printf '{{\"profile\":\"release\",\"public_key\":\"00\",\"npub\":\"{agent_npub}\"}}\\n'; exit 0 ;;\n    status) printf '{{\"task\":{{\"id\":\"REL-151\",\"path\":\"/task/release/v1-51-0/\",\"status\":\"ready\"}}}}\\n'; exit 0 ;;\n    comment) printf '{{\"sequence\":7,\"task_id\":\"REL-151\",\"owner\":\"release-agent\",\"comment\":\"ok\",\"recorded_at\":1700000000,\"kind\":\"comment\"}}\\n'; exit 0 ;;\n    *) exit 2 ;;\n  esac\ndone\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_tix, fs::Permissions::from_mode(0o755)).unwrap();

    // S1 + NS1: workflow_dispatch returns waiting_for_workflow (no retry burn).
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wait_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(wait_val["status"], "waiting_for_workflow");

    // V3-2: Local attestation verifier stubs (one failing, one verifying all required flags).
    let fail_verifier = root.join("gh-att-fail");
    fs::write(&fail_verifier, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fail_verifier, fs::Permissions::from_mode(0o755)).unwrap();

    let ok_verifier = root.join("gh-att-ok");
    fs::write(
        &ok_verifier,
        format!(
            "#!/bin/sh\nset -eu\n[ \"$1\" = \"attestation\" ] && [ \"$2\" = \"verify\" ]\nshift 3\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --repo) [ \"$2\" = \"{repo_name}\" ]; shift 2 ;;\n    --signer-workflow) [ \"$2\" = \"{repo_name}/.github/workflows/release.yml\" ]; shift 2 ;;\n    --source-ref) [ \"$2\" = \"refs/heads/main\" ]; shift 2 ;;\n    --source-digest) [ \"$2\" = \"{commit}\" ]; shift 2 ;;\n    *) exit 2 ;;\n  esac\ndone\nexit 0\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&ok_verifier, fs::Permissions::from_mode(0o755)).unwrap();

    // Now switch to real push run on main.
    gh_state.lock().unwrap().workflow_event = "push".into();

    // V3-2(a): Swapping tix-agent-turn.zip uploader to mallory (id 666) must fail closed.
    {
        let mut st = gh_state.lock().unwrap();
        let list = st.assets.get_mut(&51).unwrap();
        for a in list.iter_mut() {
            if a["name"] == "tix-agent-turn.zip" {
                a["uploader"] = json!({ "id": 666, "login": "mallory" });
            }
        }
    }
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--attestation-verifier-bin",
            ok_verifier.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("asset_uploader_mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Restore legitimate uploader.
    {
        let mut st = gh_state.lock().unwrap();
        let list = st.assets.get_mut(&51).unwrap();
        for a in list.iter_mut() {
            if a["name"] == "tix-agent-turn.zip" {
                a["uploader"] = json!({ "id": 41898282, "login": "github-actions[bot]" });
            }
        }
    }

    // V3-2(b): Failing attestation verification must fail closed (never report provenance_verified).
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--attestation-verifier-bin",
            fail_verifier.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("attestation_verify_failed"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // V3-2(c): Valid v1.51.0 shape with verified attestations for all 5 assets passes!
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--attestation-verifier-bin",
            ok_verifier.to_str().unwrap(),
            "--setup-script",
            setup_script.to_str().unwrap(),
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ok_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ok_val["status"], "published_and_verified");
    assert_eq!(ok_val["cli_install_verified"], true);
    assert_eq!(ok_val["statement_sha256"], Value::Null);
    assert_eq!(ok_val["tag_sha"], commit);
}

#[test]
fn localvm_attestation_rejects_mismatched_image_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let img_path = root.join("release.img");
    fs::write(&img_path, b"actual-vm-image-bytes").unwrap();
    let wrong_digest = format!("sha256:{}", "0".repeat(64));
    let gh_base = "https://api.github.com";
    let cfg_path = root.join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version = 1
[listeners.release_agent]
enabled = true
placement = "localvm"
network_isolation_mode = "localvm-isolated"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
release_mode = "shadow"
repository = "shadow-org/tixology-rehearsal"
repository_id = 4242
max_slots = 1
max_retries = 3
base_branch = "origin/main"
egress_allowlist = ["{gh_base}", "https://tix.dev.epiphytic.org"]
verify_local_cli_install = true
allow_production_deploy = false
"#
        ),
    )
    .unwrap();
    let agent_npub = npub(1);
    let prov_npub = npub(10);
    let enroll_path = root.join("enroll.json");
    fs::write(
        &enroll_path,
        json!({
            "id": "rel-lvm-1",
            "project": "tixology",
            "audience": "tixology-release",
            "release_agent_npub": agent_npub,
            "provisioner_npub": prov_npub,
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
            "release_mode": "shadow",
            "repository": "shadow-org/tixology-rehearsal",
            "repository_id": 4242,
            "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
            "capacity": 1,
            "max_retries": 3,
            "allow_production_deploy": false
        })
        .to_string(),
    )
    .unwrap();
    let grants_path = root.join("grants.json");
    fs::write(
        &grants_path,
        json!([
            { "tree": "task", "branch": "/task/", "actions": ["read"] },
            { "tree": "task", "branch": "/task/release/", "actions": ["read", "write"] }
        ])
        .to_string(),
    )
    .unwrap();
    let item_path = root.join("item.json");
    fs::write(
        &item_path,
        json!({
            "tag": "v1.52.0",
            "commit": "a".repeat(40),
            "release_ticket_id": "REL-152",
            "release_ticket_branch": "/task/release/v1-52-0/",
            "revision": 1,
            "kind": "VerifyWorkflowRelease",
            "notes_pr_number": null,
            "notes_branch": null
        })
        .to_string(),
    )
    .unwrap();
    let now = now_secs_u64();
    let att_payload = json!({
        "placement": "localvm",
        "network_isolation_mode": "localvm-isolated",
        "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
        "host_or_guest_id": "localvm-guest-01",
        "dedicated_host": false,
        "shared_worktree_or_pool": false,
        "image_path": img_path,
        "image_digest": wrong_digest,
        "issued_at_secs": now - 10,
        "expires_at_secs": now + 600,
        "localvm": {
            "network_isolated": true,
            "network_segment": "tix-release-egress",
            "mounts": []
        }
    });
    let att_path = root.join("att.json");
    fs::write(
        &att_path,
        sign_placement_attestation(10, &att_payload).to_string(),
    )
    .unwrap();
    let ledger_dir = root.join("ledger");
    fs::create_dir(&ledger_dir).unwrap();
    fs::set_permissions(&ledger_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_path.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("localvm_image_digest_mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn prepare_release_notes_pr_validates_create_pr_and_tag_before_write() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    // Create a minimal disposable git repo with v1.1.0 tag and one fix: commit -> plans v1.1.1.
    let repo = root.join("repo");
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "rel@example.invalid"]);
    git(&["config", "user.name", "Rel"]);
    git(&["config", "commit.gpgsign", "false"]);
    fs::write(repo.join("README.md"), "init\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-q", "-m", "feat: initial"]);
    let tag_commit = git(&["rev-parse", "HEAD"]);
    git(&["-c", "tag.gpgsign=false", "tag", "-m", "v1.1.0", "v1.1.0"]);
    fs::write(repo.join("fix.txt"), "fix\n").unwrap();
    git(&["add", "fix.txt"]);
    git(&["commit", "-q", "-m", "fix(cli): keep profile"]);
    let main_sha = git(&["rev-parse", "HEAD"]);

    let repo_name = "shadow-org/tixology-rehearsal";
    let repo_id = 4242_i64;
    let post_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pc = post_count.clone();
    let main_sha_s = main_sha.clone();
    let tag_commit_s = tag_commit.clone();
    let planned_info = tixology_ci_ops::release_prepare::compute_notes(
        repo_name,
        &main_sha,
        &[json!({ "tag_name": "v1.1.0", "draft": false, "prerelease": false, "target_commitish": tag_commit })],
        &repo,
        true,
    )
    .unwrap();
    let (expected_blob, expected_tree) = tixology_ci_ops::release_prepare::compute_tree_sha(
        &repo,
        &main_sha,
        planned_info["notes_path"].as_str().unwrap(),
        planned_info["notes"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
    let expected_commit = "3".repeat(40);
    let expected_commit_s = expected_commit.clone();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gh_base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let _th = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let hend = loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(hend) = hend else { continue };
            let hstr = String::from_utf8_lossy(&buf[..hend]).to_string();
            let mut lines = hstr.lines();
            let mut parts = lines.next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let full_path = parts.next().unwrap_or("/");
            let clen: usize = lines
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body = buf[hend..].to_vec();
            while body.len() < clen {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                }
            }
            let (path, _) = full_path.split_once('?').unwrap_or((full_path, ""));
            let prefix = format!("/repos/{repo_name}");
            let (code, resp) = if method == "POST" {
                pc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if path == format!("{prefix}/git/blobs") {
                    (201, json!({ "sha": expected_blob }))
                } else if path == format!("{prefix}/git/trees") {
                    (201, json!({ "sha": expected_tree }))
                } else if path == format!("{prefix}/git/commits") {
                    (201, json!({ "sha": expected_commit_s }))
                } else if path == format!("{prefix}/git/refs") {
                    (
                        201,
                        json!({ "ref": "refs/heads/release/v1.1.1", "object": { "type": "commit", "sha": expected_commit_s } }),
                    )
                } else if path == format!("{prefix}/pulls") {
                    (
                        201,
                        json!({
                            "number": 88,
                            "html_url": "http://127.0.0.1/pull/88",
                            "state": "open",
                            "head": { "ref": "release/v1.1.1", "sha": expected_commit_s },
                            "base": { "ref": "main", "sha": main_sha_s },
                            "labels": []
                        }),
                    )
                } else if path.ends_with("/labels") {
                    (200, json!([{ "name": "phase-release" }]))
                } else {
                    (404, json!({}))
                }
            } else if path == prefix {
                (200, json!({ "id": repo_id, "full_name": repo_name }))
            } else if path == format!("{prefix}/git/ref/heads/main") {
                (
                    200,
                    json!({ "object": { "type": "commit", "sha": main_sha_s } }),
                )
            } else if path == format!("{prefix}/releases") {
                (
                    200,
                    json!([{ "tag_name": "v1.1.0", "draft": false, "prerelease": false, "target_commitish": tag_commit_s }]),
                )
            } else if path.starts_with(&format!("{prefix}/git/ref/tags/"))
                || path.starts_with(&format!("{prefix}/git/ref/heads/release/"))
            {
                (404, json!({}))
            } else if path == format!("{prefix}/pulls") {
                (200, json!([]))
            } else {
                (404, json!({}))
            };
            let bytes = serde_json::to_vec(&resp).unwrap();
            let hdr = format!(
                "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&bytes);
            let _ = stream.flush();
        }
    });

    let cfg_path = root.join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
schema_version = 1
[listeners.release_agent]
enabled = true
placement = "local"
network_isolation_mode = "dedicated-host"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
release_mode = "shadow"
repository = "{repo_name}"
repository_id = {repo_id}
max_slots = 1
max_retries = 3
base_branch = "origin/main"
egress_allowlist = ["{gh_base}", "https://tix.dev.epiphytic.org"]
verify_local_cli_install = true
allow_production_deploy = false
"#
        ),
    )
    .unwrap();
    let agent_npub = npub(1);
    let prov_npub = npub(10);
    let enroll_path = root.join("enroll.json");
    fs::write(
        &enroll_path,
        json!({
            "id": "rel-prep-1",
            "project": "tixology",
            "audience": "tixology-release",
            "release_agent_npub": agent_npub,
            "other_role_npubs": {
                "builder": npub(2),
                "reviewer": npub(3),
                "review_fixer": npub(4),
                "detached_integrator": npub(5)
            },
            "placement": "local",
            "network_isolation_mode": "dedicated-host",
            "signer_ref": "secret://roles/release-agent",
            "tag_key_ref": "secret://roles/release-agent/tag-signing",
            "release_mode": "shadow",
            "repository": repo_name,
            "repository_id": repo_id,
            "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
            "capacity": 1,
            "max_retries": 3,
            "allow_production_deploy": false
        })
        .to_string(),
    )
    .unwrap();
    let grants_path = root.join("grants.json");
    fs::write(
        &grants_path,
        json!([
            { "tree": "task", "branch": "/task/", "actions": ["read"] },
            { "tree": "task", "branch": "/task/release/", "actions": ["read", "write"] },
            { "tree": "spec", "branch": "/spec/repository/", "actions": ["read"] },
            { "tree": "history", "branch": "/history/repository/", "actions": ["read"] }
        ])
        .to_string(),
    )
    .unwrap();
    let now = now_secs_u64();
    let att_path = root.join("att.json");
    fs::write(
        &att_path,
        sign_placement_attestation(
            10,
            &dedicated_host_payload(&gh_base, false, now - 10, now + 600),
        )
        .to_string(),
    )
    .unwrap();
    let ledger_dir = root.join("ledger");
    let prep_state = root.join("prep-state");
    for d in [&ledger_dir, &prep_state] {
        fs::create_dir(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let token_path = root.join("token");
    fs::write(&token_path, "ghp_prep_token\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let fake_tix = root.join("fake-tix");
    fs::write(
        &fake_tix,
        format!(
            "#!/bin/sh\nset -eu\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --origin|--profile) shift 2 ;;\n    whoami) printf '{{\"profile\":\"release\",\"public_key\":\"00\",\"npub\":\"{agent_npub}\"}}\\n'; exit 0 ;;\n    status) printf '{{\"task\":{{\"id\":\"REL-111\",\"path\":\"/task/release/v1-1-1/\",\"status\":\"ready\"}}}}\\n'; exit 0 ;;\n    *) exit 2 ;;\n  esac\ndone\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_tix, fs::Permissions::from_mode(0o755)).unwrap();

    // (a) create_pr = false refused pre-reserve with zero POSTs.
    let item_ok = root.join("item-ok.json");
    fs::write(
        &item_ok,
        json!({
            "tag": "v1.1.1",
            "commit": main_sha,
            "release_ticket_id": "REL-111",
            "release_ticket_branch": "/task/release/v1-1-1/",
            "revision": 1,
            "kind": "PrepareReleaseNotesPr",
            "notes_pr_number": null,
            "notes_branch": null
        })
        .to_string(),
    )
    .unwrap();
    let prep_no_pr = root.join("prep-no-pr.json");
    fs::write(
        &prep_no_pr,
        json!({
            "repo_dir": repo,
            "prepare_state_dir": prep_state,
            "pin": {
                "repository": repo_name,
                "repository_id": repo_id,
                "base": main_sha,
                "ref": "refs/heads/main",
                "create_pr": false,
                "expires_at": (now + 600) as i64,
            }
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_ok.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--prepare-inputs",
            prep_no_pr.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("prepare_create_pr_required"));
    assert_eq!(post_count.load(std::sync::atomic::Ordering::SeqCst), 0);

    // (b) Mismatched tag (v9.9.9 vs planned v1.1.1) refused pre-write with zero POSTs.
    let prep_ok = root.join("prep-ok.json");
    fs::write(
        &prep_ok,
        json!({
            "repo_dir": repo,
            "prepare_state_dir": prep_state,
            "pin": {
                "repository": repo_name,
                "repository_id": repo_id,
                "base": main_sha,
                "ref": "refs/heads/main",
                "create_pr": true,
                "expires_at": (now + 600) as i64,
            }
        })
        .to_string(),
    )
    .unwrap();
    let item_bad_tag = root.join("item-bad.json");
    fs::write(
        &item_bad_tag,
        json!({
            "tag": "v9.9.9",
            "commit": main_sha,
            "release_ticket_id": "REL-111",
            "release_ticket_branch": "/task/release/v1-1-1/",
            "revision": 1,
            "kind": "PrepareReleaseNotesPr",
            "notes_pr_number": null,
            "notes_branch": null
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_bad_tag.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--prepare-inputs",
            prep_ok.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("prepare_tag_mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(post_count.load(std::sync::atomic::Ordering::SeqCst), 0);

    // (c) Matching tag (v1.1.1) opens PR cleanly with honest non-fabricated status.
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "release-agent",
            "tick",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-overlay",
            "--state-dir",
            ledger_dir.to_str().unwrap(),
            "--enrollment",
            enroll_path.to_str().unwrap(),
            "--grants",
            grants_path.to_str().unwrap(),
            "--work-item",
            item_ok.to_str().unwrap(),
            "--placement-attestation",
            att_path.to_str().unwrap(),
            "--provisioner-pubkey",
            &prov_npub,
            "--prepare-inputs",
            prep_ok.to_str().unwrap(),
            "--api-base",
            &gh_base,
            "--upload-base",
            &gh_base,
            "--token-file",
            token_path.to_str().unwrap(),
            "--tix-bin",
            fake_tix.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pr_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pr_val["status"], "pr_opened_awaiting_review_dispatch");
    assert!(
        pr_val["summary"]
            .as_str()
            .unwrap()
            .contains("awaiting Check::PrReview dispatch")
    );
}
