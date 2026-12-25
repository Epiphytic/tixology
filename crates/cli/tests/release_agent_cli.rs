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

    // Checked-in .tixology/config.toml keeps release_agent disabled by default (S9).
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
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("release_agent_disabled"),
        "expected release_agent_disabled, got: {stderr}"
    );

    // Resolve from an enabled temp config.
    let enabled_cfg = root.join("enabled-config.toml");
    let base_toml = fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    let enabled_toml = base_toml.replacen(
        "[listeners.release_agent]\nenabled = false",
        "[listeners.release_agent]\nenabled = true",
        1,
    );
    fs::write(&enabled_cfg, enabled_toml).unwrap();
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

    let att_path = root.join("att.json");
    fs::write(
        &att_path,
        json!({
            "placement": "local",
            "network_isolation_mode": "dedicated-host",
            "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
            "dedicated_host": true,
            "shared_worktree_or_pool": false
        })
        .to_string(),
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

    // B5: Missing placement attestation and shared_worktree_or_pool=true fail pre-reserve.
    let shared_att = root.join("shared-att.json");
    fs::write(
        &shared_att,
        json!({
            "placement": "local",
            "network_isolation_mode": "dedicated-host",
            "egress_allowlist": [gh_base, "https://tix.dev.epiphytic.org"],
            "dedicated_host": true,
            "shared_worktree_or_pool": true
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
            shared_att.to_str().unwrap(),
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
    assert!(String::from_utf8_lossy(&out.stderr).contains("shared_host_forbidden"));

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

    // S1: Reject workflow_dispatch run.
    gh_state.lock().unwrap().workflow_event = "workflow_dispatch".into();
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
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("workflow_not_passed"));
    gh_state.lock().unwrap().workflow_event = "push".into();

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
