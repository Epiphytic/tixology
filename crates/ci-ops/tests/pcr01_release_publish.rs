//! TDD tests for real `tix_release_publish.py` parity.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::Command,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    CiOpsError, CiResult,
    event::TixShadowRunner,
    release,
    release_publish::{
        ALL_PUBLISHED_ASSETS, BUILD_ASSETS, PublishParams, ReleaseGithubClient,
        archive_private_original, assert_publication_target, build_tag_payload,
        extract_asset_digests_from_log, inventory_assets, parse_tag_payload, publish_release,
        sign_tag_payload, verify_tag_signature, verify_tix_evidence,
    },
};

#[derive(Default)]
struct MockReleaseGh {
    repo_id: i64,
    repo: String,
    tags: BTreeMap<String, Value>,
    refs: BTreeMap<String, Value>,
    releases: Vec<Value>,
    assets: BTreeMap<i64, Vec<Value>>,
    asset_bytes: BTreeMap<i64, Vec<u8>>,
    next_id: i64,
    writes: Vec<String>,
}

impl ReleaseGithubClient for MockReleaseGh {
    fn get_repo(&mut self) -> CiResult<Value> {
        Ok(json!({ "id": self.repo_id, "full_name": self.repo }))
    }
    fn get_json(&mut self, path: &str) -> CiResult<Value> {
        if let Some(tag) = path.strip_prefix("git/matching-refs/tags/") {
            let target = format!("refs/tags/{tag}");
            let out: Vec<Value> = self
                .refs
                .iter()
                .filter(|(k, _)| k.as_str() == target)
                .map(|(_, v)| v.clone())
                .collect();
            return Ok(Value::Array(out));
        }
        if let Some(sha) = path.strip_prefix("git/tags/") {
            return self
                .tags
                .get(sha)
                .cloned()
                .ok_or_else(|| CiOpsError::new("not_found", sha));
        }
        if let Some(id_s) = path.strip_prefix("releases/") {
            let id: i64 = id_s.parse().unwrap();
            return self
                .releases
                .iter()
                .find(|r| r["id"].as_i64() == Some(id))
                .cloned()
                .ok_or_else(|| CiOpsError::new("not_found", path));
        }
        Err(CiOpsError::new("not_found", path))
    }
    fn get_paginated(&mut self, path: &str) -> CiResult<Vec<Value>> {
        if path == "releases" {
            return Ok(self.releases.clone());
        }
        if let Some(rest) = path.strip_prefix("releases/")
            && let Some(id_s) = rest.strip_suffix("/assets")
        {
            let id: i64 = id_s.parse().unwrap();
            return Ok(self.assets.get(&id).cloned().unwrap_or_default());
        }
        Err(CiOpsError::new("not_found", path))
    }
    fn post_json(&mut self, path: &str, body: &Value) -> CiResult<Value> {
        self.writes.push(format!("POST {path}"));
        if path == "git/tags" {
            let sha = "e".repeat(40);
            let msg = body["message"].as_str().unwrap();
            let (first, sig) = msg.split_once('\n').unwrap();
            let payload = String::from_utf8(
                build_tag_payload(
                    body["tag"].as_str().unwrap(),
                    body["object"].as_str().unwrap(),
                    body["tagger"]["name"].as_str().unwrap(),
                    body["tagger"]["email"].as_str().unwrap(),
                    1_798_000_000,
                    first,
                )
                .unwrap(),
            )
            .unwrap();
            let obj = json!({
                "sha": sha,
                "tag": body["tag"],
                "object": { "type": "commit", "sha": body["object"] },
                "verification": { "payload": payload, "signature": sig },
            });
            self.tags.insert(sha, obj.clone());
            return Ok(obj);
        }
        if path == "git/refs" {
            let ref_name = body["ref"].as_str().unwrap().to_owned();
            let row = json!({
                "ref": ref_name,
                "object": { "type": "tag", "sha": body["sha"] },
            });
            self.refs.insert(ref_name, row.clone());
            return Ok(row);
        }
        if path == "releases" {
            self.next_id += 1;
            let mut rel = body.clone();
            rel["id"] = json!(self.next_id);
            rel["author"] = json!({ "id": 42, "login": "bot" });
            rel["html_url"] = json!(format!(
                "https://github.com/disp/repo/releases/tag/{}",
                body["tag_name"].as_str().unwrap()
            ));
            self.releases.push(rel.clone());
            self.assets.insert(self.next_id, Vec::new());
            return Ok(rel);
        }
        Err(CiOpsError::new("refused", path))
    }
    fn patch_release(&mut self, release_id: i64, body: &Value) -> CiResult<Value> {
        self.writes.push(format!("PATCH releases/{release_id}"));
        let rel = self
            .releases
            .iter_mut()
            .find(|r| r["id"].as_i64() == Some(release_id))
            .unwrap();
        if let Some(d) = body.get("draft") {
            rel["draft"] = d.clone();
        }
        Ok(rel.clone())
    }
    fn upload_asset(&mut self, release_id: i64, name: &str, file_path: &Path) -> CiResult<Value> {
        self.writes.push(format!("UPLOAD {name}"));
        let bytes = fs::read(file_path)?;
        self.next_id += 1;
        let id = self.next_id;
        let digest = format!("sha256:{}", tixology_ci_ops::process::sha256_hex(&bytes));
        let row = json!({
            "id": id,
            "name": name,
            "state": "uploaded",
            "size": bytes.len(),
            "digest": digest,
        });
        self.asset_bytes.insert(id, bytes);
        self.assets.entry(release_id).or_default().push(row.clone());
        Ok(row)
    }
    fn download_asset(&mut self, asset_id: i64, dest: &Path) -> CiResult<()> {
        let bytes = self
            .asset_bytes
            .get(&asset_id)
            .ok_or_else(|| CiOpsError::new("not_found", "asset bytes"))?;
        fs::write(dest, bytes)?;
        Ok(())
    }
}

struct MockEvidenceRunner {
    logs: BTreeMap<String, Vec<u8>>,
    runs: BTreeMap<String, Value>,
    dispatch: Value,
}

impl TixShadowRunner for MockEvidenceRunner {
    fn run_ci_json(&mut self, _project: &str, args: &[String], _cwd: &Path) -> CiResult<Value> {
        match args[0].as_str() {
            "verify" => {
                let run_id = &args[3];
                Ok(json!({ "verification": "signature_and_assignment", "run": self.runs[run_id] }))
            }
            "inspect" if args.len() == 4 => {
                let run_id = &args[3];
                Ok(
                    json!({ "run": self.runs[run_id], "verified_outcome": "passed", "archive_key_version": 1 }),
                )
            }
            "inspect" => Ok(json!({ "dispatch": self.dispatch })),
            "export" => Ok(json!({ "envelope": "signed" })),
            _ => Err(CiOpsError::new("refused", "bad cmd")),
        }
    }
    fn run_ci_logs_raw(
        &mut self,
        _project: &str,
        args: &[String],
        _cwd: &Path,
    ) -> CiResult<Vec<u8>> {
        let run_id = &args[3];
        Ok(self.logs[run_id].clone())
    }
}

#[test]
fn publish_self_check_runs_real_fixture_and_ssh_tag_roundtrip() {
    let sel = release::publish_self_check("select").expect("select self-check");
    assert_eq!(sel["mode"], json!("select"));
    assert_eq!(sel["status"], json!("passed"));
    assert_eq!(sel["previous_tag"], json!("v1.35.2"));
    assert_eq!(
        sel["previous_commit"],
        json!("524459ab20f9d2ae7bd01ec6cffcf49f9701190b")
    );

    let pub_sc = release::publish_self_check("publish").expect("publish self-check");
    assert_eq!(pub_sc["mode"], json!("publish"));
    assert_eq!(pub_sc["status"], json!("passed"));
    assert_eq!(pub_sc["production_guard"], json!(true));
    assert_eq!(pub_sc["ssh_tag_roundtrip"], json!(true));
}

#[test]
fn shadow_guard_inventory_tag_signing_log_extract_and_archive() {
    // Shadow guard refuses Epiphytic/tixology (any case) and ID 1481722192.
    assert!(assert_publication_target("Epiphytic/tixology", 99, "shadow").is_err());
    assert!(assert_publication_target("epiphytic/tixology", 99, "shadow").is_err());
    assert!(assert_publication_target("disp/repo", 1_481_722_192, "shadow").is_err());
    assert!(assert_publication_target("disp/repo", 99, "shadow").is_ok());

    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let assets = tmp.path().join("assets");
    fs::create_dir(&assets).unwrap();
    for name in BUILD_ASSETS {
        fs::write(assets.join(name), format!("bytes-{name}")).unwrap();
    }
    let inv = inventory_assets(&assets, false).unwrap();
    assert_eq!(inv.len(), 5);

    // Extra file refused.
    fs::write(assets.join("extra"), "bad").unwrap();
    assert!(inventory_assets(&assets, false).is_err());
    fs::remove_file(assets.join("extra")).unwrap();

    // Symlink refused.
    let target = tmp.path().join("sym");
    fs::write(&target, "x").unwrap();
    fs::remove_file(assets.join(BUILD_ASSETS[0])).unwrap();
    symlink(&target, assets.join(BUILD_ASSETS[0])).unwrap();
    assert!(inventory_assets(&assets, false).is_err());
    fs::remove_file(assets.join(BUILD_ASSETS[0])).unwrap();
    fs::write(
        assets.join(BUILD_ASSETS[0]),
        format!("bytes-{}", BUILD_ASSETS[0]),
    )
    .unwrap();

    // Tag payload & SSH sign/verify roundtrip.
    let commit = "a".repeat(40);
    let payload = build_tag_payload(
        "v1.52.0",
        &commit,
        "Bot",
        "bot@example.invalid",
        1_798_000_000,
        "Release v1.52.0",
    )
    .unwrap();
    let headers = parse_tag_payload(&payload).unwrap();
    assert_eq!(headers["tag"], "v1.52.0");
    let key = tmp.path().canonicalize().unwrap().join("tag_key");
    let st = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "p",
            "-f",
            key.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let allowed = format!(
        "p {}\n",
        fs::read_to_string(tmp.path().canonicalize().unwrap().join("tag_key.pub"))
            .unwrap()
            .trim()
    );
    let sig = sign_tag_payload(&payload, &key).unwrap();
    verify_tag_signature(&payload, &sig, &allowed, "v1.52.0", &commit, "p").unwrap();
    assert!(
        verify_tag_signature(&payload, &sig, &allowed, "v1.52.0", &"b".repeat(40), "p").is_err()
    );
    assert!(verify_tag_signature(&payload, &sig, &allowed, "v1.52.0", &commit, "wrong").is_err());

    // Log ASSET_DIGEST extraction.
    let d0 = inv[0]["digest"].as_str().unwrap();
    let s0 = inv[0]["size"].as_u64().unwrap();
    let ok_log = format!("build...\nASSET_DIGEST {} {d0} {s0}\n", BUILD_ASSETS[0]);
    let found = extract_asset_digests_from_log(ok_log.as_bytes()).unwrap();
    assert_eq!(found[BUILD_ASSETS[0]]["digest"], json!(d0));
    let bad_log = format!("{ok_log}ASSET_DIGEST {} {d0} {}\n", BUILD_ASSETS[0], s0 + 1);
    assert!(extract_asset_digests_from_log(bad_log.as_bytes()).is_err());

    // Archive private original: immutable idempotent retry, conflict refused.
    let archive = tmp.path().join("archive");
    let obj = json!({ "format": 1, "tag": "v1.52.0" });
    let sha1 = archive_private_original(&archive, &obj).unwrap();
    let sha2 = archive_private_original(&archive, &obj).unwrap();
    assert_eq!(sha1, sha2);
    assert!(archive_private_original(&archive, &json!({ "format": 1, "tag": "v1.53.0" })).is_err());

    // Verify Tix evidence end-to-end against mock runner.
    let inv_now = inventory_assets(&assets, false).unwrap();
    let req_id = "1".repeat(64);
    let tree = "c".repeat(40);
    let mut runs_map = BTreeMap::new();
    let mut logs_map = BTreeMap::new();
    let mut req_runs = Vec::new();
    let mut dchecks = Vec::new();
    for (idx, row) in inv_now.iter().enumerate() {
        let name = row["name"].as_str().unwrap();
        let digest = row["digest"].as_str().unwrap();
        let size = row["size"].as_u64().unwrap();
        let run_id = format!("{:064x}", idx + 1);
        runs_map.insert(
            run_id.clone(),
            json!({
                "project": "p",
                "ticket": "t",
                "revision": 1,
                "repository": "disp/repo",
                "head": commit,
                "tree": tree,
                "request_id": req_id,
                "run_id": run_id,
                "attempt": 1,
                "check": { "kind": "command", "check_id": name },
                "result_code": "passed",
                "exit_code": 0,
                "signal": Value::Null,
                "archive": { "complete": true },
            }),
        );
        logs_map.insert(
            run_id.clone(),
            format!("ASSET_DIGEST {name} {digest} {size}\n").into_bytes(),
        );
        req_runs.push(json!({
            "request_id": req_id,
            "run_id": run_id,
            "check_id": name,
            "trust": { "admitted_at_ms": 1_000 },
            "expected_asset": name,
        }));
        dchecks.push(json!({
            "check_id": name,
            "state": "passed",
            "run_id": run_id,
            "attempt": 1,
            "retry_authorized": 0,
        }));
    }
    let ev_path = tmp.path().join("evidence.json");
    fs::write(
        &ev_path,
        json!({
            "project": "p",
            "ticket": "t",
            "revision": 1,
            "repository": "disp/repo",
            "commit": commit,
            "tree": tree,
            "tag": "v1.52.0",
            "required_runs": req_runs,
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&ev_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut runner = MockEvidenceRunner {
        logs: logs_map,
        runs: runs_map,
        dispatch: json!({ "state": "passed", "checks": dchecks }),
    };
    let original = verify_tix_evidence(&ev_path, &assets, &mut runner, 2_000).unwrap();
    assert_eq!(original["type"], json!("tix-release-original-v1"));
    assert_eq!(original["runs"].as_array().unwrap().len(), 5);

    // Silence unused warning on ALL_PUBLISHED_ASSETS / MockReleaseGh / publish_release when statement.py
    // lacks cryptography in sandboxed default python3.
    let _ = ALL_PUBLISHED_ASSETS.len();
    let _ =
        publish_release as fn(&PublishParams<'_>, &mut dyn ReleaseGithubClient) -> CiResult<Value>;
    let _ = MockReleaseGh::default();
}

#[test]
fn archive_private_original_fails_immediately_when_dir_locked() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("archive");
    fs::create_dir_all(&archive).unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();
    let _held = tixology_ci_ops::process::flock_dir_exclusive(&archive).unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let archive_clone = archive.clone();
    std::thread::spawn(move || {
        let res = archive_private_original(&archive_clone, &json!({ "ok": true }));
        let _ = tx.send(res);
    });
    let res = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("archive_private_original must fail immediately with LOCK_NB instead of blocking");
    let err = res.expect_err("locked archive dir must refuse concurrent writer");
    assert_eq!(err.code, "busy");
}

#[test]
fn publish_release_rejects_empty_release_notes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let assets = root.join("assets");
    let stmt_dir = root.join("stmt");
    let state = root.join("state");
    for d in [&assets, &stmt_dir, &state] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let notes = root.join("empty-notes.md");
    fs::write(&notes, b"").unwrap();
    let pin = root.join("pin.json");
    fs::write(&pin, b"{}").unwrap();
    let key = root.join("key");
    fs::write(&key, b"x").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let signers = root.join("allowed_signers");
    fs::write(&signers, b"test\n").unwrap();

    let mut gh = MockReleaseGh::default();
    let params = PublishParams {
        repository: "shadow/repo",
        repository_id: 999,
        tag: "v1.0.0",
        commit: &"a".repeat(40),
        pull: 1,
        notes_path: &notes,
        assets_dir: &assets,
        statement_dir: &stmt_dir,
        pin_path: &pin,
        state_dir: &state,
        expected_publisher_id: 1,
        expected_publisher_login: "bot",
        tag_key_path: &key,
        allowed_signers_path: &signers,
        tag_principal: "release@example.invalid",
        tagger_name: "Bot",
        tagger_email: "release@example.invalid",
        tag_timestamp: Some(1_700_000_000),
        mode: "shadow",
        repo_dir: None,
        interrupt_after: None,
    };
    let err = publish_release(&params, &mut gh).expect_err("empty release notes must be rejected");
    assert_eq!(err.code, "refused");
}
