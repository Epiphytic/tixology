//! Comprehensive tests for `crates/ontology-ops`: batch coordinator,
//! signed RDF transport, preflight wire format, history reconstruction,
//! Git sync session, 3-way merge preview, and staged ontology reading.

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use serde_json::{Value, json};
use tixology_ontology_ops::{
    OntologyOpsError, OntologyResult,
    batch::{self, BatchMode},
    fs_and_proc::sha256_hex,
    merge_preview,
    publish::{HISTORY_DEST, verified_rows},
    read_staged,
    sync::{Binding, SyncSession},
    transport::{
        CHECKSUM_ROUTE, PART_ROUTE, PROFILE, STAGE_ROUTE, SignedHistory, SignedSource,
        SignedTransport, committed_parts_sha, parse_preflight_response,
    },
};

struct StubTransport {
    parts_by_source: BTreeMap<(String, String), (i64, Vec<String>)>,
    chunks: BTreeMap<String, Vec<u8>>,
    fail_part_once: bool,
}

impl SignedTransport for StubTransport {
    fn request(
        &mut self,
        method: &str,
        route: &str,
        body: Option<&Value>,
    ) -> OntologyResult<Value> {
        if method == "GET" && route == STAGE_ROUTE {
            return Ok(json!({
                "source_checksum": {
                    "profile": PROFILE,
                    "scope": "whole-project-read",
                    "route": CHECKSUM_ROUTE,
                    "part_route": PART_ROUTE,
                }
            }));
        }
        let b = body.unwrap();
        if route == CHECKSUM_ROUTE {
            let dest = b["destination"].as_str().unwrap().to_owned();
            let src = b["source"].as_str().unwrap().to_owned();
            let Some((ver, parts)) = self.parts_by_source.get(&(dest.clone(), src.clone())) else {
                return Err(OntologyOpsError::source_not_found("missing source"));
            };
            let sha = committed_parts_sha(parts);
            return Ok(json!({
                "destination": dest,
                "source": src,
                "version": ver,
                "profile": PROFILE,
                "state": "verified",
                "parts": parts,
                "sha256": sha,
            }));
        }
        if route == PART_ROUTE {
            if self.fail_part_once {
                self.fail_part_once = false;
                return Err(OntologyOpsError::new("io_error", "simulated disconnect"));
            }
            let dest = b["destination"].as_str().unwrap().to_owned();
            let src = b["source"].as_str().unwrap().to_owned();
            let idx = b["part"].as_u64().unwrap() as usize;
            let (ver, parts) = &self.parts_by_source[&(dest.clone(), src.clone())];
            let digest = &parts[idx];
            let raw = std::str::from_utf8(&self.chunks[digest]).unwrap();
            return Ok(json!({
                "destination": dest,
                "source": src,
                "version": ver,
                "part": idx,
                "sha256": digest,
                "turtle": raw,
            }));
        }
        if route == read_staged::RDF_STAGE_READ {
            let src = b["source"].as_str().unwrap().to_owned();
            let dest = b["destination"].as_str().unwrap().to_owned();
            let idx = b["part"].as_u64().unwrap() as usize;
            let (ver, parts) = &self.parts_by_source[&(dest.clone(), src.clone())];
            let digest = &parts[idx];
            let raw = std::str::from_utf8(&self.chunks[digest]).unwrap();
            let next = if idx + 1 < parts.len() {
                json!(idx + 1)
            } else {
                Value::Null
            };
            return Ok(json!({
                "destination": dest,
                "source": src,
                "version": ver,
                "part": idx,
                "next_part": next,
                "turtle": raw,
            }));
        }
        Err(OntologyOpsError::new("invalid_input", "unknown route"))
    }
}

fn git_run(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "t@example.org")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "t@example.org")
        .output()
        .expect("git must run");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn transport_preflight_and_signed_history_work() {
    let ttl = b"<urn:a> <urn:p> <urn:o> .\n";
    let digest = sha256_hex(ttl);
    let mut wire = Vec::new();
    wire.extend_from_slice(b"TIXRDF11\0\0\0\0");
    wire.extend_from_slice(&1u32.to_be_bytes());
    wire.extend_from_slice(&(ttl.len() as u32).to_be_bytes());
    wire.extend_from_slice(&1u32.to_be_bytes());
    wire.extend_from_slice(&hex::decode(&digest).unwrap());

    let resp = serde_json::to_vec(&json!({
        "raw_sha256": digest,
        "manifest": hex::encode(&wire),
    }))
    .unwrap();
    let pf = parse_preflight_response(&resp, ttl).expect("parse preflight");
    assert_eq!(pf.sizes, vec![(ttl.len() as u32, 1)]);
    assert_eq!(
        pf.sha256,
        committed_parts_sha(std::slice::from_ref(&digest))
    );

    let mut tr = StubTransport {
        parts_by_source: BTreeMap::new(),
        chunks: BTreeMap::new(),
        fail_part_once: false,
    };
    tr.parts_by_source.insert(
        (HISTORY_DEST.into(), "history-abc".into()),
        (1, vec![digest.clone()]),
    );
    tr.chunks.insert(digest.clone(), ttl.to_vec());

    let mut hist = SignedHistory::new(&mut tr, "history-abc");
    let proof = hist.check(None, None).expect("check history");
    let bytes = hist.download(&proof).expect("download history");
    assert_eq!(bytes, ttl);

    let mut src = SignedSource::new(&mut tr, HISTORY_DEST, "history-abc");
    let sp = src.check(None).expect("check source");
    assert_eq!(src.download(&sp, &BTreeMap::new(), 1024).unwrap(), ttl);
}

#[test]
fn batch_coordinator_handles_initial_waiting_phase_retry_and_main_move() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("coord");
    let sha1 = "1".repeat(40);
    let sha2 = "2".repeat(40);
    let sha3 = "3".repeat(40);
    let fake_sources = || {
        vec![
            json!({ "source": "history-111111111111", "result": "published", "graph_input_sha256": "a".repeat(64) }),
            json!({ "source": "vocabulary", "result": "published", "graph_input_sha256": "b".repeat(64) }),
            json!({ "source": "specification", "result": "verified", "graph_input_sha256": "c".repeat(64) }),
        ]
    };

    // Initial publication.
    let res = batch::coordinate(
        &dir,
        BatchMode::Tick,
        1000,
        3600,
        || Ok(sha1.clone()),
        |_, _| Ok((vec![], false)),
        |_| Ok(fake_sources()),
    )
    .unwrap();
    assert_eq!(res["reason"], "published");
    assert_eq!(res["active"], sha1);

    // Waiting while inside max age and no phase boundary.
    let res = batch::coordinate(
        &dir,
        BatchMode::Tick,
        1100,
        3600,
        || Ok(sha2.clone()),
        |_, _| Ok((vec![(sha2.clone(), 1050)], false)),
        |_| panic!("must not publish while waiting"),
    )
    .unwrap();
    assert_eq!(res["reason"], "waiting");

    // Phase boundary forces publish.
    let res = batch::coordinate(
        &dir,
        BatchMode::Tick,
        1100,
        3600,
        || Ok(sha2.clone()),
        |_, _| Ok((vec![(sha2.clone(), 1050)], true)),
        |_| Ok(fake_sources()),
    )
    .unwrap();
    assert_eq!(res["reason"], "published");
    assert_eq!(res["last_verified"], sha2);

    // Main moving during publication leaves `attempt` set -> next tick retries!
    let mut head_calls = 0;
    let err = batch::coordinate(
        &dir,
        BatchMode::Flush,
        1200,
        3600,
        || {
            head_calls += 1;
            Ok(if head_calls == 1 {
                sha3.clone()
            } else {
                "4".repeat(40)
            })
        },
        |_, _| Ok((vec![], false)),
        |_| Ok(fake_sources()),
    )
    .unwrap_err();
    assert_eq!(err.code, "main_moved");

    let st = batch::coordinate(
        &dir,
        BatchMode::Status,
        1201,
        3600,
        || Ok(sha3.clone()),
        |_, _| Ok((vec![], false)),
        |_| panic!("status must not publish"),
    )
    .unwrap();
    assert_eq!(st["reason"], "retry");
    assert!(st["active"].is_null());

    // verified_rows validates exact 3-row sequence.
    let raw_rows = format!(
        "{}\n{}\n{}\n",
        json!({ "source": "history-111111111111", "revision": sha1, "result": "published", "graph_input_sha256": "a".repeat(64) }),
        json!({ "source": "vocabulary", "revision": sha1, "result": "published", "graph_input_sha256": "b".repeat(64) }),
        json!({ "source": "specification", "revision": sha1, "result": "verified", "graph_input_sha256": "c".repeat(64) }),
    );
    assert_eq!(verified_rows(&raw_rows, &sha1).unwrap().len(), 3);
}

#[test]
fn sync_session_merge_preview_and_staged_read_work_on_real_git_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs/ontology")).unwrap();
    git_run(&repo, &["init", "-q"]);
    let spec_ttl =
        "<urn:tixology:repo:s> <http://www.w3.org/2000/01/rdf-schema#label> \"Spec\" .\n";
    let hist_base =
        "<urn:tixology:repo:history> <urn:tixology:repo:includes> <urn:tixology:repo:p1> .\n";
    fs::write(repo.join("docs/ontology/specification.ttl"), spec_ttl).unwrap();
    fs::write(repo.join("docs/ontology/history.ttl"), hist_base).unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "base"],
    );
    let base_sha = git_run(&repo, &["rev-parse", "HEAD"]);

    // SyncSession adopt + check.
    let digest = sha256_hex(spec_ttl.as_bytes());
    let mut tr = StubTransport {
        parts_by_source: BTreeMap::new(),
        chunks: BTreeMap::new(),
        fail_part_once: false,
    };
    tr.parts_by_source.insert(
        ("/spec/repository/".into(), "specification".into()),
        (1, vec![digest.clone()]),
    );
    tr.chunks
        .insert(digest.clone(), spec_ttl.as_bytes().to_vec());
    let session = SyncSession::new(
        repo.clone(),
        tmp.path().join("agreement.json"),
        Binding {
            origin: "https://tix.example".into(),
            project: "proj".into(),
            signer: "0".repeat(64),
            family: "specification".into(),
            destination: "/spec/repository/".into(),
            source: "specification".into(),
        },
    );
    let agreed = session.adopt(&base_sha, &mut tr).expect("adopt");
    assert_eq!(agreed["git_revision"], base_sha);
    let chk = session.check(&mut tr).expect("check");
    assert_eq!(chk["graph_changed"], false);
    assert_eq!(chk["service_changed"], false);

    // Divergent history.ttl additions to tx:includes merge cleanly via union repair!
    git_run(&repo, &["checkout", "-qb", "left"]);
    fs::write(
        repo.join("docs/ontology/history.ttl"),
        format!("{hist_base}<urn:tixology:repo:history> <urn:tixology:repo:includes> <urn:tixology:repo:p2> .\n"),
    )
    .unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "left"],
    );
    let left_sha = git_run(&repo, &["rev-parse", "HEAD"]);

    git_run(&repo, &["checkout", "-qb", "right", &base_sha]);
    fs::write(
        repo.join("docs/ontology/history.ttl"),
        format!("{hist_base}<urn:tixology:repo:history> <urn:tixology:repo:includes> <urn:tixology:repo:p3> .\n"),
    )
    .unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "right"],
    );
    let right_sha = git_run(&repo, &["rev-parse", "HEAD"]);

    let preview = merge_preview::preview(&repo, &left_sha, &right_sha).expect("merge preview");
    assert_eq!(preview["status"], "review_required");

    // Staged reader reads private 0600 context and verifies next_part continuity.
    let ctx_path = tmp.path().join("intake.json");
    fs::write(
        &ctx_path,
        serde_json::to_vec(&json!({
            "intake": {
                "project_ontologies": [{
                    "destination": "/spec/repository/",
                    "source": "specification",
                    "version": 1,
                    "delivery": {
                        "protocol": read_staged::RDF_STAGE_PROTOCOL,
                        "route": read_staged::RDF_STAGE_READ,
                        "parts": 1,
                        "bytes": spec_ttl.len(),
                    }
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&ctx_path, fs::Permissions::from_mode(0o600)).unwrap();
    let sel =
        read_staged::select_source_from_context(&ctx_path, "/spec/repository/", "specification")
            .expect("select source");
    let data = read_staged::read_staged_source(&sel, &mut tr).expect("read staged");
    assert_eq!(data, spec_ttl.as_bytes());
}
