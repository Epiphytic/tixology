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

#[test]
fn ontology_ops_regression_tests_for_imports_blanks_shards_safety_and_deadlines() {
    use std::time::{Duration, Instant};
    use tixology_ontology_ops::{fs_and_proc::run_with_deadline, publish, sync};

    // 1. Blank-node canonicalization stability & exact profile names.
    let bn_ttl = b"<urn:s> <urn:p> [ <urn:a> \"1\" ] , [ <urn:b> \"2\" ] .\n";
    let mut files = BTreeMap::new();
    files.insert(
        "docs/ontology/specification.ttl".to_owned(),
        bn_ttl.to_vec(),
    );
    let m1 = sync::compute_source_manifest(&files).unwrap();
    let m2 = sync::compute_source_manifest(&files).unwrap();
    assert_eq!(m1.graph_sha256, m2.graph_sha256);
    assert_eq!(m1.manifest_sha256, m2.manifest_sha256);
    assert_eq!(m1.graph_profile, "tixology-canonical-graph-v1");
    assert_eq!(m1.manifest_profile, "tixology-repository-manifest-v1");

    // 2. Sharded history-v1-* reconstruction, full 64-hex shard name, and overlap rejection.
    let shard_a = b"<urn:s1> <urn:p> \"1\" .\n";
    let shard_b = b"<urn:s2> <urn:p> \"2\" .\n";
    let sha_a = sha256_hex(&publish::canonical_graph_bytes(shard_a).unwrap());
    let sha_b = sha256_hex(&publish::canonical_graph_bytes(shard_b).unwrap());
    assert_eq!(
        publish::shard_source(&sha_a),
        format!("history-v1-shard-{sha_a}")
    );
    assert_eq!(
        publish::manifest_source("history-0123456789ab"),
        "history-v1-manifest-0123456789ab"
    );
    let combined = [shard_a.as_slice(), shard_b.as_slice()].concat();
    let total_sha = sha256_hex(&publish::canonical_graph_bytes(&combined).unwrap());
    let desc = serde_json::to_string(&json!([
        "history-0123456789ab",
        2,
        total_sha,
        [[sha_a, 1], [sha_b, 1]]
    ]))
    .unwrap();
    let manifest_ttl = format!(
        "<urn:tixology:repository-history:v1:manifest> <urn:tixology:repository-history:v1:descriptor> {} .\n",
        serde_json::to_string(&desc).unwrap()
    );
    let reconstructed =
        publish::reconstruct("history-0123456789ab", manifest_ttl.as_bytes(), |name| {
            if name == publish::shard_source(&sha_a) {
                Ok(shard_a.to_vec())
            } else if name == publish::shard_source(&sha_b) {
                Ok(shard_b.to_vec())
            } else {
                Err(OntologyOpsError::new("not_found", "missing shard"))
            }
        })
        .unwrap();
    assert_eq!(sha256_hex(&reconstructed), total_sha);

    // Reject overlapping shards.
    let overlap_desc = serde_json::to_string(&json!([
        "history-0123456789ab",
        2,
        total_sha,
        [[sha_a, 1], [sha_a, 1]]
    ]))
    .unwrap();
    let overlap_ttl = format!(
        "<urn:tixology:repository-history:v1:manifest> <urn:tixology:repository-history:v1:descriptor> {} .\n",
        serde_json::to_string(&overlap_desc).unwrap()
    );
    assert!(
        publish::reconstruct("history-0123456789ab", overlap_ttl.as_bytes(), |_| Ok(
            shard_a.to_vec()
        ))
        .is_err()
    );

    // 3. Family allowlist & symlink refusal in read_worktree_snapshot.
    let tmp = tempfile::tempdir().unwrap();
    assert!(sync::read_worktree_snapshot(tmp.path(), "../../out").is_err());
    let ont_dir = tmp.path().join("docs/ontology");
    fs::create_dir_all(&ont_dir).unwrap();
    let target = tmp.path().join("outside.ttl");
    fs::write(&target, "<urn:a> <urn:b> \"c\" .\n").unwrap();
    std::os::unix::fs::symlink(&target, ont_dir.join("specification.ttl")).unwrap();
    assert!(sync::read_worktree_snapshot(tmp.path(), "specification").is_err());

    // 4. Transitive owl:imports duplicate PR number detection in merge_preview.
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs/ontology/history")).unwrap();
    git_run(&repo, &["init", "-q"]);
    let spec_ttl = "<urn:s> <http://www.w3.org/2000/01/rdf-schema#label> \"S\" .\n";
    let import_base = "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/";
    let root0 =
        format!("<urn:h> <http://www.w3.org/2002/07/owl#imports> <{import_base}m0.ttl> .\n");
    fs::write(repo.join("docs/ontology/specification.ttl"), spec_ttl).unwrap();
    fs::write(repo.join("docs/ontology/history.ttl"), &root0).unwrap();
    fs::write(
        repo.join("docs/ontology/history/m0.ttl"),
        "<urn:pr0> <urn:tixology:repo:number> \"1\" .\n",
    )
    .unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "base"],
    );
    let base_sha = git_run(&repo, &["rev-parse", "HEAD"]);

    git_run(&repo, &["checkout", "-qb", "left"]);
    fs::write(
        repo.join("docs/ontology/history.ttl"),
        format!("{root0}<urn:h> <http://www.w3.org/2002/07/owl#imports> <{import_base}m1.ttl> .\n"),
    )
    .unwrap();
    fs::write(
        repo.join("docs/ontology/history/m1.ttl"),
        "<urn:pr1> <urn:tixology:repo:number> \"99\" .\n",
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
        format!("{root0}<urn:h> <http://www.w3.org/2002/07/owl#imports> <{import_base}m2.ttl> .\n"),
    )
    .unwrap();
    fs::write(
        repo.join("docs/ontology/history/m2.ttl"),
        "<urn:pr2> <urn:tixology:repo:number> \"99\" .\n",
    )
    .unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "right"],
    );
    let right_sha = git_run(&repo, &["rev-parse", "HEAD"]);

    let err = merge_preview::preview(&repo, &left_sha, &right_sha)
        .expect_err("duplicate PR number across imported modules must fail");
    assert_eq!(err.message, "duplicate_pull_request_number");
    assert_eq!(
        err.details
            .as_ref()
            .and_then(|d| d.get("number"))
            .and_then(|v| v.as_str()),
        Some("99"),
        "duplicate PR number detail must emit bare lexical value matching Python str(term)"
    );

    // 4b. Structured error parity for git_operation_failed, invalid_turtle, and non-IRI owl:imports.
    let missing_sha = "f".repeat(40);
    let git_err = merge_preview::preview(&repo, &missing_sha, &right_sha)
        .expect_err("missing commit object must fail with git_operation_failed");
    assert_eq!(git_err.message, "git_operation_failed");
    assert_eq!(
        git_err
            .details
            .as_ref()
            .and_then(|d| d.get("operation"))
            .and_then(|v| v.as_str()),
        Some("cat-file")
    );

    git_run(&repo, &["checkout", "-qb", "bad-turtle", &base_sha]);
    fs::write(repo.join("docs/ontology/history.ttl"), "not valid turtle").unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "bad turtle"],
    );
    let bad_turtle_sha = git_run(&repo, &["rev-parse", "HEAD"]);
    let turtle_err = merge_preview::preview(&repo, &base_sha, &bad_turtle_sha)
        .expect_err("invalid turtle must fail with invalid_turtle");
    assert_eq!(turtle_err.message, "invalid_turtle");
    assert_eq!(
        turtle_err
            .details
            .as_ref()
            .and_then(|d| d.get("path"))
            .and_then(|v| v.as_str()),
        Some("docs/ontology/history.ttl")
    );

    git_run(&repo, &["checkout", "-qb", "literal-import", &base_sha]);
    fs::write(
        repo.join("docs/ontology/history.ttl"),
        "<urn:h> <http://www.w3.org/2002/07/owl#imports> \"https://example.invalid/x.ttl\" .\n",
    )
    .unwrap();
    git_run(&repo, &["add", "."]);
    git_run(
        &repo,
        &[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "literal import",
        ],
    );
    let lit_import_sha = git_run(&repo, &["rev-parse", "HEAD"]);
    let import_err = merge_preview::preview(&repo, &base_sha, &lit_import_sha)
        .expect_err("non-IRI owl:imports object must fail with invalid_ontology_import");
    assert_eq!(import_err.message, "invalid_ontology_import");
    assert_eq!(
        import_err
            .details
            .as_ref()
            .and_then(|d| d.get("path"))
            .and_then(|v| v.as_str()),
        Some("docs/ontology/history.ttl")
    );
    assert_eq!(
        import_err
            .details
            .as_ref()
            .and_then(|d| d.get("target"))
            .and_then(|v| v.as_str()),
        Some("https://example.invalid/x.ttl")
    );

    // 5. Process-group deadline returns promptly when grandchild holds stdout.
    let t0 = Instant::now();
    let out = run_with_deadline(
        "sh",
        &["-c".into(), "sleep 40 & echo ok".into()],
        None,
        None,
        None,
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok"));

    // 6. RDFLib-exact canonical hashes for RDF list (1 2 3), symmetric bnodes, and tab literal.
    assert_eq!(
        sha256_hex(&publish::canonical_graph_bytes(b"<urn:s> <urn:p> ( 1 2 3 ) .\n").unwrap()),
        "a5c2cfb27c17b01f440f8b71c694fa04225ba9b0902de497e9cc165fa614529a"
    );
    assert_eq!(
        sha256_hex(
            &publish::canonical_graph_bytes(b"_:a <urn:r> _:b . _:b <urn:r> _:a .\n").unwrap()
        ),
        "e2147f1666eb57609ae4c5ea920dbfae90941c5cc5a8aa4b0dc8a1e7a510fce2"
    );
    assert_eq!(
        sha256_hex(&publish::canonical_graph_bytes(b"<urn:s> <urn:p> \"a\\tb\" .\n").unwrap()),
        "f9e1ed47ecc228dfc0ab5aa49613633bf7ce698d01e240d4a0ff71d6386b1295"
    );

    // 7. Reachable owl:imports closure: missing imported module fails; orphan module is excluded.
    let mut missing_imp = BTreeMap::new();
    missing_imp.insert(
        "docs/ontology/specification.ttl".to_owned(),
        b"<urn:s> <http://www.w3.org/2002/07/owl#imports> <https://github.com/Epiphytic/tixology/blob/main/docs/ontology/specification/missing.ttl> .\n".to_vec(),
    );
    assert!(sync::compute_source_manifest_for_family("specification", &missing_imp).is_err());

    let root_only = b"<urn:s> <urn:p> \"root\" .\n".to_vec();
    let mut with_orphan = BTreeMap::new();
    with_orphan.insert(
        "docs/ontology/specification.ttl".to_owned(),
        root_only.clone(),
    );
    with_orphan.insert(
        "docs/ontology/specification/orphan.ttl".to_owned(),
        b"<urn:orphan> <urn:p> \"ignored\" .\n".to_vec(),
    );
    let mut without_orphan = BTreeMap::new();
    without_orphan.insert("docs/ontology/specification.ttl".to_owned(), root_only);
    let mo = sync::compute_source_manifest_for_family("specification", &with_orphan).unwrap();
    let mb = sync::compute_source_manifest_for_family("specification", &without_orphan).unwrap();
    assert_eq!(mo.manifest_sha256, mb.manifest_sha256);
    assert_eq!(mo.graph_sha256, mb.graph_sha256);
}
