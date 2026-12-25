use std::{cell::RefCell, collections::BTreeMap, fs, path::Path, process::Command, rc::Rc};

use serde_json::{Value, json};
use tixology_ontology_ops::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::sha256_hex,
    publish::{
        StageImportDriver, assemble_revision_graph, git_pending_ontology_changes,
        publish_revision_sources,
    },
    transport::{
        CHECKSUM_ROUTE, PROFILE, Preflight, STAGE_ROUTE, SignedTransport, committed_parts_sha,
    },
};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn seed_ontology_repo(repo: &Path) -> (String, String) {
    git(repo, &["init", "-q", "-b", "main"]);
    let ont = repo.join("docs/ontology");
    fs::create_dir_all(ont.join("specification")).unwrap();
    fs::create_dir_all(ont.join("history")).unwrap();
    fs::write(
        ont.join("vocabulary.ttl"),
        "@prefix tx: <urn:tixology:repo:> .\n@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\ntx:Thing a rdfs:Class .\n",
    )
    .unwrap();
    fs::write(
        ont.join("specification.ttl"),
        "@prefix owl: <http://www.w3.org/2002/07/owl#> .\n@prefix tx: <urn:tixology:repo:> .\ntx:spec owl:imports <https://github.com/Epiphytic/tixology/blob/main/docs/ontology/specification/core.ttl> .\n",
    )
    .unwrap();
    fs::write(
        ont.join("specification/core.ttl"),
        "@prefix tx: <urn:tixology:repo:> .\ntx:cap a tx:Thing .\n",
    )
    .unwrap();
    fs::write(
        ont.join("history.ttl"),
        "@prefix owl: <http://www.w3.org/2002/07/owl#> .\n@prefix tx: <urn:tixology:repo:> .\ntx:history owl:imports <https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/core.ttl> .\n",
    )
    .unwrap();
    fs::write(
        ont.join("history/core.ttl"),
        "@prefix tx: <urn:tixology:repo:> .\ntx:chg a tx:Thing .\n",
    )
    .unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "initial ontology"]);
    let first = git(repo, &["rev-parse", "HEAD"]);

    fs::write(
        ont.join("history/core.ttl"),
        "@prefix tx: <urn:tixology:repo:> .\ntx:chg a tx:Thing .\ntx:chg2 a tx:Thing .\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join("releases")).unwrap();
    fs::write(repo.join("releases/v1.0.0.md"), "# Release v1.0.0\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "update history and release"]);
    let second = git(repo, &["rev-parse", "HEAD"]);
    (first, second)
}

#[derive(Default, Clone)]
struct FakeServerState {
    stored: BTreeMap<(String, String), (i64, String, Vec<String>)>,
    imports: usize,
    fail_digest_mismatch: bool,
    fail_readback_wrong_bytes_after_import: bool,
    imported_since_arm: bool,
}

#[derive(Default, Clone)]
struct FakeServer(Rc<RefCell<FakeServerState>>);

impl SignedTransport for FakeServer {
    fn request(
        &mut self,
        method: &str,
        route: &str,
        body: Option<&Value>,
    ) -> OntologyResult<Value> {
        let state = self.0.borrow();
        match (method, route) {
            ("GET", STAGE_ROUTE) => Ok(json!({
                "protocol": "rdf-stage-v1",
                "max_parts": 128,
                "max_bytes": 5 * 1024 * 1024,
                "max_statements": 20_480,
                "max_part_bytes": 49_152,
                "manifest_wire": { "max_begin_body_bytes": 65_536 },
                "source_checksum": {
                    "profile": PROFILE,
                    "scope": "whole-project-read",
                    "route": CHECKSUM_ROUTE,
                    "part_route": "/imports/rdf-stage/checksum/part",
                }
            })),
            ("POST", CHECKSUM_ROUTE) => {
                let b = body.unwrap();
                let dest = b["destination"].as_str().unwrap().to_owned();
                let src = b["source"].as_str().unwrap().to_owned();
                let Some((ver, sha, parts)) = state.stored.get(&(dest.clone(), src.clone())) else {
                    return Err(OntologyOpsError::source_not_found("not found"));
                };
                let (returned_sha, returned_parts) = if state.fail_digest_mismatch {
                    ("f".repeat(64), parts.clone())
                } else if state.fail_readback_wrong_bytes_after_import && state.imported_since_arm {
                    let wrong_part = sha256_hex(b"wrong bytes");
                    let wrong_sha = committed_parts_sha(std::slice::from_ref(&wrong_part));
                    (wrong_sha, vec![wrong_part])
                } else {
                    (sha.clone(), parts.clone())
                };
                Ok(json!({
                    "destination": dest,
                    "source": src,
                    "profile": PROFILE,
                    "version": ver,
                    "state": "verified",
                    "parts": returned_parts,
                    "sha256": returned_sha,
                }))
            }
            _ => Err(OntologyOpsError::new("unsupported", "unexpected request")),
        }
    }
}

impl StageImportDriver for FakeServer {
    fn preflight(
        &mut self,
        _destination: &str,
        _source: &str,
        raw: &[u8],
        _allow_overflow: bool,
    ) -> OntologyResult<Option<Preflight>> {
        let part_sha = sha256_hex(raw);
        let stmts = raw.iter().filter(|b| **b == b'\n').count().max(1) as u32;
        let combined = committed_parts_sha(std::slice::from_ref(&part_sha));
        Ok(Some(Preflight {
            manifest: "00".to_owned(),
            sizes: vec![(raw.len() as u32, stmts)],
            sha256: combined,
            raw_sha256: part_sha,
        }))
    }

    fn import_staged(
        &mut self,
        destination: &str,
        source: &str,
        raw: &[u8],
        _policy: &str,
        _operation: &str,
        expected_version: i64,
    ) -> OntologyResult<()> {
        let mut state = self.0.borrow_mut();
        state.imports += 1;
        if state.fail_readback_wrong_bytes_after_import {
            state.imported_since_arm = true;
        }
        let part_sha = sha256_hex(raw);
        let combined = committed_parts_sha(std::slice::from_ref(&part_sha));
        let key = (destination.to_owned(), source.to_owned());
        let cur_ver = state.stored.get(&key).map_or(0, |(v, _, _)| *v);
        if cur_ver != expected_version {
            return Err(OntologyOpsError::new("conflict", "version mismatch"));
        }
        state
            .stored
            .insert(key, (cur_ver + 1, combined, vec![part_sha]));
        Ok(())
    }
}

#[test]
fn assemble_pending_and_publish_revision_sources_idempotently() {
    let tmp = tempfile::tempdir().unwrap();
    let (first, second) = seed_ontology_repo(tmp.path());

    let (pending, boundary) = git_pending_ontology_changes(tmp.path(), &first, &second).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, second);
    assert!(boundary);

    let hist = assemble_revision_graph(tmp.path(), &second, "history").unwrap();
    assert!(String::from_utf8_lossy(&hist).contains("chg2"));

    let mut t = FakeServer::default();
    let mut imp = t.clone();
    let rows =
        publish_revision_sources(tmp.path(), &second, &mut t, &mut imp, &mut || Ok(())).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["source"], format!("history-{}", &second[..12]));
    assert_eq!(rows[0]["result"], "published");
    assert_eq!(rows[1]["source"], "vocabulary");
    assert_eq!(rows[1]["result"], "published");
    assert_eq!(rows[2]["source"], "specification");
    assert_eq!(rows[2]["result"], "published");
    assert_eq!(t.0.borrow().imports, 3);

    // Second run is idempotent and reports "verified" with zero additional writes.
    let rows2 =
        publish_revision_sources(tmp.path(), &second, &mut t, &mut imp, &mut || Ok(())).unwrap();
    assert_eq!(rows2[0]["result"], "verified");
    assert_eq!(rows2[1]["result"], "verified");
    assert_eq!(rows2[2]["result"], "verified");
    assert_eq!(t.0.borrow().imports, 3);

    // Inconsistent commitment fails closed with digest_mismatch.
    t.0.borrow_mut().fail_digest_mismatch = true;
    let err =
        publish_revision_sources(tmp.path(), &first, &mut t, &mut imp, &mut || Ok(())).unwrap_err();
    assert_eq!(err.code, "digest_mismatch");

    // Consistent commitment for wrong bytes after import fails closed with readback_mismatch.
    let mut t_bad = FakeServer::default();
    t_bad.0.borrow_mut().fail_readback_wrong_bytes_after_import = true;
    let mut imp_bad = t_bad.clone();
    let err2 =
        publish_revision_sources(tmp.path(), &first, &mut t_bad, &mut imp_bad, &mut || Ok(()))
            .unwrap_err();
    assert_eq!(err2.code, "readback_mismatch");
}

#[test]
fn s8_is_pack_limit_overflow_requires_exit_2_and_exact_pattern() {
    use tixology_ontology_ops::publish::is_pack_limit_overflow;

    // Exact exit 2 + PACK_LIMIT lines must match.
    assert!(is_pack_limit_overflow(
        2,
        b"tix: Turtle document exceeds 1024 distinct blank nodes\n"
    ));
    assert!(is_pack_limit_overflow(
        2,
        b"tix: RDF packing v1 exceeds 1280 parts\n"
    ));
    assert!(is_pack_limit_overflow(
        2,
        b"tix: RDF emitted statement 42 exceeds 8192 encoded bytes\n"
    ));

    // Wrong exit code must NEVER match.
    assert!(!is_pack_limit_overflow(
        1,
        b"tix: RDF packing v1 exceeds 1280 parts\n"
    ));
    assert!(!is_pack_limit_overflow(
        0,
        b"tix: RDF packing v1 exceeds 1280 parts\n"
    ));

    // Generic rate-limit / exceeded stderr must NEVER match.
    assert!(!is_pack_limit_overflow(
        2,
        b"tix: HTTP 429 rate limit exceeded\n"
    ));
    assert!(!is_pack_limit_overflow(2, b"request limit reached\n"));
    assert!(!is_pack_limit_overflow(
        2,
        b"prefix tix: RDF packing v1 exceeds 1280 parts\n"
    ));
}
