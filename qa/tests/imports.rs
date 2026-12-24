mod common;
#[path = "../support/repository_ontology.rs"]
mod reader;

use common::Project;
use oxrdf::{Graph, Triple, dataset::CanonicalizationAlgorithm};
use oxrdfio::{RdfFormat, RdfParser};
use serde_json::{Value, json};
use std::collections::HashSet;

fn envelope(format: &str, destination: &str, source: &str, content: &str) -> Value {
    json!({ "destination": destination, "source": source, "format": format, "content":content })
}

fn validate_staged_rdf(project: &Project, stage: &str, expected: u16) -> Value {
    let path = format!("{stage}/advance");
    for _ in 0..1024 {
        let auth = project.signed(1, "POST", &path, b"");
        let (status, body) = project.send("POST", &path, b"", Some(&auth));
        let progress = serde_json::from_str::<Value>(&body).unwrap();
        if status != 200 {
            assert_eq!(status, expected, "POST {path}: {body}");
            return progress;
        }
        assert_eq!(progress["missing"], json!([]));
        if progress["validated"].as_bool().expect("validation state") {
            assert_eq!(status, expected, "POST {path}: {body}");
            return progress;
        }
    }
    panic!("validation did not finish for {stage}");
}

fn imported_id(project: &Project, destination: &str, source: &str, external: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"tixology:import:beads:v1\0");
    for part in [
        project.0.rsplit('/').next().unwrap(),
        destination,
        source,
        external,
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("import-{:x}", hash.finalize())
}

#[test]
fn original_beads_release_is_an_idempotent_seven_issue_import() {
    let p = Project::new();
    p.bootstrap();
    let body = envelope(
        "beads",
        "/task/release/",
        "beads",
        include_str!("../fixtures/initial-issues.jsonl"),
    );
    for counts in [(7, 0, 0), (0, 0, 7)] {
        let report = p.check(1, "POST", "/imports", Some(body.clone()), 200);
        assert_eq!(
            (
                report["created"].as_u64().unwrap(),
                report["updated"].as_u64().unwrap(),
                report["skipped"].as_u64().unwrap()
            ),
            counts
        );
    }
    // The IDs are binding-specific. Read through the public API to check that
    // per-dependency metadata and source completion precision survive the import.
    let mut edge_count = 0;
    for line in include_str!("../fixtures/initial-issues.jsonl").lines() {
        let issue: Value = serde_json::from_str(line).unwrap();
        let external = issue["id"].as_str().unwrap();
        let id = imported_id(&p, "/task/release/", "beads", external);
        let task = p.check(1, "GET", &format!("/nodes/{id}"), None, 200);
        assert_eq!(task["document"], issue);
        assert_eq!(task["priority"], 10);
        edge_count += issue["dependencies"].as_array().map_or(0, Vec::len);
    }
    assert_eq!(edge_count, 6);
    assert!(
        p.check(1, "GET", "/tasks/ready", None, 200)
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "requires the signed exports produced by qa/rdf_stage.py"]
fn staged_repository_exports_match_canonical_sources() {
    let exports = std::env::var_os("TIXOLOGY_TEST_RDF_STAGE_EXPORTS")
        .expect("use qa/run.py or supply the output directory from qa/rdf_stage.py");
    let directory = std::path::PathBuf::from(exports);
    let root = std::env::var_os("TIXOLOGY_TEST_RDF_STAGE_SOURCE_TREE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".."));
    for (name, family) in [
        ("history.ttl", "history"),
        ("specification.ttl", "specification"),
        ("worker-specification.ttl", "specification"),
    ] {
        let expected = repository_graph(&root, family);
        let actual = parse(&std::fs::read(directory.join(name)).unwrap()).unwrap();
        assert_graph_eq(expected, actual.into_iter().collect(), name);
    }
}

fn parse(content: &[u8]) -> Result<Vec<Triple>, oxrdfio::RdfSyntaxError> {
    RdfParser::from_format(RdfFormat::Turtle)
        .rename_blank_nodes()
        .for_slice(content)
        .map(|quad| quad.map(Triple::from))
        .collect()
}

fn repository_graph(root: &std::path::Path, family: &str) -> Graph {
    reader::documents(root, family, parse)
        .unwrap()
        .into_iter()
        .flat_map(|(_, triples)| triples)
        .collect()
}

fn assert_graph_eq(mut expected: Graph, mut actual: Graph, label: &str) {
    expected.canonicalize(CanonicalizationAlgorithm::Unstable);
    actual.canonicalize(CanonicalizationAlgorithm::Unstable);
    assert_eq!(expected.len(), actual.len(), "{label}");
    assert!(
        expected == actual,
        "{label} must contain exactly the canonical graph"
    );
}

#[test]
fn repository_graphs_round_trip_as_turtle() {
    let p = Project::new();
    p.bootstrap();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    for source in ["vocabulary", "specification", "history"] {
        let expected = repository_graph(root, source);
        // Keep blank-node references in one request. Use the remaining
        // requests for named triples, with a budget for escaped JSON bytes.
        const CHUNK_CONTENT_BYTES: usize = 63 * 1024;
        let (mut blank, mut named): (Vec<_>, Vec<_>) = expected.iter().partition(|triple| {
            matches!(triple.subject, oxrdf::NamedOrBlankNodeRef::BlankNode(_))
                || matches!(triple.object, oxrdf::TermRef::BlankNode(_))
        });
        let escaped_size = |s: &str| serde_json::to_string(s).unwrap().len() - 2;
        blank.sort_unstable_by_key(|triple| triple.to_string());
        named.sort_unstable_by_key(|triple| triple.to_string());
        let blank_chunk: String = blank
            .into_iter()
            .map(|triple| format!("{triple} .\n"))
            .collect();
        let mut chunk_bytes = escaped_size(&blank_chunk);
        assert!(
            chunk_bytes <= CHUNK_CONTENT_BYTES,
            "oversized blank-node fixture"
        );
        let mut chunks = vec![blank_chunk];
        for triple in named {
            let statement = format!("{triple} .\n");
            let bytes = escaped_size(&statement);
            assert!(
                bytes <= CHUNK_CONTENT_BYTES,
                "oversized repository statement"
            );
            if chunk_bytes + bytes > CHUNK_CONTENT_BYTES {
                chunks.push(String::new());
                chunk_bytes = 0;
            }
            chunks.last_mut().unwrap().push_str(&statement);
            chunk_bytes += bytes;
        }

        let destination = if source == "history" {
            "/history/repository/"
        } else {
            "/spec/repository/"
        };
        let mut actual = Graph::new();
        for (index, chunk) in chunks.into_iter().enumerate() {
            let source = format!("{source}-{index}");
            let body = envelope("turtle", destination, &source, &chunk);
            assert_eq!(
                p.check(1, "POST", "/imports", Some(body.clone()), 200)["created"],
                1
            );
            let version = || {
                p.check(
                    1,
                    "POST",
                    "/imports/rdf-stage/version",
                    Some(json!({"destination":destination,"source":source})),
                    200,
                )["version"]
                    .clone()
            };
            assert_eq!(version(), 1, "{source}");
            let skipped = json!({"created":0,"updated":0,"skipped":1});
            assert_eq!(p.check(1, "POST", "/imports", Some(body), 200), skipped);
            let replay: String = parse(chunk.as_bytes())
                .unwrap()
                .into_iter()
                .rev()
                .map(|triple| format!("{triple} .\n"))
                .collect();
            let replay = envelope("turtle", destination, &source, &replay);
            assert_eq!(p.check(1, "POST", "/imports", Some(replay), 200), skipped);
            if index == 0 {
                let changed = envelope(
                    "turtle",
                    destination,
                    &source,
                    "<urn:qa:change> <urn:qa:contains> <urn:qa:negative-control> .",
                );
                p.check(1, "POST", "/imports", Some(changed), 409);
            }
            assert_eq!(version(), 1, "{source}");
            let route = "/exports/turtle";
            let body =
                json!({"mode":"import","destination":destination,"source":source}).to_string();
            let header = p.signed(1, "POST", route, body.as_bytes());
            let (status, mime, output) =
                p.send_with_content_type("POST", route, body.as_bytes(), Some(&header));
            assert_eq!(status, 200, "{output}");
            assert_eq!(mime, "text/turtle");
            actual.extend(parse(output.as_bytes()).unwrap());
        }
        assert_graph_eq(expected, actual, source);
    }
}

fn issue(id: &str, title: &str, when: &str) -> Value {
    json!({"id":id,"status":"open","title":title,"updated_at":when})
}

fn task_batch(records: Value, policy: Option<&str>, sync: bool) -> Value {
    let mut body = envelope("beads", "/task/import/", "board", &records.to_string());
    body["sync"] = sync.into();
    if let Some(policy) = policy {
        body["policy"] = policy.into();
    }
    body
}

#[test]
fn beads_update_preserves_assigned_priority_in_a_mixed_queue() {
    let p = Project::new();
    p.bootstrap();
    let post = |record, policy| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(record, policy, false)),
            200,
        )
    };
    let original = issue("work", "Original", "2026-01-01T00:00:00Z");
    assert_eq!(post(original, None)["created"], 1);
    let id = imported_id(&p, "/task/import/", "board", "work");
    let path = format!("/nodes/{id}");
    let imported = p.check(1, "GET", &path, None, 200);
    assert_eq!(imported["priority"], 10);
    p.check(
        1,
        "PATCH",
        &path,
        Some(json!({"expected_version":imported["version"], "priority":100})),
        200,
    );
    let changed = issue("work", "Updated", "2026-01-02T00:00:00Z");
    assert_eq!(post(changed.clone(), Some("trust_import"))["updated"], 1);
    assert_eq!(post(changed, Some("trust_import"))["skipped"], 1);
    let imported = p.check(1, "GET", &path, None, 200);
    assert_eq!(imported["title"], "Updated");
    assert_eq!(imported["priority"], 100);
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"first-path","path":"/task/a/","title":"Default priority"})),
        201,
    );
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready[0]["id"], id);
    assert_eq!(ready[0]["priority"], 100);
    assert_eq!(ready[1]["id"], "first-path");
    assert_eq!(ready[1]["priority"], 10);
}

#[test]
fn conflict_modes_and_sync_clocks_apply_to_the_whole_batch() {
    let p = Project::new();
    p.bootstrap();
    let older = "2026-01-01T00:00:00Z";
    let newer = "2026-01-02T00:00:00Z";
    let original = issue("a", "Original", older);
    let changed = issue("a", "Changed", newer);
    let extra = issue("b", "New issue", newer);
    let post = |records, policy, sync, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, sync)),
            status,
        )
    };
    post(original.clone(), None, false, 200);
    post(json!([extra, changed]), None, false, 409);
    let result = post(json!([extra, changed]), Some("trust_tixology"), true, 200);
    assert_eq!(
        (result["created"].as_u64(), result["skipped"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(post(changed.clone(), None, true, 200)["updated"], 1);
    assert_eq!(
        post(original.clone(), Some("last_updated"), false, 200)["skipped"],
        1
    );
    let tied = issue("a", "Different title", "2026-01-02T01:00:00+01:00");
    post(tied, None, true, 409);
    let mut unknown = original.clone();
    unknown.as_object_mut().unwrap().remove("updated_at");
    post(unknown, Some("last_updated"), false, 409);
    assert_eq!(
        post(original.clone(), Some("trust_import"), false, 200)["updated"],
        1
    );
    assert_eq!(
        post(original, Some("conflict_on_change"), true, 200)["skipped"],
        1
    );
}

#[test]
fn dependency_access_is_checked_before_skip_and_again_after_revocation() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"other","title":"External","path":"/task/outside/"})),
        201,
    );
    for (id, branch, actions) in [
        ("writer", "/task/import/", json!(["read", "write"])),
        ("reference", "/task/outside/", json!(["read"])),
    ] {
        p.check(1,"POST","/grants",Some(json!({"id":id,"recipient":common::pubkey(2),"parent_id":"root-task","branch":branch,"actions":actions})),201);
    }
    let mut linked = issue("issue", "Linked", "2026-01-01T00:00:00Z");
    linked["dependencies"] = json!([{"issue_id":"issue","depends_on_id":"other","type":"blocks"}]);
    let body = task_batch(linked.clone(), Some("trust_tixology"), false);
    p.check(2, "POST", "/imports", Some(body.clone()), 200);
    p.check(1, "POST", "/grants/reference/revoke", None, 200);
    let id = imported_id(&p, "/task/import/", "board", "issue");
    let node = p.check(2, "GET", &format!("/nodes/{id}"), None, 200);
    assert_eq!(node["document"]["dependencies"], json!([]));
    let hidden = p.check(2, "POST", "/imports", Some(body), 404);
    linked["dependencies"][0]["depends_on_id"] = "absent".into();
    let missing = p.check(
        2,
        "POST",
        "/imports",
        Some(task_batch(linked, None, false)),
        404,
    );
    assert_eq!(hidden, missing);
    p.check(1, "POST", "/grants/writer/revoke", None, 200);
    p.check(
        2,
        "POST",
        "/imports",
        Some(task_batch(
            issue("new", "Denied", "2026-01-01T00:00:00Z"),
            None,
            false,
        )),
        403,
    );
}

#[test]
fn graph_identity_visibility_and_source_ownership() {
    let p = Project::new();
    p.bootstrap();
    let pid = p.0.rsplit('/').next().unwrap();
    let hidden = format!("urn:tixology:node:{pid}:hidden");
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"hidden","title":"Hidden","path":"/spec/secret/"})),
        201,
    );
    let graph = format!(
        r#"<urn:s> <urn:p> _:x . _:x <urn:q> "label"@en .
<urn:s> <{hidden}> <urn:o> . <urn:s> <urn:q> "v"^^<{hidden}> ."#
    );
    let target = "/spec/public/";
    let upload = |key, source: &str, content: &str, policy: Option<&str>, status| {
        let mut body = envelope("turtle", target, source, content);
        if let Some(policy) = policy {
            body["policy"] = policy.into();
        }
        p.check(key, "POST", "/imports", Some(body), status)
    };
    for source in ["one", "two"] {
        assert_eq!(upload(1, source, &graph, None, 200)["created"], 1);
    }
    let equivalent = format!(
        r#"_:y <urn:q> "label"@en . <urn:s> <{hidden}> <urn:o> ; <urn:q> "v"^^<{hidden}> ; <urn:p> _:y ."#
    );
    assert_eq!(upload(1, "one", &equivalent, None, 200)["skipped"], 1);
    upload(
        1,
        "one",
        "<urn:a> <urn:p> <urn:o> .",
        Some("trust_import"),
        200,
    );
    p.check(1,"POST","/grants",Some(json!({"id":"public","recipient":common::pubkey(2),"parent_id":"root-spec","branch":target,"actions":["read","write"]})),201);
    let body = json!({"mode":"import","destination":target,"source":"two"}).to_string();
    let route = "/exports/turtle";
    for key in [1, 2] {
        let header = p.signed(key, "POST", route, body.as_bytes());
        let (status, text) = p.send("POST", route, body.as_bytes(), Some(&header));
        assert_eq!(status, 200, "{text}");
        assert!(text.contains("label"));
        assert_eq!(text.contains(&hidden), key == 1);
    }
    upload(2, "two", &graph, Some("trust_tixology"), 404);
    upload(
        1,
        "bad",
        &format!("<{hidden}> <urn:p> <urn:o> ."),
        None,
        403,
    );
    upload(
        1,
        "bad",
        "<urn:tixology:node:foreign:hidden> <urn:p> <urn:o> .",
        None,
        400,
    );
}

#[test]
fn leased_task_rejects_mixed_batch_changes_but_allows_replays() {
    let p = Project::new();
    p.bootstrap();
    let original = issue("a", "Original", "2026-01-01T00:00:00Z");
    let post = |records, policy, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, false)),
            status,
        )
    };
    post(original.clone(), None, 200);
    let lease = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(post(original, None, 200)["skipped"], 1);
    let extra = issue("b", "New", "2026-01-02T00:00:00Z");
    let changed = issue("a", "Changed", "2026-01-02T00:00:00Z");
    post(json!([extra, changed]), Some("trust_import"), 409);
    assert_eq!(post(extra, None, 200)["created"], 1);
    let route = format!("/tasks/{}/complete", lease["task"]["id"].as_str().unwrap());
    p.check(
        1,
        "POST",
        &route,
        Some(json!({"token":lease["token"]})),
        200,
    );
    assert_eq!(post(changed, Some("last_updated"), 200)["skipped"], 1);
}

#[test]
fn changing_dependency_lists_updates_scheduler_readiness() {
    let p = Project::new();
    p.bootstrap();
    let old = "2026-01-01T00:00:00Z";
    let mut a = issue("a", "Prerequisite", old);
    let mut b = issue("b", "Blocked", old);
    let mut closed = issue("c", "Closed", old);
    closed["status"] = "closed".into();
    closed["closed_at"] = old.into();
    let mut d = issue("d", "Available", old);
    let edge = |from, to| json!([{"issue_id":from,"depends_on_id":to,"type":"blocks","metadata":{"note":"retain"}}]);
    b["dependencies"] = edge("b", "a");
    d["dependencies"] = edge("d", "c");
    let post = |records, policy, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, false)),
            status,
        )
    };
    post(json!([b, d, a, closed]), None, 200);
    let ready = || {
        let v = p.check(1, "GET", "/tasks/ready", None, 200);
        v.as_array()
            .unwrap()
            .iter()
            .map(|t| t["title"].as_str().unwrap().to_string())
            .collect::<HashSet<_>>()
    };
    assert_eq!(
        ready(),
        ["Prerequisite".to_string(), "Available".to_string()].into()
    );
    b.as_object_mut().unwrap().remove("dependencies");
    assert_eq!(post(b.clone(), None, 200)["skipped"], 1);
    a["dependencies"] = edge("a", "b");
    post(a, Some("trust_import"), 409);
    b["dependencies"] = json!([]);
    assert_eq!(post(b, Some("trust_import"), 200)["updated"], 1);
    assert!(ready().contains("Blocked"));
}

#[test]
fn imports_racing_for_the_same_source_serialize() {
    let p = Project::new();
    p.bootstrap();
    let start = std::sync::Barrier::new(2);
    let mut reports = std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..2)
            .map(|i| {
                let p = &p;
                let start = &start;
                scope.spawn(move || {
                    let graph = format!("<urn:s> <urn:p> <urn:o{i}> .");
                    let body = envelope("turtle", "/spec/race/", "doc", &graph).to_string();
                    let auth = p.signed(1, "POST", "/imports", body.as_bytes());
                    start.wait();
                    p.send("POST", "/imports", body.as_bytes(), Some(&auth)).0
                })
            })
            .collect();
        jobs.into_iter()
            .map(|j| j.join().unwrap())
            .collect::<Vec<_>>()
    });
    reports.sort();
    assert_eq!(reports, [200, 409]);
}

#[test]
fn native_identity_collisions_are_rejected_under_each_policy() {
    let p = Project::new();
    p.bootstrap();
    for external in ["collide_id", "collide_path"] {
        let id = imported_id(&p, "/task/import/", "board", external);
        let expected_path = format!("/task/import/{id}/");
        let (occupied_id, path) = if external == "collide_id" {
            (id.as_str(), "/task/unrelated/")
        } else {
            ("unrelated", expected_path.as_str())
        };
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":occupied_id,"path":path,"title":"Unrelated native node"})),
            201,
        );
        for policy in [
            "trust_import",
            "trust_tixology",
            "last_updated",
            "conflict_on_change",
        ] {
            let input = task_batch(
                issue(external, "Imported", "2026-01-01T00:00:00Z"),
                Some(policy),
                false,
            );
            p.check(1, "POST", "/imports", Some(input), 409);
        }
        assert_eq!(
            p.check(1, "GET", &format!("/nodes/{occupied_id}"), None, 200)["title"],
            "Unrelated native node"
        );
    }
}

#[test]
fn native_edit_racing_a_stale_sync_keeps_the_local_title() {
    let p = Project::new();
    p.bootstrap();
    let seed = issue("a", "Original", "2000-01-01T00:00:00Z");
    p.check(
        1,
        "POST",
        "/imports",
        Some(task_batch(seed, None, false)),
        200,
    );
    let path = format!("/nodes/{}", imported_id(&p, "/task/import/", "board", "a"));
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let update = scope.spawn(|| {
            start.wait();
            p.check(
                1,
                "PATCH",
                &path,
                Some(json!({"expected_version":1,"title":"Local edit"})),
                200,
            )
        });
        let sync = scope.spawn(|| {
            let old = issue("a", "Stale incoming", "1999-01-01T00:00:00Z");
            start.wait();
            p.check(
                1,
                "POST",
                "/imports",
                Some(task_batch(old, None, true)),
                200,
            )
        });
        update.join().unwrap();
        assert_eq!(sync.join().unwrap()["skipped"], 1);
    });
    assert_eq!(p.check(1, "GET", &path, None, 200)["title"], "Local edit");
    let future = issue("a", "Ahead of server clock", "2200-01-01T00:00:00Z");
    assert_eq!(
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(future, None, true)),
            200
        )["updated"],
        1
    );
}

#[test]
fn format_and_size_errors_do_not_reserve_the_source() {
    let p = Project::new();
    p.bootstrap();
    let destination = "/spec/validation/";
    let send = |format, text, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(envelope(format, destination, "s", text)),
            status,
        )
    };
    send("turtle", "@prefix invalid", 400);
    send("json-ld", "{}", 400);
    let too_large = "#".repeat(65536);
    send("turtle", &too_large, 413);
    let too_many = "<a:a> <a:p> <a:o> .\n".repeat(2049);
    send("turtle", &too_many, 413);
    let too_many_issues = (0..513)
        .map(|i| json!({"id":i.to_string(),"title":"task","status":"open"}))
        .collect::<Vec<_>>();
    p.check(
        1,
        "POST",
        "/imports",
        Some(task_batch(too_many_issues.into(), None, false)),
        413,
    );
    let mut sync = envelope("turtle", destination, "s", "");
    sync["sync"] = true.into();
    p.check(1, "POST", "/imports", Some(sync), 400);
    let mut body = envelope("turtle", destination, "s", "<urn:s> <urn:p> 1 .");
    body["updated_at"] = "2026-01-01T11:00:00".into();
    p.check(1, "POST", "/imports", Some(body.clone()), 400);
    body["updated_at"] = "2026-01-01T11:00:00Z".into();
    assert_eq!(
        p.check(1, "POST", "/imports", Some(body.clone()), 200)["created"],
        1
    );
    body["policy"] = "last_updated".into();
    body["updated_at"] = "2026-01-01T12:00:00+01:00".into();
    body["content"] = "<urn:s> <urn:p> 2 .".into();
    p.check(1, "POST", "/imports", Some(body.clone()), 409);
    body["updated_at"] = "2026-01-01T12:00:00Z".into();
    assert_eq!(
        p.check(1, "POST", "/imports", Some(body), 200)["updated"],
        1
    );
}

#[test]
fn source_fields_never_choose_the_native_path_or_grantee() {
    let p = Project::new();
    p.bootstrap();
    p.check(1,"POST","/grants",Some(json!({"id":"branch-writer","parent_id":"root-task","recipient":common::pubkey(2),"branch":"/task/import/","actions":["read","write"]})),201);
    let mut src = issue("a", "Scoped task", "2026-01-01T00:00:00Z");
    src["path"] = "/task/private/".into();
    src["owner"] = common::pubkey(3).into();
    let mut body = task_batch(src, None, false);
    p.check(2, "POST", "/imports", Some(body.clone()), 200);
    let id = imported_id(&p, "/task/import/", "board", "a");
    let path = format!("/nodes/{id}");
    let node = p.check(2, "GET", &path, None, 200);
    assert_eq!(node["path"], format!("/task/import/{id}/"));
    assert_eq!(node["document"]["path"], "/task/private/");
    p.check(3, "GET", &path, None, 404);
    body["destination"] = "/task/private/".into();
    p.check(2, "POST", "/imports", Some(body.clone()), 403);
    body["destination"] = "/task/import/../private/".into();
    p.check(2, "POST", "/imports", Some(body), 400);
}

#[test]
fn a_native_edge_survives_removal_from_its_import_source() {
    let p = Project::new();
    p.bootstrap();
    let time = "2026-01-01T00:00:00Z";
    let mut child = issue("child", "Waiting", time);
    let parent = issue("parent", "Prerequisite", time);
    child["dependencies"] = json!([{"issue_id":"child","depends_on_id":"parent","type":"blocks"}]);
    p.check(
        1,
        "POST",
        "/imports",
        Some(task_batch(json!([child, parent]), None, false)),
        200,
    );
    let id = |name| imported_id(&p, "/task/import/", "board", name);
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":id("child"),"to_id":id("parent"),"kind":"depends_on"})),
        201,
    );
    child["dependencies"] = json!([]);
    p.check(
        1,
        "POST",
        "/imports",
        Some(task_batch(child, Some("trust_import"), false)),
        200,
    );
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready.as_array().unwrap().len(), 1);
    assert_eq!(ready[0]["id"], id("parent"));
    let node = p.check(1, "GET", &format!("/nodes/{}", id("child")), None, 200);
    assert_eq!(node["document"]["dependencies"], json!([]));
}

#[test]
fn a_source_closure_can_sync_after_native_completion() {
    let p = Project::new();
    p.bootstrap();
    let mut source = issue("a", "Original", "2000-01-01T00:00:00Z");
    let post = |records, policy, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, true)),
            status,
        )
    };
    post(source.clone(), None, 200);
    let lease = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let id = lease["task"]["id"].as_str().unwrap();
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/complete"),
        Some(json!({"token":lease["token"]})),
        200,
    );
    source["title"] = "Closed in both systems".into();
    source["updated_at"] = "2100-01-02T00:00:00Z".into();
    source["status"] = "closed".into();
    source["closed_at"] = "2100-01-01T00:00:00.123456Z".into();
    let batch = json!([source, issue("b", "New", "2100-01-02T00:00:00Z")]);
    let result = post(batch.clone(), None, 200);
    assert_eq!(
        (result["created"].as_u64(), result["updated"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(post(batch, None, 200)["skipped"], 2);
    let node = p.check(1, "GET", &format!("/nodes/{id}"), None, 200);
    assert_eq!(node["document"]["closed_at"], source["closed_at"]);
    source["status"] = "open".into();
    source.as_object_mut().unwrap().remove("closed_at");
    post(source, Some("trust_import"), 409);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn workflow_pin_blocks_completion_from_a_source_import() {
    let p = Project::new();
    p.bootstrap();
    let destination = "/task/managed-import/";
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"managed","path":destination})),
        201,
    );
    let mut source = issue("task", "Managed", "2026-01-01T00:00:00Z");
    let accept = |source: &Value, status| {
        let mut body = envelope("beads", destination, "board", &source.to_string());
        body["policy"] = json!("trust_import");
        p.check(1, "POST", "/imports", Some(body), status)
    };
    accept(&source, 200);
    let id = imported_id(&p, destination, "board", "task");
    let workflow_digest = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/accept"),
        Some(json!({ "workflow_digest":workflow_digest })),
        200,
    );
    source["status"] = "closed".into();
    source["updated_at"] = "2026-01-02T00:00:00Z".into();
    source["closed_at"] = "2026-01-02T00:00:00Z".into();
    accept(&source, 409);
    let current = p.check(1, "GET", &format!("/tasks/{id}/status"), None, 200);
    assert_eq!(current["status"], "open");
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn signed_workflow_review_preserves_the_reviewed_import_revision() {
    let p = Project::new();
    p.bootstrap();
    let destination = "/task/managed-import/";
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"managed","path":destination})),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({"id":"phase-reviewer","parent_id":"root-task",
        "recipient":common::pubkey(2),"branch":destination,"actions":["read","approve"]})),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/authority",
        Some(json!({"grant":"phase-reviewer"})),
        201,
    );
    let mut source = issue("task", "Reviewed title", "2026-01-01T00:00:00Z");
    let import = |record: &Value, status| {
        let mut body = envelope("beads", destination, "board", &record.to_string());
        body["policy"] = json!("trust_import");
        p.check(1, "POST", "/imports", Some(body), status)
    };
    import(&source, 200);
    let id = imported_id(&p, destination, "board", "task");
    let digest = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/accept"),
        Some(json!({"workflow_digest":digest})),
        200,
    );
    p.check(2,"POST",&format!("/tasks/{id}/workflow/events"),Some(json!({
        "idempotency_key":"review",
        "workflow_digest":digest,
        "transition":"https://tixology.dev/workflows/reviewed-build#accept-phase-transition",
        "expected_state":"https://tixology.dev/workflows/reviewed-build#phase-dependency-review",
        "expected_revision":1
    })),200);
    source["title"] = "Changed after review".into();
    source["updated_at"] = "2026-01-02T00:00:00Z".into();
    import(&source, 409);
    let node = p.check(1, "GET", &format!("/nodes/{id}"), None, 200);
    assert_eq!(node["title"], "Reviewed title");
}

#[test]
fn staged_parts_reject_bad_ntriples_and_wrong_counts_before_storage() {
    use sha2::{Digest, Sha256};

    let p = Project::new();
    p.bootstrap();
    let base = "/imports/rdf-stage";
    let statement = b"<urn:s> <urn:p> <urn:o> .\n";
    let duplicate = [statement.as_slice(), statement.as_slice()].concat();
    let mut outcomes = Vec::new();
    for (source, part, declared, status) in [
        ("bad-syntax", b"<urn:s> <urn:p> .\n".as_slice(), 1u32, 400),
        ("too-few-lines", statement.as_slice(), 2, 400),
        ("too-many-lines", duplicate.as_slice(), 1, 400),
        ("duplicate-lines", duplicate.as_slice(), 2, 200),
    ] {
        let mut manifest = b"TIXRDF11".to_vec();
        manifest.extend(0u32.to_be_bytes()); // No external base.
        manifest.extend(1u32.to_be_bytes()); // One part.
        manifest.extend((part.len() as u32).to_be_bytes());
        manifest.extend(declared.to_be_bytes());
        manifest.extend(Sha256::digest(part));
        let encoded = manifest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let stage = p.check(
            1,
            "POST",
            base,
            Some(json!({"destination":"/spec/repository/","source":source,
                       "expected_version":0,"manifest":encoded})),
            200,
        );
        let upload = format!("{base}/{}", stage["id"].as_str().unwrap());
        let route = format!("{upload}/parts/0");
        let auth = p.signed(1, "POST", &route, part);
        let (actual, result) = p.send("POST", &route, part, Some(&auth));
        let expected_missing = if status == 200 { json!([]) } else { json!([0]) };
        let missing = p.check(1, "GET", &upload, None, 200)["missing"].clone();
        outcomes.push((source, actual, status, missing, expected_missing, result));
        p.check(1, "POST", &format!("{upload}/abort"), None, 200);
    }
    assert!(
        outcomes
            .iter()
            .all(|(_, actual, status, missing, expected, _)| {
                actual == status && missing == expected
            }),
        "{outcomes:?}"
    );
}

#[test]
fn staged_rediscovery_binds_the_complete_transfer_identity() {
    const STAGE: &str = "/imports/rdf-stage";
    const EMPTY_MANIFEST: &str = "54495852444631310000000000000000";
    let p = Project::new();
    p.bootstrap();
    let begin = |project: &Project, actor, body: Value, status| {
        project.check(actor, "POST", STAGE, Some(body), status)
    };
    let payload = json!({
        "destination": "/spec/c1/",
        "source": "rediscovery",
        "expected_version": 0,
        "manifest": EMPTY_MANIFEST,
    });
    let grant = |id, key, branch| {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":id, "parent_id":"root-spec", "recipient":common::pubkey(key),
                "branch":branch, "actions":["read", "write"], "delegable":false,
            })),
            201,
        );
    };
    grant("c1-owner", 2, "/spec/c1/");
    grant("c1-peer", 3, "/spec/c1/");
    grant("c1-sibling", 4, "/spec/sibling/");
    let first = begin(&p, 2, payload.clone(), 200);
    let rediscovered = begin(&p, 2, payload.clone(), 200);
    assert_eq!(rediscovered["id"], first["id"]);
    assert!(rediscovered["expires_at"].as_i64() >= first["expires_at"].as_i64());
    let peer = begin(&p, 3, payload.clone(), 200);
    assert_ne!(peer["id"], first["id"]);
    let route = format!("{STAGE}/{}", first["id"].as_str().unwrap());
    let missing = format!("{STAGE}/{}", "0".repeat(64));
    for actor in [1, 3, 4] {
        assert_eq!(
            p.check(actor, "GET", &route, None, 404),
            p.check(actor, "GET", &missing, None, 404),
        );
    }
    let other_project = Project::new();
    other_project.bootstrap();
    other_project.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"c1-owner", "parent_id":"root-spec", "recipient":common::pubkey(2),
            "branch":"/spec/c1/", "actions":["read", "write"], "delegable":false,
        })),
        201,
    );
    let other = begin(&other_project, 2, payload.clone(), 200);
    assert_ne!(other["id"], first["id"]);
    assert_eq!(
        other_project.check(2, "GET", &route, None, 404),
        other_project.check(2, "GET", &missing, None, 404),
    );

    let mut explicit = payload.clone();
    explicit["operation"] = json!("explicit-transfer");
    let named = begin(&p, 1, explicit.clone(), 200);
    assert_eq!(begin(&p, 1, explicit.clone(), 200)["id"], named["id"]);
    explicit["expected_version"] = json!(1);
    begin(&p, 1, explicit, 409);
    let named_abort = format!("{STAGE}/{}/abort", named["id"].as_str().unwrap());
    p.check(1, "POST", &named_abort, None, 200);

    let direct = begin(&p, 1, payload.clone(), 200);
    for (field, value) in [
        ("destination", json!("/spec/sibling/")),
        ("source", json!("different")),
        ("policy", json!("trust_import")),
        ("updated_at", json!("2026-12-05T01:02:03Z")),
        (
            "manifest",
            json!("54495852444631310000000575726e3a6100000000"),
        ),
    ] {
        let mut changed = payload.clone();
        changed[field] = value;
        let isolated = begin(&p, 1, changed, 200);
        assert_ne!(isolated["id"], direct["id"], "{field}");
        let abort = format!("{STAGE}/{}/abort", isolated["id"].as_str().unwrap());
        p.check(1, "POST", &abort, None, 200);
    }
    let mut proposal = payload.clone();
    proposal["mode"] = json!("proposal");
    let proposal_stage = begin(&p, 1, proposal.clone(), 200);
    assert_ne!(proposal_stage["id"], direct["id"]);
    assert_eq!(
        begin(&p, 1, proposal.clone(), 200)["id"],
        proposal_stage["id"]
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"c1-proposer", "parent_id":"root-spec", "recipient":common::pubkey(5),
            "branch":"/spec/c1/", "actions":["read", "suggest"], "delegable":false,
        })),
        201,
    );
    begin(&p, 5, payload.clone(), 403);
    assert_ne!(begin(&p, 5, proposal, 200)["id"], proposal_stage["id"]);
    let proposal_route = format!("{STAGE}/{}/commit", proposal_stage["id"].as_str().unwrap());
    p.check(1, "POST", &proposal_route, None, 409);

    p.check(1, "POST", "/grants/c1-owner/revoke", None, 200);
    assert_eq!(
        p.check(2, "GET", &route, None, 404),
        p.check(2, "GET", &missing, None, 404),
    );
    begin(&p, 2, payload.clone(), 404);
    grant("c1-owner-reissued", 2, "/spec/c1/");
    // C2 owns validation-generation invalidation after a grant is reissued.
    assert_eq!(begin(&p, 2, payload, 200)["id"], first["id"]);
}

#[test]
fn staged_quotas_reserve_project_and_principal_capacity() {
    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    let begin = |actor, index, status| {
        p.check(
            actor,
            "POST",
            STAGE,
            Some(json!({
                "destination": "/spec/quota/", "source": format!("fixture-{actor}-{index}"),
                "expected_version": 0, "manifest": "54495852444631310000000000000000",
            })),
            status,
        )
    };
    for actor in 2..=6 {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("quota-{actor}"), "parent_id":"root-spec",
                "recipient":common::pubkey(actor), "branch":"/spec/quota/",
                "actions":["read", "write"], "delegable":false,
            })),
            201,
        );
    }
    let mut first = None;
    for actor in 2..=5 {
        for index in 0..4 {
            let row = begin(actor, index, 200);
            if (actor, index) == (2, 0) {
                first = Some(row);
            }
        }
        begin(actor, 4, 429);
    }
    let first = first.unwrap();
    assert_eq!(begin(2, 0, 200)["id"], first["id"]);
    begin(6, 0, 429);
    let aborted = format!("{STAGE}/{}/abort", first["id"].as_str().unwrap());
    p.check(2, "POST", &aborted, None, 200);
    begin(6, 0, 200);
}

#[test]
fn staged_obsolete_automatic_transfers_release_owner_and_project_slots() {
    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    let destination = "/spec/obsolete/";
    let begin = |actor, index, status| {
        p.check(
            actor,
            "POST",
            STAGE,
            Some(json!({
                "destination":destination, "source":format!("obsolete-{actor}-{index}"),
                "expected_version":0, "manifest":"54495852444631310000000000000000",
            })),
            status,
        )
    };
    for actor in 2..=6 {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("obsolete-{actor}"), "parent_id":"root-spec",
                "recipient":common::pubkey(actor), "branch":destination,
                "actions":["read", "write"], "delegable":false,
            })),
            201,
        );
    }
    for actor in 2..=5 {
        for index in 0..4 {
            begin(actor, index, 200);
        }
    }
    begin(2, 4, 429);
    begin(6, 0, 429);
    for source in ["obsolete-2-0", "obsolete-3-0"] {
        p.check(
            1,
            "POST",
            "/imports",
            Some(envelope(
                "turtle",
                destination,
                source,
                "<urn:s> <urn:p> <urn:new> .",
            )),
            200,
        );
    }
    begin(6, 0, 200);
    begin(2, 4, 200);
    begin(6, 1, 429);
}

#[test]
fn staged_quotas_charge_declared_bytes_before_parts_arrive() {
    use sha2::{Digest, Sha256};

    const STAGE: &str = "/imports/rdf-stage";
    // Eight reservations fit in 256 MiB. Nine exceed that quota even though
    // the fixture sends no parts and has fewer than sixteen active uploads.
    let mut manifest = b"TIXRDF11".to_vec();
    manifest.extend(0u32.to_be_bytes());
    manifest.extend(670u32.to_be_bytes());
    let mut descriptor = Vec::new();
    descriptor.extend((48 * 1024u32).to_be_bytes());
    descriptor.extend(1u32.to_be_bytes());
    descriptor.extend(Sha256::digest(vec![0; 48 * 1024]));
    manifest.extend(descriptor.repeat(670));
    let encoded = manifest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let p = Project::new();
    p.bootstrap();
    for actor in 2..=4 {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("bytes-{actor}"), "parent_id":"root-spec",
                "recipient":common::pubkey(actor), "branch":"/spec/quota/",
                "actions":["read", "write"], "delegable":false,
            })),
            201,
        );
    }
    for index in 0..9 {
        p.check(
            2 + index / 4,
            "POST",
            STAGE,
            Some(json!({
                "destination":"/spec/quota/", "source":format!("bytes-{index}"),
                "expected_version":0, "manifest":encoded,
            })),
            if index < 8 { 200 } else { 429 },
        );
    }
}

#[test]
fn staged_numbered_parts_preserve_exact_signed_bytes() {
    use sha2::{Digest, Sha256};

    const STAGE: &str = "/imports/rdf-stage";
    const LIMIT: usize = 48 * 1024;
    let p = Project::new();
    p.bootstrap();
    let prefix = b"<urn:s> <urn:p> \"";
    let suffix = b"\" .\n";
    let literal_bytes = LIMIT - prefix.len() - suffix.len();
    // Each byte of U+0800 needs three decimal digits in the Worker and
    // signing broker JSON arrays. Fill the last bytes without splitting it.
    let mut part = prefix.to_vec();
    part.extend("\u{0800}".repeat(literal_bytes / 3).as_bytes());
    part.extend(b"x".repeat(literal_bytes % 3));
    part.extend(suffix);
    assert_eq!(part.len(), LIMIT);

    let mut manifest = b"TIXRDF11".to_vec();
    manifest.extend(0u32.to_be_bytes());
    manifest.extend(1u32.to_be_bytes());
    manifest.extend((part.len() as u32).to_be_bytes());
    manifest.extend(1u32.to_be_bytes());
    manifest.extend(Sha256::digest(&part));
    let encoded = manifest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let opened = p.check(1, "POST", STAGE, Some(json!({
        "destination":"/spec/boundary/", "source":"raw", "expected_version":0, "manifest":encoded,
    })), 200);
    let stage = format!("{STAGE}/{}", opened["id"].as_str().unwrap());
    let route = format!("{stage}/parts/0");
    let part_status = |route: &str, bytes: &[u8]| {
        let auth = p.signed(1, "POST", route, bytes);
        p.send("POST", route, bytes, Some(&auth)).0
    };
    assert_eq!(part_status(&format!("{stage}/parts/00"), &part), 400);
    assert_eq!(part_status(&format!("{stage}/parts/1"), &part), 400);
    let mut changed = part.clone();
    changed[5] = b'i';
    assert_eq!(part_status(&route, &changed), 409);
    let sig_for_original = p.signed(1, "POST", &route, &part);
    assert_eq!(
        p.send("POST", &route, &changed, Some(&sig_for_original)).0,
        401
    );
    assert_eq!(p.check(1, "GET", &stage, None, 200)["missing"], json!([0]));
    let first = p.send("POST", &route, &part, Some(&sig_for_original));
    assert_eq!(first.0, 200);
    let (status, replay) = p.send("POST", &route, &part, Some(&sig_for_original));
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&replay).unwrap()["missing"],
        json!([])
    );
    let mut over = part.clone();
    over.push(b'\n');
    assert_eq!(part_status(&route, &over), 413);
    assert_eq!(part_status(&route, &part), 200);
    validate_staged_rdf(&p, &stage, 200);
    let committed = p.check(1, "POST", &format!("{stage}/commit"), None, 200);
    assert_eq!(committed["version"], 1);
    let exported = p.check(
        1,
        "POST",
        &format!("{STAGE}/read"),
        Some(json!({
            "destination":"/spec/boundary/", "source":"raw", "version":1, "part":0,
        })),
        200,
    );
    assert_eq!(exported["turtle"].as_str().unwrap().as_bytes(), part);
}

#[test]
fn staged_advance_is_scoped_and_leaves_publication_invisible() {
    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    let binding = json!({"destination":"/spec/advance/", "source":"progress"});
    let mut begin = binding.clone();
    begin["expected_version"] = json!(0);
    begin["manifest"] = json!("54495852444631310000000000000000");
    let opened = p.check(1, "POST", STAGE, Some(begin), 200);
    let path = format!("{STAGE}/{}/advance", opened["id"].as_str().unwrap());
    let unknown = format!("{STAGE}/{}/advance", "f".repeat(64));
    assert_eq!(
        p.check(2, "POST", &path, None, 404),
        p.check(2, "POST", &unknown, None, 404),
    );
    let stage = format!("{STAGE}/{}", opened["id"].as_str().unwrap());
    let advanced = validate_staged_rdf(&p, &stage, 200);
    assert_eq!(advanced["id"], opened["id"]);
    assert_eq!(advanced["state"], "staged");
    assert_eq!(advanced["validated"], true);
    assert_eq!(advanced["missing"], json!([]));
    assert_eq!(
        p.check(1, "POST", &format!("{STAGE}/version"), Some(binding), 200)["version"],
        0
    );
}

#[test]
fn staged_part_ingress_limit_is_route_specific() {
    let project = Project::new();
    project.bootstrap();
    let upload = format!("/imports/rdf-stage/{}/parts/0", "0".repeat(64));
    let request = |route: &str, body: &[u8]| {
        let auth = project.signed(1, "POST", route, body);
        project.send("POST", route, body, Some(&auth)).0
    };
    assert_eq!(request(&upload, &vec![b'x'; 48 * 1024]), 404);
    assert_eq!(request(&upload, &vec![b'x'; 48 * 1024 + 1]), 413);

    let mut begin = json!({
        "destination": "/spec/c1/",
        "source": "begin-limit",
        "expected_version": 0,
        "manifest": "54495852444631310000000000000000",
    })
    .to_string()
    .into_bytes();
    begin.resize(64 * 1024, b' ');
    assert_eq!(request("/imports/rdf-stage", &begin), 200);
    begin.push(b' ');
    assert_eq!(request("/imports/rdf-stage", &begin), 413);
}

fn transfer_manifest(base: &str, count: u32, part_bytes: u32, statements: u32) -> String {
    use std::fmt::Write;

    let mut encoded = String::with_capacity(32 + 2 * base.len() + 80 * count as usize);
    for byte in b"TIXRDF11"
        .iter()
        .copied()
        .chain((base.len() as u32).to_be_bytes())
        .chain(base.bytes())
        .chain(count.to_be_bytes())
    {
        write!(encoded, "{byte:02x}").unwrap();
    }
    let descriptor = format!("{part_bytes:08x}{statements:08x}{}", "00".repeat(32));
    encoded.push_str(&descriptor.repeat(count as usize));
    encoded
}

#[test]
fn staged_capabilities_describe_legacy_and_wire_limits() {
    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    let caps = p.check(1, "GET", STAGE, None, 200);
    assert_eq!(caps["protocol"], "rdf-stage-v1");
    assert_eq!(caps["publication"]["validation"], "generation-v1");
    assert_eq!(caps["max_parts"], 128);
    assert_eq!(caps["max_bytes"], 5_242_880);
    assert_eq!(caps["max_statements"], 20_480);
    assert_eq!(caps["max_part_bytes"], 48 * 1024);
    assert_eq!(
        caps["transfer_reservation"],
        json!({
            "max_reserved_bytes_per_transfer": 64 * 1024 * 1024,
            "max_reserved_bytes_per_project": 256 * 1024 * 1024,
            "max_open_per_principal": 4,
            "max_open_per_project": 16,
        })
    );
    assert_eq!(
        caps["manifest_wire"],
        json!({
            "encoding": "lowercase_hex",
            "max_begin_body_bytes": 65536,
            "fixed_decoded_bytes": 16,
            "decoded_bytes_per_part": 40,
            "max_base_bytes": 4096,
            "max_statements_per_part": 256,
            "max_parts_upper_bound": 817,
            "max_data_bytes_upper_bound": 40_157_184,
        })
    );
    assert_eq!(
        caps["single_request_publication"],
        json!({
            "max_parts": caps["max_parts"],
            "max_bytes": caps["max_bytes"],
            "max_statements": caps["max_statements"],
            "max_local_spec_links": 2048,
        })
    );

    let wire = &caps["manifest_wire"];
    let limit = |key: &str| wire[key].as_u64().unwrap() as u32;
    let part_bytes = caps["max_part_bytes"].as_u64().unwrap() as u32;
    let statements = limit("max_statements_per_part");
    let begin = |base: &str, count, bytes, statements| {
        json!({
            "destination": "/spec/",
            "source": "a",
            "expected_version": 0,
            "manifest": transfer_manifest(base, count, bytes, statements),
        })
    };
    let parts_for_base = |base: &str| {
        let envelope = begin(base, 0, part_bytes, statements);
        assert_eq!(
            envelope["manifest"].as_str().unwrap().len(),
            2 * (limit("fixed_decoded_bytes") as usize + base.len())
        );
        (limit("max_begin_body_bytes") - envelope.to_string().len() as u32)
            / (2 * limit("decoded_bytes_per_part"))
    };
    let max_parts = parts_for_base("");
    assert_eq!(max_parts, limit("max_parts_upper_bound"));
    assert_eq!(max_parts * part_bytes, limit("max_data_bytes_upper_bound"));
    let base = format!("urn:{}", "x".repeat(limit("max_base_bytes") as usize - 4));
    assert_eq!(parts_for_base(&base), 715);
    for base in ["", &base] {
        let parts = parts_for_base(base);
        let body = begin(base, parts, part_bytes, statements);
        assert_eq!(
            body["manifest"].as_str().unwrap().len(),
            2 * (limit("fixed_decoded_bytes") as usize
                + base.len()
                + parts as usize * limit("decoded_bytes_per_part") as usize)
        );
        let opened = p.check(1, "POST", STAGE, Some(body), 200);
        assert_eq!(opened["missing"].as_array().unwrap().len(), parts as usize);
        p.check(
            1,
            "POST",
            STAGE,
            Some(begin(base, parts + 1, part_bytes, statements)),
            413,
        );
        let path = format!("{STAGE}/{}", opened["id"].as_str().unwrap());
        p.check(1, "POST", &format!("{path}/commit"), None, 413);
        p.check(1, "POST", &format!("{path}/abort"), None, 200);
    }
    for body in [
        begin(&(base + "x"), 0, part_bytes, statements),
        begin("", 1, part_bytes + 1, statements),
        begin("", 1, part_bytes, statements + 1),
    ] {
        p.check(1, "POST", STAGE, Some(body), 400);
    }

    // A commit at each preflight ceiling reaches the validation requirement.
    // Increasing just that dimension must return the publication limit error.
    let publication = &caps["single_request_publication"];
    let max_parts = publication["max_parts"].as_u64().unwrap() as u32;
    let max_bytes = publication["max_bytes"].as_u64().unwrap() as u32;
    let max_statements = publication["max_statements"].as_u64().unwrap() as u32;
    for (parts, bytes, statements, extra_bytes, extra_statements, status) in [
        (max_parts, 24, 1, 0, 0, 409),
        (max_parts + 1, 24, 1, 0, 0, 413),
        (max_parts, max_bytes / max_parts, 1, 0, 0, 409),
        (max_parts, max_bytes / max_parts, 1, 1, 0, 413),
        (max_parts, 4096, max_statements / max_parts, 0, 0, 409),
        (max_parts, 4096, max_statements / max_parts, 0, 1, 413),
    ] {
        let mut request = begin("", parts, bytes, statements);
        let mut manifest = request["manifest"].as_str().unwrap().to_owned();
        let last = manifest.len() - 80;
        manifest.replace_range(
            last..last + 16,
            &format!(
                "{:08x}{:08x}",
                bytes + extra_bytes,
                statements + extra_statements
            ),
        );
        request["manifest"] = json!(manifest);
        let opened = p.check(1, "POST", STAGE, Some(request), 200);
        let path = format!("{STAGE}/{}", opened["id"].as_str().unwrap());
        let error = p.check(1, "POST", &format!("{path}/commit"), None, status);
        let expected = if status == 413 {
            "RDF publication exceeds staged limits"
        } else {
            "RDF validation required; advance the upload with a current tix CLI"
        };
        assert!(error.to_string().contains(expected), "{error}");
        p.check(1, "POST", &format!("{path}/abort"), None, 200);
    }
}

#[test]
fn staged_publication_enforces_the_advertised_local_link_limit() {
    use sha2::{Digest, Sha256};

    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    let caps = p.check(1, "GET", STAGE, None, 200);
    let links = caps["single_request_publication"]["max_local_spec_links"]
        .as_u64()
        .unwrap() as u32;
    let per_part = caps["manifest_wire"]["max_statements_per_part"]
        .as_u64()
        .unwrap() as u32;
    let project = p.0.rsplit('/').next().unwrap();
    // Use distinct edges between 46 readable nodes to stay below the
    // separate limit on the number of local node references.
    const NODE_COUNT: u32 = 46;
    for index in 0..NODE_COUNT {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":format!("item-{index}"),
                "path":format!("/spec/links/item-{index}/"),
                "title":"Link fixture",
            })),
            201,
        );
    }
    for (count, status) in [(links, 200), (links + 1, 413)] {
        let part_count = count.div_ceil(per_part);
        let mut manifest = transfer_manifest("", part_count, 1, 1);
        let parts = (0..part_count)
            .map(|part| {
                let start = part * per_part;
                let end = count.min(start + per_part);
                let mut data = String::new();
                for index in start..end {
                    use std::fmt::Write;
                    writeln!(
                        data,
                        "<urn:tixology:node:{project}:item-{}> <urn:tixology:relation:references> <urn:tixology:node:{project}:item-{}> .",
                        index / NODE_COUNT,
                        index % NODE_COUNT,
                    )
                    .unwrap();
                }
                assert!(data.len() <= caps["max_part_bytes"].as_u64().unwrap() as usize);
                let digest = Sha256::digest(data.as_bytes());
                let descriptor = 32 + part as usize * 80;
                manifest.replace_range(
                    descriptor..descriptor + 80,
                    &format!("{:08x}{:08x}{digest:x}", data.len(), end - start),
                );
                data
            })
            .collect::<Vec<_>>();
        let binding = json!({"destination":"/spec/", "source":format!("links-{count}")});
        let mut begin = binding.clone();
        begin["expected_version"] = json!(0);
        begin["manifest"] = json!(manifest);
        let opened = p.check(1, "POST", STAGE, Some(begin), 200);
        let path = format!("{STAGE}/{}", opened["id"].as_str().unwrap());
        for (part, data) in parts.iter().enumerate() {
            let route = format!("{path}/parts/{part}");
            let body = data.as_bytes();
            let auth = p.signed(1, "POST", &route, body);
            let (actual, result) = p.send("POST", &route, body, Some(&auth));
            assert_eq!(actual, 200, "{result}");
        }
        let result = validate_staged_rdf(&p, &path, status);
        if status == 413 {
            assert!(
                result
                    .to_string()
                    .contains("too many local specification links")
            );
            assert_eq!(
                p.check(1, "POST", &format!("{STAGE}/version"), Some(binding), 200)["version"],
                0
            );
        } else {
            assert_eq!(
                p.check(1, "POST", &format!("{path}/commit"), None, 200)["version"],
                1
            );
        }
    }
}

#[test]
fn staged_quota_includes_metadata_at_the_declared_data_boundary() {
    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"quota-partner", "parent_id":"root-spec",
            "recipient":common::pubkey(2), "branch":"/spec/quota/",
            "actions":["read", "write"], "delegable":false,
        })),
        201,
    );
    // Eight 32 MiB declarations would fill the project budget if the
    // stored manifest, binding and per-part metadata were free.
    let mut manifest = transfer_manifest("", 683, 49152, 1);
    let last = manifest.len() - 80;
    manifest.replace_range(last..last + 8, "00008000");
    assert_eq!(682 * 49152 + 32768, 32 * 1024 * 1024);
    for index in 0..8 {
        p.check(
            1 + index / 4,
            "POST",
            STAGE,
            Some(json!({
                "destination":"/spec/quota/", "source":format!("meta-{index}"),
                "expected_version":0, "manifest":manifest,
            })),
            if index < 7 { 200 } else { 429 },
        );
    }
}

#[test]
fn staged_source_version_change_blocks_part_upload_and_advance() {
    const STAGE: &str = "/imports/rdf-stage";
    let p = Project::new();
    p.bootstrap();
    let destination = "/spec/stale/";
    let source = "version";
    let part = b"<urn:s> <urn:p> <urn:o> .\n";
    let mut manifest = transfer_manifest("", 1, part.len() as u32, 1);
    let digest = manifest.len() - 64;
    manifest.replace_range(
        digest..,
        &format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(part)),
    );
    // Explicit transfers stay available for this check while automatic
    // transfers can be collected by the host's timer or alarm.
    let begin = json!({
        "destination":destination, "source":source, "expected_version":0,
        "manifest":manifest, "operation":"check-stale-fences",
    });
    let opened = p.check(1, "POST", STAGE, Some(begin), 200);
    let path = format!("{STAGE}/{}", opened["id"].as_str().unwrap());
    p.check(
        1,
        "POST",
        "/imports",
        Some(envelope(
            "turtle",
            destination,
            source,
            "<urn:s> <urn:p> <urn:new> .",
        )),
        200,
    );

    let post = |actor, suffix: &str, body: &[u8]| {
        let route = format!("{path}/{suffix}");
        p.send(
            "POST",
            &route,
            body,
            Some(&p.signed(actor, "POST", &route, body)),
        )
    };
    let outcomes = [
        post(1, "parts/0", part),
        post(1, "advance", b""),
        post(1, "commit", b""),
    ];
    assert!(
        outcomes
            .iter()
            .all(|(status, body)| *status == 409 && body.contains("RDF source version changed")),
        "{outcomes:?}"
    );
    assert_eq!(post(2, "parts/0", part).0, 404);
    assert_eq!(post(2, "advance", b"").0, 404);
    assert_eq!(p.check(1, "GET", &path, None, 200), opened);
    p.check(1, "POST", &format!("{path}/abort"), None, 200);
}

#[test]
fn history_sources_reject_change_under_every_policy() {
    let p = Project::new();
    p.bootstrap();
    let destination = "/history/policy/";
    let original = "<urn:s> <urn:p> _:old .\n_:old <urn:q> \"same\" .";
    let body = envelope("turtle", destination, "append-only", original);
    let mut create = body.clone();
    create["updated_at"] = json!("2026-01-01T00:00:00Z");
    assert_eq!(
        p.check(1, "POST", "/imports", Some(create), 200)["created"],
        1
    );

    let export = || {
        p.check(
            1,
            "POST",
            "/exports/turtle",
            Some(json!({"destination":destination, "source":"append-only", "mode":"import"})),
            200,
        )
    };
    let stored = export();
    for policy in [
        "conflict_on_change",
        "trust_import",
        "trust_tixology",
        "last_updated",
    ] {
        let mut replay = body.clone();
        replay["policy"] = json!(policy);
        replay["content"] = json!("_:new <urn:q> \"same\" .\n<urn:s> <urn:p> _:new .");
        assert_eq!(
            p.check(1, "POST", "/imports", Some(replay), 200)["skipped"],
            1
        );
        for timestamp in [
            None,
            Some("2025-01-01T00:00:00Z"),
            Some("2027-01-01T00:00:00Z"),
        ] {
            let mut updated = body.clone();
            updated["policy"] = json!(policy);
            updated["content"] = json!("<urn:s> <urn:p> \"changed\" .");
            if let Some(timestamp) = timestamp {
                updated["updated_at"] = json!(timestamp);
            }
            let error = p.check(1, "POST", "/imports", Some(updated), 409);
            assert_eq!(
                error["conflicts"][0]["reason"],
                "history graphs are immutable"
            );
        }
        assert_eq!(export(), stored);
    }
    let new_source = envelope(
        "turtle",
        destination,
        "next-record",
        "<urn:s> <urn:p> \"changed\" .",
    );
    assert_eq!(
        p.check(1, "POST", "/imports", Some(new_source), 200)["created"],
        1
    );
}

#[test]
fn external_references_round_trip_from_sources_and_cannot_be_attached_to_native_records() {
    use sha2::{Digest, Sha256};
    use std::{io::ErrorKind, net::TcpListener};

    let sink = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    sink.set_nonblocking(true).unwrap();
    let target = format!("http://{}/source", sink.local_addr().unwrap());
    let p = Project::new();
    p.bootstrap();
    let destination = "/spec/evidence/";
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"native", "path":"/spec/evidence/native/", "title":"Native ADR"})),
        201,
    );
    let author_owned = r#"
        @prefix ref: <urn:tixology:external-reference:> .
        <urn:document> ref:externalReference [
            ref:relation "cites" ;
            ref:target <https://example.invalid/source> ;
            ref:label "Passage" ;
            ref:versionUri <https://example.invalid/v1> ;
            ref:selector [ ref:type "lines" ; ref:rangeConvention "one-based-inclusive" ;
                           ref:sourceVersion <https://example.invalid/v1> ; ref:value "17-22" ] ;
            ref:digest [ ref:algorithm "sha-256" ; ref:covers "selectedPassage" ; ref:value "abcdef" ]
        ] .
    "#
    .replace("https://example.invalid/source", &target);
    let source = "bibliography";
    let publish = |content, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(envelope("turtle", destination, source, content)),
            status,
        )
    };
    publish(&author_owned, 200);
    let project = p.0.rsplit('/').next().unwrap();
    let attempted_change = author_owned.replace(
        "<urn:document>",
        &format!("<urn:tixology:node:{project}:native>"),
    );
    publish(&attempted_change, 403);

    let part = format!(
        "<urn:tixology:node:{project}:native> <urn:tixology:external-reference:externalReference> _:b0 .\n"
    );
    let mut manifest = b"TIXRDF11".to_vec();
    manifest.extend(0u32.to_be_bytes());
    manifest.extend(1u32.to_be_bytes());
    manifest.extend((part.len() as u32).to_be_bytes());
    manifest.extend(1u32.to_be_bytes());
    manifest.extend(Sha256::digest(part.as_bytes()));
    let manifest = manifest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let route = "/imports/rdf-stage";
    let stage = p.check(
        1,
        "POST",
        route,
        Some(json!({
            "destination": destination, "source": "attempt", "expected_version": 0,
            "manifest": manifest
        })),
        200,
    );
    let stage = format!("{route}/{}", stage["id"].as_str().unwrap());
    let upload = format!("{stage}/parts/0");
    let header = p.signed(1, "POST", &upload, part.as_bytes());
    let (status, output) = p.send("POST", &upload, part.as_bytes(), Some(&header));
    assert_eq!(status, 200, "{output}");
    validate_staged_rdf(&p, &stage, 403);

    let route = "/exports/turtle";
    let body = json!({"mode":"import", "destination":destination, "source":source}).to_string();
    let header = p.signed(1, "POST", route, body.as_bytes());
    let (status, output) = p.send("POST", route, body.as_bytes(), Some(&header));
    assert_eq!(status, 200, "{output}");
    assert_graph_eq(
        parse(author_owned.as_bytes())
            .unwrap()
            .into_iter()
            .collect(),
        parse(output.as_bytes()).unwrap().into_iter().collect(),
        "source-owned reference",
    );
    assert_eq!(sink.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[test]
fn typed_ticket_fields_round_trip_from_import_through_claimed_revision() {
    let p = Project::new();
    p.bootstrap();
    let mut source = issue("roundtrip", "Imported", "2026-01-01T00:00:00Z");
    let fields = json!({
        "ticket_schema_version":1, "issue_type":"feature", "acceptance_criteria":"Save a record",
        "reproduction":["Open the editor"], "expected_behavior":"Saved", "actual_behavior":null,
        "design":{"legacy":true}, "required_skills":["sqlite"], "files":["src/lib.rs"],
        "external_ref":"legacy#1", "discovery":["One observation"],
        "defer_until":"2026-06-12T04:30:00-04:00", "due_date":"2026-06-30",
        "duplicate_of":7, "supersedes":"old-record", "resolution":"pending",
        "vendor":{"extra":[true,17]}
    });
    source
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    p.check(
        1,
        "POST",
        "/imports",
        Some(task_batch(source, None, false)),
        200,
    );
    let id = imported_id(&p, "/task/import/", "board", "roundtrip");
    let path = format!("/nodes/{id}");
    let initial = p.check(1, "GET", &path, None, 200)["document"].clone();
    for (key, value) in fields.as_object().unwrap() {
        assert_eq!(initial.get(key), Some(value), "{key}");
    }
    assert!(initial.get("superseded_by").is_none());
    let route = "/exports/turtle";
    let body = json!({"mode":"forest","history_limit":0}).to_string();
    let header = p.signed(1, "POST", route, body.as_bytes());
    let (status, exported) = p.send("POST", route, body.as_bytes(), Some(&header));
    assert_eq!(status, 200, "{exported}");
    let graph = parse(exported.as_bytes()).unwrap();
    assert!(graph.iter().any(|triple| {
        triple.predicate.as_str() == "urn:tixology:vocab:document"
            && matches!(&triple.object, oxrdf::Term::Literal(value)
                if serde_json::from_str::<Value>(value.value()).ok().as_ref() == Some(&initial))
    }));

    let lease = p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(lease["task"]["document"], initial);
    let updated = p.check(
        1,
        "PATCH",
        &path,
        Some(json!({"revision":lease["revision"],"lease_token":lease["token"],"title":"Retitled"})),
        200,
    );
    assert_eq!(updated["document"], initial);
    for revision in [&lease["revision"], &updated["revision"]] {
        let record = p.check(
            1,
            "GET",
            &format!("/tasks/{id}/revision/{revision}"),
            None,
            200,
        );
        assert_eq!(record["task"]["document"], initial);
    }
}
