use super::*;
use sha2::Digest;
use tixology::rdf::packing::pack_v1;

const BASE: &str = "/imports/rdf-stage";
const DEST: &str = "/spec/repository/";

fn packed(content: &str) -> (String, Vec<Vec<u8>>) {
    let mut parts = Vec::new();
    let manifest = pack_v1(content, None, |part| {
        parts.push(part.to_vec());
        Ok(())
    })
    .unwrap();
    (
        manifest
            .encode()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        parts,
    )
}

fn raw(host: &mut Host, principal: &str, route: &str, body: Vec<u8>, expected: u16) -> Value {
    raw_expires(host, principal, route, body, expected, None)
}

fn raw_expires(
    host: &mut Host,
    principal: &str,
    route: &str,
    body: Vec<u8>,
    expected: u16,
    expiry: Option<i64>,
) -> Value {
    let reply = raw_reply(host, principal, route, body, expiry);
    assert_eq!(reply.status, expected, "{:?}", reply.body);
    reply.body
}

fn raw_reply(
    host: &mut Host,
    principal: &str,
    route: &str,
    body: Vec<u8>,
    expiry: Option<i64>,
) -> Reply {
    let req = Request {
        method: "POST".into(),
        route: route.into(),
        body,
        principal: principal.into(),
        operator: host.operator.clone(),
        event_id: format!("{:064x}", host.event),
        valid_until: host.now + 60,
        now: host.now,
    };
    host.event += 1;
    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    let reply = if expiry.is_some() {
        tixology_domain::dispatch_authenticated_project(
            &db,
            &req,
            "alpha",
            req.now * 1_000_000,
            None,
            None,
            "jwt_dpop",
            expiry,
        )
    } else {
        tixology_domain::dispatch_federated_project(
            &db,
            &req,
            "alpha",
            req.now * 1_000_000,
            None,
            None,
        )
    };
    match reply {
        Ok(reply) => {
            tx.commit().unwrap();
            reply
        }
        Err(error) => {
            tx.rollback().unwrap();
            Reply {
                status: error.status,
                body: error.body,
            }
        }
    }
}

fn validate(host: &mut Host, principal: &str, route: &str) -> usize {
    let advance = format!("{route}/advance");
    for advances in 1..=1024 {
        let progress = host.invoke(principal, "POST", &advance, Value::Null, 200);
        assert_eq!(progress["missing"], json!([]));
        if progress["validated"].as_bool().expect("validation state") {
            return advances;
        }
    }
    panic!("validation did not finish for {route}");
}

fn validation_failure(host: &mut Host, route: &str, expected: u16) {
    // A fresh attempt initializes the persisted cursor before it reads any part.
    let advance = format!("{route}/advance");
    assert_eq!(
        host.invoke(ROOT, "POST", &advance, Value::Null, 200)["validated"],
        false
    );
    host.invoke(ROOT, "POST", &advance, Value::Null, expected);
}

#[test]
fn staged_rdf_atomic_publish_recovers_and_scopes_immutable_read() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("stage-reader", "root-spec", CHILD, DEST, &["read"]),
        201,
    );
    let (manifest, parts) = packed(
        &(0..300)
            .map(|i| format!("<urn:s:{i}> <urn:p> _:b .\n"))
            .collect::<String>(),
    );
    assert_eq!(parts.len(), 2);
    let start =
        json!({"destination":DEST,"source":"staged","expected_version":0,"manifest":manifest});
    let stage = host.invoke(ROOT, "POST", BASE, start.clone(), 200);
    assert_eq!(stage["missing"], json!([0, 1]));
    let route = format!("{BASE}/{}", stage["id"].as_str().unwrap());
    host.invoke(CHILD, "GET", &route, Value::Null, 404);
    let version = format!("{BASE}/version");
    let selector = json!({"destination":DEST,"source":"staged"});
    assert_eq!(
        host.invoke(ROOT, "POST", &version, selector.clone(), 200)["version"],
        0
    );
    raw(
        &mut host,
        ROOT,
        &format!("{route}/parts/1"),
        b"invalid".to_vec(),
        409,
    );
    raw(
        &mut host,
        ROOT,
        &format!("{route}/parts/1"),
        parts[1].clone(),
        200,
    );
    host.invoke(ROOT, "POST", &format!("{route}/commit"), Value::Null, 409);
    assert_eq!(
        host.invoke(ROOT, "POST", &version, selector, 200)["version"],
        0
    );
    raw(
        &mut host,
        ROOT,
        &format!("{route}/parts/0"),
        parts[0].clone(),
        200,
    );
    raw(
        &mut host,
        ROOT,
        &format!("{route}/parts/0"),
        parts[0].clone(),
        200,
    );
    validate(&mut host, ROOT, &route);
    let commit = format!("{route}/commit");
    let event = host.event;
    let committed = host.invoke(ROOT, "POST", &commit, Value::Null, 200);
    assert_eq!(committed["version"], 1);
    assert_eq!(committed["result"]["created"], 1);

    // Lose the first response and retry the exact signed event, then retry with a fresh signature.
    host.event = event;
    assert_eq!(
        host.invoke(ROOT, "POST", &commit, Value::Null, 200),
        committed
    );
    assert_eq!(
        host.invoke(ROOT, "POST", &commit, Value::Null, 200),
        committed
    );
    let publications = host
        .conn
        .prepare("SELECT event_id FROM rdf_publications WHERE destination=?1 AND source=?2")
        .unwrap()
        .query_map([DEST, "staged"], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(publications, [format!("{event:064x}")]);

    let mut replay = start;
    replay["expected_version"] = json!(1);
    assert_eq!(host.invoke(ROOT, "POST", BASE, replay, 200), committed);
    let read = format!("{BASE}/read");
    let chunk = host.invoke(
        CHILD,
        "POST",
        &read,
        json!({"destination":DEST,"source":"staged","version":1,"part":1}),
        200,
    );
    assert!(chunk["turtle"].as_str().unwrap().contains("_:b0"));
    assert_eq!(chunk["next_part"], Value::Null);
    host.invoke(
        GRANDCHILD,
        "POST",
        &read,
        json!({"destination":DEST,"source":"staged","version":1,"part":0}),
        404,
    );
}

fn upload(host: &mut Host, principal: &str, start: Value, parts: Vec<Vec<u8>>) -> String {
    let stage = host.invoke(principal, "POST", BASE, start, 200);
    let route = format!("{BASE}/{}", stage["id"].as_str().unwrap());
    for (index, part) in parts.into_iter().enumerate() {
        raw(
            host,
            principal,
            &format!("{route}/parts/{index}"),
            part,
            200,
        );
    }
    route
}

#[test]
fn staged_rdf_progress_survives_a_request_replay_window() {
    let mut host = Host::new();
    host.bootstrap();
    let source = "slow-validation";
    let statements: Vec<_> = (0..4096)
        .map(|i| format!("<urn:s:{i}> <urn:p> <urn:o> .\n"))
        .collect();
    let (manifest, parts) = packed(&statements.concat());
    let start =
        json!({"destination":DEST,"source":source,"expected_version":0,"manifest":manifest});
    let route = upload(&mut host, ROOT, start, parts);
    validate(&mut host, ROOT, &route);
    raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);

    let (manifest, parts) = packed(&statements.into_iter().rev().collect::<String>());
    let start =
        json!({"destination":DEST,"source":source,"expected_version":1,"manifest":manifest});
    let route = upload(&mut host, ROOT, start, parts);
    for elapsed in 1..=512 {
        host.now += 1;
        let response = raw(&mut host, ROOT, &format!("{route}/advance"), vec![], 200);
        if response["validated"] == true {
            assert!(elapsed > 60);
            let receipt = raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);
            assert_eq!(receipt["version"], 1);
            assert_eq!(receipt["result"]["skipped"], 1);
            return;
        }
    }
    panic!("fresh authentication did not preserve validation progress across replay windows");
}

#[test]
fn staged_rdf_expired_credential_cannot_reuse_a_validation_receipt() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed("<urn:s> <urn:p> <urn:o> .\n");
    let route = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"expires","expected_version":0,"manifest":manifest}),
        parts,
    );
    let advance = format!("{route}/advance");
    let commit = format!("{route}/commit");
    for _ in 0..4 {
        if raw_expires(&mut host, ROOT, &advance, vec![], 200, Some(15))["validated"] == true {
            break;
        }
    }
    let deadline: i64 = host
        .conn
        .query_row(
            "SELECT json_extract(progress,'$.deadline') FROM rdf_stage_validation",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(deadline, 15);
    host.now = 15;
    raw_expires(&mut host, ROOT, &commit, vec![], 401, Some(15));
    raw_expires(&mut host, ROOT, &commit, vec![], 409, Some(35));
    for _ in 0..4 {
        if raw_expires(&mut host, ROOT, &advance, vec![], 200, Some(35))["validated"] == true {
            break;
        }
    }
    let receipt = raw_expires(&mut host, ROOT, &commit, vec![], 200, Some(35));
    assert_eq!(receipt["version"], 1);
}

#[test]
fn staged_rdf_equivalent_blank_components_can_span_validation_slices() {
    let mut host = Host::new();
    host.bootstrap();
    let source = "blank-multiset";
    let graph: Vec<_> = (0..130)
        .map(|i| format!("_:b{i} <urn:p> \"{}-{}\" .\n", i % 5, "x".repeat(230)))
        .collect();
    assert!(2 * graph.iter().map(String::len).sum::<usize>() > 48 * 1024);
    let (manifest, parts) = packed(&graph.concat());
    let start =
        json!({"destination":DEST,"source":source,"expected_version":0,"manifest":manifest});
    let route = upload(&mut host, ROOT, start, parts);
    validate(&mut host, ROOT, &route);
    raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);

    let (manifest, parts) = packed(&graph.into_iter().rev().collect::<String>());
    let start =
        json!({"destination":DEST,"source":source,"expected_version":1,"manifest":manifest});
    let route = upload(&mut host, ROOT, start, parts);
    validate(&mut host, ROOT, &route);
    let receipt = raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);
    assert_eq!(receipt["version"], 1);
    assert_eq!(receipt["result"]["skipped"], 1);
    let publications: i64 = host
        .conn
        .query_row(
            "SELECT count(*) FROM rdf_publications WHERE source=?1",
            [source],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(publications, 1);
}

fn rdf_list(items: usize, last: &str) -> Vec<String> {
    let mut graph = vec!["<urn:list> <urn:items> _:item0 .\n".to_owned()];
    for item in 0..items {
        let is_last = item + 1 == items;
        let value = if is_last { last } else { "item" };
        graph.push(format!(
            "_:item{item} <http://www.w3.org/1999/02/22-rdf-syntax-ns#first> \"{value}\" .\n"
        ));
        let rest = if is_last {
            "<http://www.w3.org/1999/02/22-rdf-syntax-ns#nil>".to_owned()
        } else {
            format!("_:item{}", item + 1)
        };
        graph.push(format!(
            "_:item{item} <http://www.w3.org/1999/02/22-rdf-syntax-ns#rest> {rest} .\n"
        ));
    }
    assert_eq!(graph.len(), 2 * items + 1);
    graph
}

fn publish_revisions(previous: String, next: String, policy: &str) -> Value {
    let mut host = Host::new();
    host.bootstrap();
    let upload_graph = |host: &mut Host, graph: String, version| {
        let (manifest, parts) = packed(&graph);
        let route = upload(
            host,
            ROOT,
            json!({
                "destination":DEST,"source":"large-list","expected_version":version,
                "manifest":manifest,"policy":policy,
            }),
            parts,
        );
        validate(host, ROOT, &route);
        raw(host, ROOT, &format!("{route}/commit"), vec![], 200)
    };
    assert_eq!(upload_graph(&mut host, previous, 0)["version"], 1);
    upload_graph(&mut host, next, 1)
}

#[test]
fn staged_rdf_large_list_accepts_a_changed_literal() {
    let receipt = publish_revisions(
        rdf_list(150, "old").concat(),
        rdf_list(150, "new").concat(),
        "trust_import",
    );
    assert_eq!(receipt["version"], 2);
}

#[test]
fn staged_rdf_large_list_matches_after_reordering() {
    let graph = rdf_list(150, "same");
    let receipt = publish_revisions(
        graph.concat(),
        graph.into_iter().rev().collect(),
        "conflict_on_change",
    );
    assert_eq!(receipt["version"], 1);
    assert_eq!(receipt["result"]["skipped"], 1);
}

#[test]
fn staged_rdf_reordered_list_matches_at_the_blank_node_limit() {
    let mut graph = rdf_list(256, "same");
    // Give every item a unique literal so this fixture checks the node limit.
    for item in 0..255 {
        graph[2 * item + 1] = graph[2 * item + 1].replace("\"item\"", &format!("\"item-{item}\""));
    }
    let receipt = publish_revisions(
        graph.concat(),
        graph.into_iter().rev().collect(),
        "conflict_on_change",
    );
    assert_eq!(receipt["version"], 1);
    assert_eq!(receipt["result"]["skipped"], 1);
}

#[test]
fn staged_rdf_large_list_with_disjoint_blank_totals_can_change() {
    let previous = rdf_list(150, "same").concat();
    let next = previous.clone() + "_:extra <urn:p> \"extra\" .\n";
    let receipt = publish_revisions(previous, next, "trust_import");
    assert_eq!(receipt["version"], 2);
}

#[test]
fn staged_rdf_relabelled_129_statement_component_is_equivalent() {
    let mut graph = vec!["_:first <urn:p> _:second .\n".to_owned()];
    graph.extend((0..128).map(|i| format!("_:second <urn:q> \"value-{i}\" .\n")));
    assert_eq!(graph.len(), 129);
    let receipt = publish_revisions(
        graph.concat(),
        graph.into_iter().rev().collect(),
        "conflict_on_change",
    );
    assert_eq!(receipt["version"], 1);
    assert_eq!(receipt["result"]["skipped"], 1);
}

#[test]
fn staged_rdf_replaces_legacy_head_with_a_long_named_statement() {
    replace_legacy_long_statement("<urn:subject>");
}

#[test]
fn staged_rdf_replaces_legacy_head_with_a_long_blank_statement() {
    replace_legacy_long_statement("_:subject");
}

fn replace_legacy_long_statement(subject: &str) {
    let mut host = Host::new();
    host.bootstrap();
    let source = "legacy-long-statement";
    let graph = |literal: &str| {
        format!("<urn:first> <urn:p> \"before\" .\n{subject} <urn:p> \"{literal}\" .\n")
    };
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":DEST,"source":source,"format":"turtle",
            "content":graph(&"é".repeat(30_000)), "policy":"trust_import",
        }),
        200,
    );
    let (manifest, parts) = packed(&graph("short replacement"));
    let route = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":source,"expected_version":1,
            "manifest":manifest,"policy":"trust_import",
        }),
        parts,
    );
    validate_with_control_limit(&mut host, &route);
    let receipt = raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);
    assert_eq!(receipt["version"], 2);
}

#[test]
fn staged_rdf_large_component_keeps_assertions_out_of_the_control_row() {
    let mut host = Host::new();
    host.bootstrap();
    let source = "blank-control-volume";
    let mut graph = vec!["_:first <urn:p> _:second .\n".to_owned()];
    graph.extend((0..2048).map(|i| format!("_:second <urn:q> \"value-{i}\" .\n")));
    let upload_graph = |host: &mut Host, document: String, version| {
        let (manifest, parts) = packed(&document);
        upload(
            host,
            ROOT,
            json!({
                "destination":DEST,"source":source,"expected_version":version,"manifest":manifest,
            }),
            parts,
        )
    };
    let first = upload_graph(&mut host, graph.concat(), 0);
    validate(&mut host, ROOT, &first);
    raw(&mut host, ROOT, &format!("{first}/commit"), vec![], 200);

    let route = upload_graph(&mut host, graph.into_iter().rev().collect(), 1);
    validate_with_control_limit(&mut host, &route);
    let receipt = raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);
    assert_eq!(receipt["version"], 1);
    assert_eq!(receipt["result"]["skipped"], 1);
}

fn validate_with_control_limit(host: &mut Host, route: &str) {
    for _ in 0..512 {
        let reply = raw(host, ROOT, &format!("{route}/advance"), vec![], 200);
        let bytes: i64 = host
            .conn
            .query_row(
                "SELECT length(CAST(progress AS BLOB)) FROM rdf_stage_validation WHERE stage_id=?1",
                [route.rsplit('/').next().unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(bytes <= 48 * 1024, "control row grew to {bytes} bytes");
        if reply["validated"] == true {
            return;
        }
    }
    panic!("validation did not finish for {route}");
}

fn activate_fixture_schema(host: &mut Host) {
    let schema = json!({"scope":DEST,"name":"research","version":"v1"});
    let mut publication = schema.clone();
    publication["turtle"] = json!(include_str!("../../../../qa/fixtures/schemas/research.ttl"));
    host.invoke(ROOT, "POST", "/schemas/publish", publication, 200);
    let mut preview = schema.clone();
    preview["id"] = json!("expanded-preview");
    preview["branch"] = json!(DEST);
    preview["step"] = json!(0);
    host.invoke(ROOT, "POST", "/schemas/preview", preview, 200);
    let mut pin = schema;
    pin["id"] = json!("expanded-schema");
    pin["branch"] = json!(DEST);
    pin["mode"] = json!("enforce");
    pin["writes"] = json!(true);
    pin["expected_generation"] = json!(0);
    pin["preview"] = json!("expanded-preview");
    host.invoke(ROOT, "POST", "/schemas/activate", pin, 200);
}

#[test]
fn staged_publication_accepts_the_expanded_statement_and_byte_limits() {
    let mut host = Host::new();
    host.bootstrap();
    activate_fixture_schema(&mut host);

    let mut content = String::new();
    for index in 0..10_240 {
        use std::fmt::Write;
        let prefix = format!("<urn:s:{index:05}> <urn:p> \"");
        let suffix = "\" .\n";
        let literal = "x".repeat(251 - prefix.len() - suffix.len());
        write!(content, "{prefix}{index:05}{literal}{suffix}").unwrap();
    }
    assert_eq!(content.len(), 2_621_440);
    let (manifest, parts) = packed(&content);
    assert_eq!(parts.iter().map(Vec::len).sum::<usize>(), content.len());
    let stage = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"expanded-ceiling","expected_version":0,
               "manifest":manifest,"policy":"trust_import"}),
        parts,
    );
    let advances = validate(&mut host, ROOT, &stage);
    eprintln!(
        "10,240 statements at 2.5 MiB under an enforcing schema completed in {advances} advances"
    );
    let schema_accepted: bool = host.conn.query_row(
        "SELECT json_extract(progress, '$.schema.accepted') FROM rdf_stage_validation WHERE stage_id=?1",
        [stage.rsplit('/').next().unwrap()],
        |row| row.get(0),
    ).unwrap();
    assert!(schema_accepted);
    assert_eq!(
        raw(&mut host, ROOT, &format!("{stage}/commit"), vec![], 200)["version"],
        1
    );
}

#[test]
fn staged_rdf_late_blank_change_at_the_part_limit_fits_the_cli_advance_limit() {
    let mut host = Host::new();
    host.bootstrap();
    let source = "late-blank-change";
    let mut lines = Vec::new();
    for index in 0..10_215 {
        let subject = if index % 256 == 0 {
            format!("_:small{index}")
        } else {
            format!("<urn:s:{index:04}>")
        };
        // Preserve the part and blank-node workloads without exceeding D1's
        // independent reverse-degree limit on an unrelated named object.
        let object = ["o", "q", "r"][index % 3];
        lines.push(format!("{subject} <urn:p> <urn:{object}> .\n"));
    }
    let large = "x".repeat(41_000);
    for index in 0..25 {
        lines.push(format!("_:large{index} <urn:p> \"{large}{index:02}\" .\n"));
    }
    assert_eq!(lines.len(), 10_240);
    let upload_graph = |host: &mut Host, document: String, version| {
        let (manifest, parts) = packed(&document);
        assert_eq!(parts.len(), 64);
        upload(
            host,
            ROOT,
            json!({
                "destination":DEST,"source":source,"expected_version":version,
                "manifest":manifest,"policy":"trust_import",
            }),
            parts,
        )
    };
    let original = upload_graph(&mut host, lines.concat(), 0);
    validate(&mut host, ROOT, &original);
    raw(&mut host, ROOT, &format!("{original}/commit"), vec![], 200);

    let last = lines.last_mut().unwrap();
    *last = last.replacen('x', "y", 1);
    let candidate = upload_graph(&mut host, lines.concat(), 1);
    for count in 1..=1024 {
        let reply = raw(
            &mut host,
            ROOT,
            &format!("{candidate}/advance"),
            vec![],
            200,
        );
        if reply["validated"] == true {
            eprintln!("64-part late blank change completed in {count} advances");
            assert!(count <= 960, "validation required {count} advances");
            assert_eq!(
                raw(&mut host, ROOT, &format!("{candidate}/commit"), vec![], 200)["version"],
                2
            );
            return;
        }
    }
    panic!("validation exceeded the CLI's 1024 advances");
}

#[test]
fn staged_rdf_byte_heavy_blank_update_leaves_room_in_the_cli_advance_limit() {
    let mut host = Host::new();
    host.bootstrap();
    activate_fixture_schema(&mut host);
    let source = "byte-heavy-blank";
    let mut lines = Vec::new();
    let big = "x".repeat(35_000);
    for part in 0..64 {
        lines.push(format!("_:p{part} <urn:big> \"{big}\" .\n"));
        for index in 0..159 {
            let object = ["o", "q", "r"][(part + index) % 3];
            lines.push(format!(
                "<urn:s:{part:02}:{index:03}> <urn:p> <urn:{object}> .\n"
            ));
        }
    }
    assert_eq!(lines.len(), 10_240);
    let upload_graph = |host: &mut Host, document: String, version| {
        let (manifest, parts) = packed(&document);
        assert_eq!(parts.len(), 64);
        upload(
            host,
            ROOT,
            json!({
                "destination":DEST,"source":source,"expected_version":version,
                "manifest":manifest,"policy":"trust_import",
            }),
            parts,
        )
    };
    let original = upload_graph(&mut host, lines.concat(), 0);
    validate(&mut host, ROOT, &original);
    raw(&mut host, ROOT, &format!("{original}/commit"), vec![], 200);

    let last = &mut lines[63 * 160];
    *last = last.replacen('x', "y", 1);
    let candidate = upload_graph(&mut host, lines.concat(), 1);
    let advance = format!("{candidate}/advance");
    for count in 1..=1024 {
        let reply = raw(&mut host, ROOT, &advance, vec![], 200);
        if reply["validated"] == true {
            eprintln!(
                "64-part byte-heavy blank update under an enforcing schema completed in {count} advances"
            );
            // Prove the fixture would exhaust the former 512-advance budget.
            assert!(count > 512, "validation used only {count} advances");
            // Leave 64 advances for component matching in the CLI's 1024.
            assert!(count <= 960, "validation required {count} advances");
            assert_eq!(
                raw(&mut host, ROOT, &format!("{candidate}/commit"), vec![], 200)["version"],
                2
            );
            return;
        }
    }
    panic!("validation exceeded the CLI's 1024 advances");
}

#[test]
fn staged_rdf_blank_search_resumes_its_frontier_across_work_slices() {
    let mut host = Host::new();
    host.bootstrap();
    let source = "blank-cycle";
    let graph: Vec<_> = (0..96)
        .map(|i| format!("_:b{i} <urn:next> _:b{} .\n", (i + 1) % 96))
        .collect();
    let (manifest, parts) = packed(&graph.concat());
    let route = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":source,"expected_version":0,"manifest":manifest,
        }),
        parts,
    );
    validate(&mut host, ROOT, &route);
    raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);

    let (manifest, parts) = packed(&graph.into_iter().rev().collect::<String>());
    let route = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":source,"expected_version":1,"manifest":manifest,
        }),
        parts,
    );
    let mut previous_steps = 0;
    let mut resumed = false;
    for _ in 0..512 {
        let response = raw(&mut host, ROOT, &format!("{route}/advance"), vec![], 200);
        let steps: i64 = host
            .conn
            .query_row(
                "SELECT coalesce(json_extract(progress,'$.blank.steps'),0)
               FROM rdf_stage_validation WHERE stage_id=?1",
                [route.rsplit('/').next().unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        if steps > previous_steps {
            assert!(steps - previous_steps <= 1024);
            resumed |= steps > 1024;
        }
        previous_steps = steps;
        if response["validated"] == true {
            assert!(resumed, "cycle did not cross a search-work boundary");
            let receipt = raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 200);
            assert_eq!(receipt["version"], 1);
            assert_eq!(receipt["result"]["skipped"], 1);
            return;
        }
    }
    panic!("blank comparison never reached ready");
}

#[test]
fn staged_rdf_blank_search_exhausts_the_graph_budget_without_changing_the_head() {
    let mut host = Host::new();
    host.bootstrap();
    let source = "blank-budget";
    let predicate = format!("urn:{}", "p".repeat(9000));
    // The rook and Shrikhande graphs have identical local degrees.
    // Only the rook graph has a clique of four.
    let graph = |adjacent: fn(usize, usize) -> bool| {
        let mut document = String::new();
        for a in 0..16 {
            for b in 0..16 {
                if a != b && adjacent(a, b) {
                    document.push_str(&format!("_:b{a} <{predicate}> _:b{b} .\n"));
                }
            }
        }
        document
    };
    let rook = graph(|a, b| a / 4 == b / 4 || a % 4 == b % 4);
    let shrikhande = graph(|a, b| {
        matches!(
            ((b / 4 + 4 - a / 4) % 4, (b % 4 + 4 - a % 4) % 4),
            (1, 0) | (3, 0) | (0, 1) | (0, 3) | (1, 1) | (3, 3)
        )
    });
    let upload_graph = |host: &mut Host, document: &str, version| {
        let (manifest, parts) = packed(document);
        upload(
            host,
            ROOT,
            json!({
                "destination":DEST,"source":source,"expected_version":version,
                "manifest":manifest,"policy":"trust_import",
            }),
            parts,
        )
    };
    let original = upload_graph(&mut host, &rook, 0);
    validate(&mut host, ROOT, &original);
    assert_eq!(
        raw(&mut host, ROOT, &format!("{original}/commit"), vec![], 200)["version"],
        1
    );

    let route = upload_graph(&mut host, &shrikhande, 1);
    let advance = format!("{route}/advance");
    let mut previous_steps = 0;
    for _ in 0..512 {
        let reply = raw_reply(&mut host, ROOT, &advance, vec![], None);
        let steps: i64 = host
            .conn
            .query_row(
                "SELECT coalesce(json_extract(progress,'$.blank.steps'),0)
               FROM rdf_stage_validation WHERE stage_id=?1",
                [route.rsplit('/').next().unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        assert!((previous_steps..=65_536).contains(&steps));
        assert!(steps - previous_steps <= 1024);
        previous_steps = steps;
        if reply.status == 413 {
            assert_eq!(steps, 65_536, "search rejected after {steps} steps");
            assert_eq!(reply.body["error"], "RDF graph exceeds processing limits");
            raw(&mut host, ROOT, &advance, vec![], 413);
            raw(&mut host, ROOT, &format!("{route}/commit"), vec![], 409);
            let active = host.invoke(
                ROOT,
                "POST",
                &format!("{BASE}/version"),
                json!({"destination":DEST,"source":source}),
                200,
            );
            assert_eq!(active["version"], 1);
            return;
        }
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(reply.body["validated"], false);
    }
    panic!("blank search did not exhaust the graph budget");
}

#[test]
fn staged_rdf_current_scope_cas_history_and_legacy_share_semantics() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("writer-rdf", "root-spec", CHILD, DEST, &["read", "write"]),
        201,
    );
    let (first, parts) = packed("<urn:first> <urn:p> <urn:o> .");
    let (other, other_parts) = packed("<urn:other> <urn:p> <urn:o> .");
    let stage = |location: &str, source: &str, version: i64, manifest: &str| {
        json!({
            "destination":location,"source":source,"expected_version":version,"manifest":manifest,"policy":"trust_import"
        })
    };
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({"destination":DEST,"source":"current","format":"turtle",
         "content":"<urn:first> <urn:p> <urn:o> ."}),
        200,
    );
    let replay = upload(
        &mut host,
        ROOT,
        stage(DEST, "current", 1, &first),
        parts.clone(),
    );
    validate(&mut host, ROOT, &replay);
    assert_eq!(
        host.invoke(ROOT, "POST", &format!("{replay}/commit"), Value::Null, 200)["result"]["skipped"],
        1
    );
    let child = upload(
        &mut host,
        CHILD,
        stage(DEST, "current", 1, &other),
        other_parts.clone(),
    );
    let root = upload(
        &mut host,
        ROOT,
        stage(DEST, "current", 1, &other),
        other_parts.clone(),
    );
    validate(&mut host, CHILD, &child);
    validate(&mut host, ROOT, &root);
    assert_eq!(
        host.invoke(ROOT, "POST", &format!("{root}/commit"), Value::Null, 200)["version"],
        2
    );
    host.invoke(CHILD, "POST", &format!("{child}/commit"), Value::Null, 409);
    host.invoke(ROOT, "POST", "/grants/writer-rdf/revoke", Value::Null, 200);
    host.invoke(CHILD, "GET", &child, Value::Null, 404);

    let history = upload(
        &mut host,
        ROOT,
        stage("/history/", "immutable", 0, &first),
        parts,
    );
    validate(&mut host, ROOT, &history);
    host.invoke(ROOT, "POST", &format!("{history}/commit"), Value::Null, 200);
    let change = upload(
        &mut host,
        ROOT,
        stage("/history/", "immutable", 1, &other),
        other_parts,
    );
    validate(&mut host, ROOT, &change);
    host.invoke(ROOT, "POST", &format!("{change}/commit"), Value::Null, 409);
    let exported = host.invoke(
        ROOT,
        "POST",
        "/exports/turtle",
        json!({"mode":"import",
       "destination":"/history/","source":"immutable"}),
        200,
    );
    assert!(exported["turtle"].as_str().unwrap().contains("urn:first"));
}

fn commit_policy_stage(
    host: &mut Host,
    destination: &str,
    content: &str,
    expected_version: i64,
    policy: Option<&str>,
    updated_at: Option<&str>,
    status: u16,
) -> Value {
    let (manifest, parts) = packed(content);
    let mut start = json!({
        "destination": destination, "source": "policy", "expected_version": expected_version,
        "manifest": manifest, "updated_at": updated_at,
    });
    if let Some(policy) = policy {
        start["policy"] = json!(policy);
    }
    let route = upload(host, ROOT, start, parts);
    validate(host, ROOT, &route);
    host.invoke(
        ROOT,
        "POST",
        &format!("{route}/commit"),
        Value::Null,
        status,
    )
}

const POLICY_INITIAL: &str = "<urn:record> <urn:p> _:original .\n_:original <urn:p> <urn:old> .";
const POLICY_EQUIVALENT: &str = "_:renamed <urn:p> <urn:old> .\n<urn:record> <urn:p> _:renamed .";
const POLICY_CHANGED: &str = "<urn:record> <urn:p> <urn:new> .";
const EARLIER: &str = "2026-01-01T00:00:00Z";
const LATER: &str = "2026-01-01T00:00:00.000001Z";

#[test]
fn staged_rdf_policy_preserves_history_under_every_policy() {
    for (policy, current, incoming) in [
        (None, None, None),
        (Some("conflict_on_change"), None, None),
        (Some("trust_import"), None, None),
        (Some("trust_tixology"), None, None),
        (Some("last_updated"), Some(EARLIER), Some(LATER)),
        (Some("last_updated"), Some(LATER), Some(EARLIER)),
        (Some("last_updated"), None, None),
    ] {
        let mut host = Host::new();
        host.bootstrap();
        let path = "/history/";
        let initial = commit_policy_stage(&mut host, path, POLICY_INITIAL, 0, policy, current, 200);
        assert_eq!(initial["version"], 1, "{policy:?}");
        assert_eq!(initial["result"]["created"], 1, "{policy:?}");
        let replay = commit_policy_stage(&mut host, path, POLICY_EQUIVALENT, 1, policy, None, 200);
        assert_eq!(replay["version"], 1, "{policy:?}");
        assert_eq!(replay["result"]["skipped"], 1, "{policy:?}");
        commit_policy_stage(&mut host, path, POLICY_CHANGED, 1, policy, incoming, 409);
        let active = host.invoke(
            ROOT,
            "POST",
            &format!("{BASE}/version"),
            json!({"destination": path, "source": "policy"}),
            200,
        );
        assert_eq!(active["version"], 1, "{policy:?}");
    }
}

#[test]
fn staged_rdf_policy_evaluates_revision_times_and_defaults_to_conflict() {
    for (policy, current, incoming, outcome) in [
        (
            None,
            Some(EARLIER),
            Some(LATER),
            "importable content differs",
        ),
        (
            Some("conflict_on_change"),
            None,
            None,
            "importable content differs",
        ),
        (Some("trust_import"), Some(LATER), Some(EARLIER), "updated"),
        (
            Some("trust_tixology"),
            Some(EARLIER),
            Some(LATER),
            "skipped",
        ),
        (Some("last_updated"), Some(EARLIER), Some(LATER), "updated"),
        (Some("last_updated"), Some(LATER), Some(EARLIER), "skipped"),
        (
            Some("last_updated"),
            Some(EARLIER),
            Some("2025-12-31T19:00:00-05:00"),
            "different content has the same revision time",
        ),
        (
            Some("last_updated"),
            Some(EARLIER),
            None,
            "missing revision time for different content",
        ),
        (
            Some("last_updated"),
            None,
            Some(LATER),
            "missing revision time for different content",
        ),
    ] {
        let mut host = Host::new();
        host.bootstrap();
        commit_policy_stage(&mut host, DEST, POLICY_INITIAL, 0, None, current, 200);
        let version = if outcome == "updated" { 2 } else { 1 };
        let status = if matches!(outcome, "updated" | "skipped") {
            200
        } else {
            409
        };
        let receipt =
            commit_policy_stage(&mut host, DEST, POLICY_CHANGED, 1, policy, incoming, status);
        if status == 200 {
            assert_eq!(receipt["result"][outcome], 1);
            assert_eq!(receipt["version"], version);
        } else {
            assert_eq!(receipt["conflicts"][0]["reason"], outcome);
        }
        let active = host.invoke(
            ROOT,
            "POST",
            &format!("{BASE}/version"),
            json!({"destination": DEST, "source": "policy"}),
            200,
        );
        assert_eq!(active["version"], version, "{policy:?}");
    }
}

#[test]
fn staged_rdf_only_metadata_in_live_and_pinned_claim_context() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"rdf-job","path":"/task/rdf-job/","title":"RDF job"}),
        201,
    );
    let (first, parts) = packed("<urn:first> <urn:p> <urn:o> .");
    let route = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"active","expected_version":0,"manifest":first}),
        parts,
    );
    validate(&mut host, ROOT, &route);
    host.invoke(ROOT, "POST", &format!("{route}/commit"), Value::Null, 200);
    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/rdf-job/claim",
        json!({"lease_seconds":60}),
        200,
    );
    for key in ["context", "intake"] {
        let binding = &claim[key]["project_ontologies"][0];
        assert_eq!(binding["version"], 1);
        assert_eq!(binding["delivery"]["parts"], 1);
        assert!(binding.get("turtle").is_none());
    }
    let (second, parts) = packed("<urn:second> <urn:p> <urn:o> .");
    let successor = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"active",
       "expected_version":1,"manifest":second,"policy":"trust_import"}),
        parts,
    );
    validate(&mut host, ROOT, &successor);
    host.invoke(
        ROOT,
        "POST",
        &format!("{successor}/commit"),
        Value::Null,
        200,
    );
    let pinned = host.invoke(ROOT, "GET", "/tasks/rdf-job/context", Value::Null, 200);
    let live = host.invoke(ROOT, "GET", "/tasks/rdf-job/intake", Value::Null, 200);
    assert_eq!(pinned["project_ontologies"][0]["version"], 1);
    assert_eq!(live["project_ontologies"][0]["version"], 2);
    let old = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-stage/read",
        json!({"destination":DEST,"source":"active","version":1,"part":0}),
        200,
    );
    assert!(old["turtle"].as_str().unwrap().contains("urn:first"));
    let lengths = host
        .conn
        .query_row(
            "SELECT length(document) FROM import_graphs WHERE source='active'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap();
    assert_eq!(lengths, 0);
}

#[test]
fn staged_rdf_upgrade_keeps_old_graph_data_and_revision() {
    let mut host = Host::version_three();
    const RDF_INDEX_SCHEMA_VERSION: usize = 46;
    let (rdf_index, prior) = MIGRATIONS[..RDF_INDEX_SCHEMA_VERSION].split_last().unwrap();
    for sql in &prior[3..] {
        host.conn.execute_batch(sql).unwrap();
    }
    let old = "<urn:legacy> <urn:p> <urn:o> .\n";
    host.conn.execute(
        "INSERT INTO import_graphs(destination,source,document,updated_at,version) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![DEST,"legacy",old,123_i64,7_i64],
    ).unwrap();
    host.conn.execute_batch(rdf_index).unwrap();
    for sql in &MIGRATIONS[RDF_INDEX_SCHEMA_VERSION..] {
        host.conn.execute_batch(sql).unwrap();
    }
    let old_row = host
        .conn
        .query_row(
            "SELECT document,updated_at,version,staged FROM import_graphs WHERE source='legacy'",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(old_row, (old.to_string(), 123, 7, 0));
    host.bootstrap();
    let export = host.invoke(
        ROOT,
        "POST",
        "/exports/turtle",
        json!({"mode":"import",
       "destination":DEST,"source":"legacy"}),
        200,
    );
    assert_eq!(export["turtle"], old);
    assert_eq!(export["version"], 7);
}

#[test]
fn staged_rdf_rejects_noncanonical_manifest_even_if_upload_hashes_match() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, _) = packed("<urn:s> <urn:p> <urn:o> .");
    let noncanonical = b"<urn:s>  <urn:p> <urn:o> .\n";
    let digest: [u8; 32] = sha2::Sha256::digest(noncanonical).into();
    let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let manifest = format!(
        "{}{:08x}00000001{hash}",
        &manifest[..32],
        noncanonical.len()
    );
    let route = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"bad","expected_version":0,
        "manifest":manifest}),
        vec![noncanonical.to_vec()],
    );
    validation_failure(&mut host, &route, 400);
    host.invoke(ROOT, "POST", &format!("{route}/abort"), Value::Null, 200);
    host.invoke(ROOT, "GET", &route, Value::Null, 404);
}

#[test]
fn staged_rdf_collects_expired_unpinned_versions_but_retains_history_and_pins() {
    let mut host = Host::new();
    host.bootstrap();
    let publish = |host: &mut Host, destination: &str, source: &str, version: i64, value: &str| {
        let (manifest, parts) = packed(value);
        let route = upload(
            host,
            ROOT,
            json!({"destination":destination,"source":source,
            "expected_version":version,"manifest":manifest,"policy":"trust_import"}),
            parts,
        );
        validate(host, ROOT, &route);
        host.invoke(ROOT, "POST", &format!("{route}/commit"), Value::Null, 200);
    };
    let first = "<urn:first> <urn:p> <urn:o> .";
    let second = "<urn:second> <urn:p> <urn:o> .";
    publish(&mut host, DEST, "pinned", 0, first);
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"pin-job","path":"/task/pin-job/","title":"Pin"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/pin-job/claim",
        json!({"lease_seconds":60}),
        200,
    );
    publish(&mut host, DEST, "pinned", 1, second);
    // The unpinned binding is first published after the only existing task took its snapshot.
    publish(&mut host, DEST, "unpinned", 0, first);
    publish(&mut host, DEST, "unpinned", 1, second);
    publish(&mut host, "/history/", "kept", 0, first);
    host.conn
        .execute(
            "UPDATE rdf_publications SET superseded_at=-3000000
        WHERE superseded_at IS NOT NULL",
            [],
        )
        .unwrap();
    publish(&mut host, DEST, "triggers-gc", 0, first);
    for (destination, source, version, status) in [
        (DEST, "pinned", 1, 200),
        (DEST, "pinned", 2, 200),
        (DEST, "unpinned", 1, 404),
        (DEST, "unpinned", 2, 200),
        ("/history/", "kept", 1, 200),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/imports/rdf-stage/read",
            json!({"destination":destination,
            "source":source,"version":version,"part":0}),
            status,
        );
    }
}

#[test]
fn staged_rdf_filters_local_terms_on_paged_reads_and_fences_subject_scope() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("staged-reader", "root-spec", CHILD, DEST, &["read"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"private-task","path":"/task/private-task/","title":"Scoped task"}),
        201,
    );
    let (manifest, parts) = packed(
        "_:link <urn:mentions> <urn:tixology:node:alpha:private-task> .\n_:link <urn:also> <urn:public> .",
    );
    let draft = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"mixed",
        "expected_version":0,"manifest":manifest}),
        parts,
    );
    validate(&mut host, ROOT, &draft);
    host.invoke(ROOT, "POST", &format!("{draft}/commit"), Value::Null, 200);
    let selector = json!({"destination":DEST,"source":"mixed","version":1,"part":0});
    let public = host.invoke(
        CHILD,
        "POST",
        "/imports/rdf-stage/read",
        selector.clone(),
        200,
    );
    let full = host.invoke(ROOT, "POST", "/imports/rdf-stage/read", selector, 200);
    assert_eq!(public["turtle"], "_:b0 <urn:also> <urn:public> .\n");
    assert!(full["turtle"].as_str().unwrap().contains("private-task"));

    let (manifest, parts) = packed("<urn:tixology:node:alpha:private-task> <urn:p> <urn:o> .");
    let draft = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"out-of-scope",
        "expected_version":0,"manifest":manifest}),
        parts,
    );
    validation_failure(&mut host, &draft, 403);
    assert_eq!(
        host.invoke(
            ROOT,
            "POST",
            "/imports/rdf-stage/version",
            json!({"destination":DEST,"source":"out-of-scope"}),
            200
        )["version"],
        0
    );
}

#[test]
fn staged_rdf_expiration_and_cancellation_free_owner_capacity() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, _) = packed("<urn:s> <urn:p> <urn:o> .");
    let begin = |source: &str| json!({"destination":DEST,"source":source,"expected_version":0,"manifest":manifest});
    let first = host.invoke(ROOT, "POST", BASE, begin("first"), 200);
    let second = host.invoke(ROOT, "POST", BASE, begin("second"), 200);
    host.invoke(ROOT, "POST", BASE, begin("third"), 200);
    host.invoke(ROOT, "POST", BASE, begin("fourth"), 200);
    host.invoke(ROOT, "POST", BASE, begin("fifth"), 429);
    let first_route = format!("{BASE}/{}", first["id"].as_str().unwrap());
    host.invoke(
        ROOT,
        "POST",
        &format!("{first_route}/abort"),
        Value::Null,
        200,
    );
    host.invoke(ROOT, "POST", BASE, begin("fifth"), 200);
    host.conn
        .execute(
            "UPDATE rdf_stages SET expires_at = 0 WHERE id=?1",
            [second["id"].as_str().unwrap()],
        )
        .unwrap();
    let second_route = format!("{BASE}/{}", second["id"].as_str().unwrap());
    host.invoke(ROOT, "GET", &second_route, Value::Null, 404);
    host.invoke(ROOT, "POST", BASE, begin("sixth"), 200);
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(
        host.conn
            .query_row("SELECT count(*) FROM rdf_stages", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        4
    );
}

#[test]
fn staged_rdf_can_be_replaced_by_an_ordinary_ontology_edit() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "rdf-suggest",
            "root-spec",
            CHILD,
            DEST,
            &["read", "suggest"],
        ),
        201,
    );
    let (manifest, parts) = packed("<urn:first> <urn:p> <urn:o> .");
    let initial = upload(
        &mut host,
        ROOT,
        json!({"destination":DEST,"source":"edited",
        "expected_version":0,"manifest":manifest}),
        parts,
    );
    validate(&mut host, ROOT, &initial);
    host.invoke(ROOT, "POST", &format!("{initial}/commit"), Value::Null, 200);
    let proposal=host.invoke(CHILD,"POST","/proposals",json!({"kind":"ontology_edit","edits":[{
        "destination":DEST,"source":"edited","expected_version":1,"content":"<urn:edited> <urn:p> <urn:o> ."
    }]}),201);
    let decision = format!("/proposals/{}/approve", proposal["id"].as_str().unwrap());
    host.invoke(ROOT, "POST", &decision, Value::Null, 200);
    let current = host.invoke(
        ROOT,
        "POST",
        "/exports/turtle",
        json!({"mode":"import",
        "destination":DEST,"source":"edited"}),
        200,
    );
    assert_eq!(current["version"], 2);
    assert!(current["turtle"].as_str().unwrap().contains("urn:edited"));
    let original = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-stage/read",
        json!({"destination":DEST,
        "source":"edited","version":1,"part":0}),
        200,
    );
    assert!(original["turtle"].as_str().unwrap().contains("urn:first"));
}

fn replace_legacy(host: &mut Host, source: &str, iri: &str) {
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":DEST,"source":source,"format":"turtle","policy":"trust_import",
            "content":format!("<urn:{iri}> <urn:p> <urn:o> .")
        }),
        200,
    );
}

#[test]
fn staged_rdf_automatic_replay_respects_the_current_graph_head() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed("<urn:original> <urn:p> <urn:o> .");
    let begin = |version| {
        json!({"destination":DEST,"source":"restore","expected_version":version,
        "manifest":manifest,"policy":"trust_import"})
    };
    let first = upload(&mut host, ROOT, begin(0), parts.clone());
    validate(&mut host, ROOT, &first);
    let committed = host.invoke(ROOT, "POST", &format!("{first}/commit"), Value::Null, 200);
    assert_eq!(committed["version"], 1);
    assert_eq!(host.invoke(ROOT, "POST", BASE, begin(0), 200), committed);
    assert_eq!(host.invoke(ROOT, "POST", BASE, begin(1), 200), committed);
    replace_legacy(&mut host, "restore", "intervening");
    let resumed = upload(&mut host, ROOT, begin(2), parts);
    assert_ne!(resumed, first);
    validate(&mut host, ROOT, &resumed);
    let restored = host.invoke(ROOT, "POST", &format!("{resumed}/commit"), Value::Null, 200);
    assert_eq!(restored["version"], 3);
    assert_eq!(restored["active"], true);
    let current = host.invoke(
        ROOT,
        "POST",
        "/exports/turtle",
        json!({"mode":"import",
        "destination":DEST,"source":"restore"}),
        200,
    );
    assert!(current["turtle"].as_str().unwrap().contains("urn:original"));
}

#[test]
fn staged_rdf_automatic_retry_reclaims_stale_partial_stage() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed("<urn:expected> <urn:p> <urn:o> .");
    let begin = |version| {
        json!({"destination":DEST,"source":"resume","expected_version":version,
        "manifest":manifest,"policy":"trust_import"})
    };
    let first = upload(&mut host, ROOT, begin(0), parts.clone());
    let before = host.invoke(ROOT, "GET", &first, Value::Null, 200);
    replace_legacy(&mut host, "resume", "intervening");
    host.now += 1;
    raw(
        &mut host,
        ROOT,
        &format!("{first}/parts/0"),
        parts[0].clone(),
        409,
    );
    host.invoke(ROOT, "POST", &format!("{first}/advance"), Value::Null, 409);
    host.invoke(ROOT, "POST", &format!("{first}/commit"), Value::Null, 409);
    assert_eq!(host.invoke(ROOT, "GET", &first, Value::Null, 200), before);
    let next = upload(&mut host, ROOT, begin(1), parts);
    assert_ne!(next, first);
    validate(&mut host, ROOT, &next);
    assert_eq!(
        host.invoke(ROOT, "POST", &format!("{next}/commit"), Value::Null, 200)["version"],
        2
    );
    host.invoke(ROOT, "GET", &first, Value::Null, 404);
}

#[test]
fn staged_rdf_reaper_bounds_obsolete_marks_and_fallback_deletes() {
    const FALLBACK_PARTS: i64 = 81;
    let mut host = Host::new();
    host.bootstrap();
    let part = "<urn:s> <urn:p> <urn:o> .\n";
    let (manifest, _) = packed(part);
    let manifest = format!(
        "{}{FALLBACK_PARTS:08x}{}",
        &manifest[..24],
        manifest[32..].repeat(FALLBACK_PARTS as usize)
    );
    let stage = host.invoke(
        ROOT,
        "POST",
        BASE,
        json!({"destination":DEST,"source":"obsolete-batch","expected_version":0,
               "manifest":manifest}),
        200,
    );
    let id = stage["id"].as_str().unwrap();
    for index in 0..FALLBACK_PARTS {
        host.conn
            .execute(
                "INSERT INTO rdf_stage_parts VALUES (?1,?2,?3)",
                rusqlite::params![id, index, part],
            )
            .unwrap();
    }
    // Simulate a backlog of open rows from the old quota rules.
    for index in 0..16 {
        host.conn
            .execute(
                "INSERT INTO rdf_stages (id,owner,intent,automatic,destination,source,
                     expected_version,manifest,policy,bytes,expires_at)
                 SELECT ?1,owner,?1,automatic,destination,source,expected_version,
                        manifest,policy,bytes,expires_at+1 FROM rdf_stages WHERE id=?2",
                rusqlite::params![format!("{index:064x}"), id],
            )
            .unwrap();
    }
    replace_legacy(&mut host, "obsolete-batch", "intervening");
    let remaining = || {
        host.conn
            .query_row(
                "SELECT (SELECT count(*) FROM rdf_stage_parts),
                        (SELECT count(*) FROM rdf_stages WHERE expires_at>?1),
                        (SELECT count(*) FROM rdf_stages WHERE expires_at<=?1)",
                [host.now],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .unwrap()
    };
    assert_eq!(remaining(), (81, 17, 0));
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(remaining(), (1, 1, 1));
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(remaining(), (0, 0, 0));
}

#[test]
fn staged_rdf_explicit_operation_cannot_report_obsolete_publication_as_current() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed("<urn:initial> <urn:p> <urn:o> .");
    let (other, _) = packed("<urn:other> <urn:p> <urn:o> .");
    let begin = |version, manifest: &str| {
        json!({"destination":DEST,"source":"explicit",
        "expected_version":version,"manifest":manifest,"operation":"one","policy":"trust_import"})
    };
    let stage = upload(&mut host, ROOT, begin(0, &manifest), parts);
    host.invoke(ROOT, "POST", BASE, begin(0, &other), 409);
    validate(&mut host, ROOT, &stage);
    let result = host.invoke(ROOT, "POST", &format!("{stage}/commit"), Value::Null, 200);
    assert_eq!(result["active"], true);
    replace_legacy(&mut host, "explicit", "intervening");
    host.invoke(ROOT, "POST", BASE, begin(2, &manifest), 409);
    host.invoke(ROOT, "POST", &format!("{stage}/commit"), Value::Null, 409);
    let historical = host.invoke(ROOT, "GET", &stage, Value::Null, 200);
    assert_eq!(historical["version"], 1);
    assert_eq!(historical["active_version"], 2);
    assert_eq!(historical["active"], false);
}

#[test]
fn staged_rdf_reaps_expired_receipts_in_batches_and_restarts_an_expired_id() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, _) = packed("<urn:s> <urn:p> <urn:o> .");
    let begin = |source: &str| json!({"destination":DEST,"source":source,"expected_version":0,"manifest":manifest});
    let expired = host.invoke(ROOT, "POST", BASE, begin("expired"), 200);
    let id = expired["id"].as_str().unwrap();
    let other = host.invoke(ROOT, "POST", BASE, begin("expired-other"), 200);
    // Seed retained receipts with earlier expiry times so the restarted upload
    // cannot rely on a normal ordered expiry scan to remove its old row.
    for i in 0..40 {
        host.conn
            .execute(
                "INSERT INTO rdf_stages (id,owner,intent,automatic,destination,source,
                     expected_version,manifest,policy,updated_at,bytes,expires_at,version,result)
                 SELECT ?1,owner,intent,automatic,destination,source,expected_version,manifest,
                        policy,updated_at,bytes,0,1,'{}'
                 FROM rdf_stages WHERE id=?2",
                rusqlite::params![format!("receipt-{i}"), id],
            )
            .unwrap();
    }
    host.conn
        .execute(
            "UPDATE rdf_stages SET expires_at = 1 WHERE id IN (?1,?2)",
            [id, other["id"].as_str().unwrap()],
        )
        .unwrap();
    let remaining = |host: &Host| {
        host.conn
            .query_row(
                "SELECT count(*) FROM rdf_stages WHERE expires_at <= ?1",
                [host.now],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    // Older receipts fill the sweep, but the two expired uploads do not use
    // the owner's live upload quota.
    let fresh = host.invoke(ROOT, "POST", BASE, begin("fresh"), 200);
    assert_eq!(remaining(&host), 42);
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(remaining(&host), 18);
    let restarted = host.invoke(ROOT, "POST", BASE, begin("expired"), 200);
    assert_ne!(restarted["id"], expired["id"]);
    assert_eq!(restarted["missing"], json!([0]));
    assert_eq!(remaining(&host), 18);
    host.invoke(
        ROOT,
        "POST",
        &format!("{BASE}/{}/abort", fresh["id"].as_str().unwrap()),
        Value::Null,
        200,
    );
    host.invoke(ROOT, "POST", BASE, begin("another"), 200);
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(remaining(&host), 0);
}

#[test]
fn staged_rdf_proposal_validates_before_submission() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed("<urn:s> <urn:p> <urn:o> .");
    let stage = host.invoke(
        ROOT,
        "POST",
        BASE,
        json!({"destination":DEST,"source":"proposal","expected_version":0,
               "manifest":manifest,"mode":"proposal"}),
        200,
    );
    let route = format!("{BASE}/{}", stage["id"].as_str().unwrap());
    for (part, bytes) in parts.into_iter().enumerate() {
        raw(
            &mut host,
            ROOT,
            &format!("{route}/parts/{part}"),
            bytes,
            200,
        );
    }
    validate(&mut host, ROOT, &route);
    let submitted = host.invoke(ROOT, "POST", &format!("{route}/commit"), Value::Null, 200);
    let proposal = submitted["result"]["proposal"].as_str().unwrap();
    assert_eq!(
        host.invoke(
            ROOT,
            "GET",
            &format!("/proposals/{proposal}"),
            Value::Null,
            200
        )["outcome"],
        "pending"
    );
}

fn staged_proposal(host: &mut Host, source: &str, base: u64) -> (String, Value) {
    let (manifest, parts) = packed("<urn:new> <urn:p> <urn:o> .");
    let started = host.invoke(
        CHILD,
        "POST",
        BASE,
        json!({"destination":DEST,"source":source,"expected_version":base,
               "manifest":manifest,"mode":"proposal"}),
        200,
    );
    let transfer = format!("{BASE}/{}", started["id"].as_str().unwrap());
    for (part, bytes) in parts.into_iter().enumerate() {
        raw(host, CHILD, &format!("{transfer}/parts/{part}"), bytes, 200);
    }
    validate(host, CHILD, &transfer);
    let reply = host.invoke(
        CHILD,
        "POST",
        &format!("{transfer}/commit"),
        Value::Null,
        200,
    );
    (transfer, reply)
}

fn proposal_host() -> Host {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("propose", "root-spec", CHILD, DEST, &["read", "suggest"]),
        201,
    );
    host
}

#[test]
fn staged_rdf_proposal_survives_receipt_gc_then_approves_once() {
    let mut host = proposal_host();
    let (transfer, submission) = staged_proposal(&mut host, "independent-pin", 0);
    let proposal_id = submission["result"]["proposal"].as_str().unwrap();
    let review = format!("/proposals/{proposal_id}");
    let pin = host
        .conn
        .query_row(
            "SELECT after_revision FROM rdf_proposal_revisions WHERE proposal_id=?1",
            [proposal_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();

    host.now = submission["expires_at"].as_i64().unwrap() + 1;
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    host.invoke(CHILD, "GET", &transfer, Value::Null, 404);
    let diff = host.invoke(ROOT, "GET", &format!("{review}/diff"), Value::Null, 200);
    assert_eq!(
        diff,
        json!({"before":null,"after":"<urn:new> <urn:p> <urn:o> .\n","next":null})
    );
    let before_event = host.event;
    let first = raw(
        &mut host,
        ROOT,
        &format!("{review}/approve"),
        Vec::new(),
        200,
    );
    assert_eq!(first["outcome"], "approved");
    assert_eq!(first["resulting_revisions"][0]["version"], 1);
    let selector = json!({"destination":DEST,"source":"independent-pin","version":1});
    let proof = host.invoke(ROOT, "POST", CHECKSUM, selector.clone(), 200);
    assert_eq!(proof["state"], "verified");
    let mut part = selector;
    part["part"] = json!(0);
    let payload = host.invoke(ROOT, "POST", CHECKSUM_PART, part, 200);
    assert_eq!(payload["sha256"], proof["parts"][0]);
    assert_eq!(payload["turtle"], "<urn:new> <urn:p> <urn:o> .\n");
    host.event = before_event;
    raw(
        &mut host,
        ROOT,
        &format!("{review}/approve"),
        Vec::new(),
        409,
    );
    let decision = host.invoke(ROOT, "GET", &review, Value::Null, 200);
    assert_eq!(first, decision);
    assert_eq!(
        first,
        raw(
            &mut host,
            ROOT,
            &format!("{review}/approve"),
            Vec::new(),
            200
        )
    );
    assert_eq!(
        host.conn
            .query_row(
                "SELECT id,version FROM rdf_index_revisions WHERE version IS NOT NULL",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap(),
        (pin, 1)
    );
    for table in ["rdf_publications", "rdf_source_head_history"] {
        assert_eq!(
            host.conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
    host.invoke(ROOT, "GET", &format!("{review}/diff"), Value::Null, 404);
}

#[test]
fn staged_rdf_proposal_rejection_and_expiry_release_distinct_pins() {
    let mut host = proposal_host();
    let (_, rejected) = staged_proposal(&mut host, "rejected", 0);
    let (_, expired) = staged_proposal(&mut host, "expired", 0);
    let route = |reply: &Value| {
        format!(
            "/proposals/{}",
            reply["result"]["proposal"].as_str().unwrap()
        )
    };
    let reject = route(&rejected);
    assert_eq!(
        host.invoke(ROOT, "POST", &format!("{reject}/reject"), Value::Null, 200)["outcome"],
        "rejected"
    );
    host.invoke(ROOT, "GET", &format!("{reject}/diff"), Value::Null, 404);

    let expire = route(&expired);
    let deadline = expired["result"]["expires_at"].as_i64().unwrap();
    host.now = deadline - 1;
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(
        host.invoke(ROOT, "GET", &expire, Value::Null, 200)["outcome"],
        "pending"
    );
    host.now += 1;
    assert_eq!(
        host.invoke(ROOT, "GET", &expire, Value::Null, 200)["outcome"],
        "expired"
    );
    raw(
        &mut host,
        ROOT,
        &format!("{expire}/approve"),
        Vec::new(),
        409,
    );
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    let result = host.invoke(ROOT, "GET", &expire, Value::Null, 200);
    assert_eq!(result["outcome"], "expired");
    assert_eq!(result["reviewed_at"], deadline * 1_000_000);
    assert_eq!(result["reviewer"], Value::Null);
    for table in [
        "rdf_proposal_revisions",
        "rdf_publications",
        "rdf_index_revisions",
    ] {
        assert_eq!(
            host.conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn staged_rdf_proposal_keeps_a_retired_inline_base_until_decision() {
    let mut host = proposal_host();
    let replace = |host: &mut Host, subject: &str| {
        host.invoke(
            ROOT,
            "POST",
            "/imports",
            json!({"format":"turtle","destination":DEST,"source":"inline-base",
                   "policy":"trust_import","content":format!("<urn:{subject}> <urn:p> <urn:o> .")}),
            200,
        )
    };
    assert_eq!(replace(&mut host, "original")["created"], 1);
    let (_, submitted) = staged_proposal(&mut host, "inline-base", 1);
    let id = submitted["result"]["proposal"].as_str().unwrap();
    let review = format!("/proposals/{id}");
    assert_eq!(replace(&mut host, "intervening")["updated"], 1);
    host.conn
        .execute(
            "UPDATE rdf_index_revisions SET stage_gc=1 WHERE retired=1",
            [],
        )
        .unwrap();
    host.now = submitted["expires_at"].as_i64().unwrap() + 1;
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(
        host.invoke(ROOT, "GET", &format!("{review}/diff"), Value::Null, 200),
        json!({"before":"<urn:original> <urn:p> <urn:o> .\n",
               "after":"<urn:new> <urn:p> <urn:o> .\n","next":null})
    );
    assert_eq!(
        raw(
            &mut host,
            ROOT,
            &format!("{review}/approve"),
            Vec::new(),
            200
        )["outcome"],
        "stale"
    );
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(
        host.conn
            .query_row(
                "SELECT count(*) FROM rdf_index_revisions WHERE retired=1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );
    tixology_domain::reap_rdf_stages(&Sql(&host.conn, None), host.now).unwrap();
    assert_eq!(
        host.conn
            .query_row(
                "SELECT count(*) FROM rdf_index_revisions WHERE retired=1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );
}

const CHECKSUM: &str = "/imports/rdf-stage/checksum";
const CHECKSUM_PROFILE: &str = "tix-rdf-committed-parts-v1";
const CHECKSUM_PART: &str = "/imports/rdf-stage/checksum/part";
const CHECKSUM_BACKFILL: &str = "/imports/rdf-stage/checksum/backfill";
const GRAPH: &str = "<urn:s> <urn:p> <urn:o> .\n";
const GRAPH_PART: &str = "e10810789d82e674d8aa3bb4448aaaf3398ff7e93a37a39eec78eaa36b1fd719";
const GRAPH_DIGEST: &str = "daece7a36caf0acd757453a9e2bf51319e2dfaae8749e98480df9c146e129e34";

#[test]
fn committed_checksum_is_available_only_after_publish_and_reads_no_payload_columns() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let mut host = Host::new();
    host.bootstrap();
    let binding = json!({"destination":DEST,"source":"checksum"});
    assert_eq!(
        host.invoke(ROOT, "GET", BASE, Value::Null, 200)["source_checksum"]["profile"],
        CHECKSUM_PROFILE
    );
    assert!(tixology::is_read_only("POST", CHECKSUM));
    assert!(tixology::is_read_only("POST", CHECKSUM_PART));
    assert!(!tixology::is_read_only("POST", CHECKSUM_BACKFILL));

    let (manifest, parts) = packed(GRAPH);
    let mut begin = binding.clone();
    begin["expected_version"] = json!(0);
    begin["manifest"] = json!(manifest);
    let stage = upload(&mut host, ROOT, begin, parts);
    host.invoke(ROOT, "POST", CHECKSUM, binding.clone(), 404);
    validate(&mut host, ROOT, &stage);
    host.invoke(ROOT, "POST", CHECKSUM, binding.clone(), 404);
    let commit = format!("{stage}/commit");
    let first = host.invoke(ROOT, "POST", &commit, Value::Null, 200);
    assert_eq!(host.invoke(ROOT, "POST", &commit, Value::Null, 200), first);

    let deny_payload = |ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Read {
            table_name: "rdf_assertions",
            ..
        }
        | AuthAction::Read {
            table_name: "import_graphs",
            column_name: "document",
        }
        | AuthAction::Read {
            table_name:
                "rdf_part_content"
                | "rdf_publication_parts"
                | "rdf_transfer_payload_parts"
                | "rdf_stage_parts",
            column_name: "turtle",
        } => Authorization::Deny,
        _ => Authorization::Allow,
    };
    host.conn.authorizer(Some(deny_payload)).unwrap();
    let request = Request {
        method: "POST".into(),
        route: CHECKSUM.into(),
        body: serde_json::to_vec(&binding).unwrap(),
        principal: ROOT.into(),
        operator: OP.into(),
        event_id: "0".repeat(64),
        valid_until: host.now + 60,
        now: host.now,
    };
    let profile = Cell::new((0, 0));
    let started = std::time::Instant::now();
    let db = Sql(&host.conn, Some(&profile));
    let proof = dispatch(&db, &request).unwrap().body;
    for _ in 1..12 {
        assert_eq!(dispatch(&db, &request).unwrap().body, proof);
    }
    let (queries, steps) = profile.get();
    eprintln!(
        "checksum lookup: {} response bytes, 0 RDF payload reads, {} SQL statements, {} SQLite VM steps, {:.3} ms average (12 checks)",
        serde_json::to_vec(&proof).unwrap().len(),
        queries / 12,
        steps / 12,
        started.elapsed().as_secs_f64() * 1_000.0 / 12.0
    );

    assert_eq!(
        proof,
        json!({"destination":DEST,"source":"checksum","version":1,"profile":CHECKSUM_PROFILE,
               "state":"verified","sha256":GRAPH_DIGEST,"parts":[GRAPH_PART]})
    );
    let mut selector = proof;
    selector
        .as_object_mut()
        .unwrap()
        .retain(|key, _| matches!(key.as_str(), "destination" | "source" | "version"));
    selector["part"] = json!(0);
    host.conn
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .unwrap();
    let part = host.invoke(ROOT, "POST", CHECKSUM_PART, selector, 200);
    assert_eq!(part["turtle"], GRAPH);
    assert_eq!(part["sha256"], GRAPH_PART);
}

#[test]
fn checksum_backfill_is_pinned_and_legacy_writer_can_replace_the_head() {
    let mut host = Host::version_three();
    for migration in &MIGRATIONS[3..55] {
        host.conn.execute_batch(migration).unwrap();
    }
    host.conn.execute(
        "INSERT INTO import_graphs(destination,source,document,staged) VALUES (?1,'legacy-checksum',?2,0)",
        [DEST, GRAPH],
    ).unwrap();
    for migration in &MIGRATIONS[55..] {
        host.conn.execute_batch(migration).unwrap();
    }
    host.bootstrap();
    let first = json!({"destination":DEST,"source":"legacy-checksum","version":1});
    let pending = host.invoke(ROOT, "POST", CHECKSUM, first.clone(), 200);
    assert_eq!(pending["state"], "unverified");
    assert!(pending.get("sha256").is_none());
    let ready = host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, first.clone(), 200);
    assert_eq!(ready["sha256"], GRAPH_DIGEST);
    assert_eq!(
        host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, first.clone(), 200),
        ready
    );
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":DEST,"source":"legacy-checksum","format":"turtle","policy":"trust_import",
            "content":"<urn:s> <urn:p> <urn:new> .\n",
        }),
        200,
    );
    host.invoke(ROOT, "POST", CHECKSUM, first.clone(), 404);
    host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, first, 404);
    let head = host.invoke(
        ROOT,
        "POST",
        CHECKSUM,
        json!({"destination":DEST,"source":"legacy-checksum"}),
        200,
    );
    assert_eq!(head["version"], 2);
    assert_eq!(
        head["sha256"],
        "21ab50673609fd742a27871cc1aa3709963c985b0ef79aca6b9830544185b077"
    );
}

#[test]
fn checksum_scope_denies_existence_queries_before_and_after_a_hidden_change() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("checksum-reader", "root-spec", CHILD, DEST, &["read"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"hidden","path":"/task/hidden/","title":"Hidden"}),
        201,
    );
    let selector = json!({"destination":DEST,"source":"private-checksum"});
    let missing = host.invoke(CHILD, "POST", CHECKSUM, selector.clone(), 404);
    for content in [
        GRAPH,
        "<urn:s> <urn:p> <urn:tixology:node:alpha:hidden> .\n",
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/imports",
            json!({
                "destination":DEST,"source":"private-checksum","format":"turtle",
                "content":content,"policy":"trust_import",
            }),
            200,
        );
        assert_eq!(
            host.invoke(CHILD, "POST", CHECKSUM, selector.clone(), 404),
            missing
        );
        assert_eq!(
            host.invoke(ROOT, "POST", CHECKSUM, selector.clone(), 200)["state"],
            "verified"
        );
    }
    host.conn
        .execute_batch(
            "PRAGMA foreign_keys=OFF; DELETE FROM nodes WHERE id='hidden'; PRAGMA foreign_keys=ON;",
        )
        .unwrap();
    host.invoke(ROOT, "POST", CHECKSUM, selector, 404);
}

#[test]
fn tampered_durable_stage_part_cannot_become_a_committed_checksum() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed(GRAPH);
    let stage = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":"tampered-checksum","expected_version":0,"manifest":manifest,
        }),
        parts,
    );
    host.conn
        .execute(
            "UPDATE rdf_part_content SET turtle=?1 WHERE digest=?2",
            ["<urn:s> <urn:p> <urn:x> .\n", GRAPH_PART],
        )
        .unwrap();
    validation_failure(&mut host, &stage, 409);
    host.invoke(
        ROOT,
        "POST",
        CHECKSUM,
        json!({"destination":DEST,"source":"tampered-checksum"}),
        404,
    );
}

#[test]
fn stage_transport_change_after_validation_requires_revalidation() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed(GRAPH);
    let stage = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":"late-tamper","expected_version":0,"manifest":manifest,
        }),
        parts,
    );
    validate(&mut host, ROOT, &stage);
    host.conn
        .execute(
            "UPDATE rdf_part_content SET turtle=?1 WHERE digest=?2",
            ["<urn:s> <urn:p> <urn:x> .\n", GRAPH_PART],
        )
        .unwrap();
    host.invoke(ROOT, "POST", &format!("{stage}/commit"), Value::Null, 409);
    host.invoke(
        ROOT,
        "POST",
        CHECKSUM,
        json!({"destination":DEST,"source":"late-tamper"}),
        404,
    );
}

#[test]
fn legacy_archives_advance_one_part_and_detect_corruption_after_backfill() {
    let mut host = Host::new();
    host.bootstrap();
    host.conn.execute(
        "INSERT INTO rdf_publications(destination,source,version,bytes,parts,links,published_at)
         VALUES(?1,'old-archive',1,?2,2,'[]',0)",
        rusqlite::params![DEST, (GRAPH.len() * 2) as i64],
    ).unwrap();
    for part in 0..2 {
        host.conn
            .execute(
                "INSERT INTO rdf_publication_parts VALUES(?1,'old-archive',1,?2,?3)",
                rusqlite::params![DEST, part, GRAPH],
            )
            .unwrap();
    }
    let selector = json!({"destination":DEST,"source":"old-archive","version":1});
    let unverified = host.invoke(ROOT, "POST", CHECKSUM, selector.clone(), 200);
    assert_eq!(unverified["state"], "unverified");
    assert_eq!(
        host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, selector.clone(), 200),
        unverified
    );
    let proof = host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, selector.clone(), 200);
    assert_eq!(proof["parts"], json!([GRAPH_PART, GRAPH_PART]));
    let mut second_part = selector.clone();
    second_part["part"] = json!(1);
    assert_eq!(
        host.invoke(ROOT, "POST", CHECKSUM_PART, second_part.clone(), 200)["turtle"],
        GRAPH
    );
    host.conn
        .execute(
            "UPDATE rdf_publication_parts SET turtle=?1 WHERE source='old-archive' AND part=1",
            ["<urn:s> <urn:p> <urn:x> .\n"],
        )
        .unwrap();
    assert_eq!(host.invoke(ROOT, "POST", CHECKSUM, selector, 200), proof);
    host.invoke(ROOT, "POST", CHECKSUM_PART, second_part, 409);
}

#[test]
fn staged_checksum_is_committed_when_the_index_quota_forces_prepared_payloads() {
    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute(
            "INSERT INTO rdf_index_revisions(id,destination,source,bytes,assertions)
         VALUES('full',?1,'quota',134217728,262144)",
            [DEST],
        )
        .unwrap();
    let (manifest, parts) = packed(GRAPH);
    let mut selector = json!({"destination":DEST,"source":"prepared"});
    let stage = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":"prepared","expected_version":0,"manifest":manifest,
        }),
        parts,
    );
    validate(&mut host, ROOT, &stage);
    host.invoke(ROOT, "POST", &format!("{stage}/commit"), Value::Null, 200);
    assert_eq!(host.conn.query_row(
        "SELECT count(*) FROM rdf_publications WHERE source='prepared' AND payload_stage IS NOT NULL",
        [], |row| row.get::<_, i64>(0),
    ).unwrap(), 1);
    let proof = host.invoke(ROOT, "POST", CHECKSUM, selector.clone(), 200);
    assert_eq!(proof["sha256"], GRAPH_DIGEST);
    selector["version"] = json!(1);
    selector["part"] = json!(0);
    assert_eq!(
        host.invoke(ROOT, "POST", CHECKSUM_PART, selector, 200)["turtle"],
        GRAPH
    );
}

#[test]
fn inline_checksum_cannot_be_reissued_for_different_bytes_at_the_same_version() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":DEST,"source":"inline-tamper","format":"turtle","content":GRAPH,
        }),
        200,
    );
    let selector = json!({"destination":DEST,"source":"inline-tamper","version":1});
    let committed = host.invoke(ROOT, "POST", CHECKSUM, selector.clone(), 200);
    host.conn
        .execute(
            "UPDATE import_graphs SET document=?1 WHERE source='inline-tamper'",
            ["<urn:s> <urn:p> <urn:x> .\n"],
        )
        .unwrap();
    assert_eq!(
        host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, selector.clone(), 200),
        committed
    );
    let mut part = selector;
    part["part"] = json!(0);
    host.invoke(ROOT, "POST", CHECKSUM_PART, part, 409);
}

#[test]
fn inline_legacy_checksum_cannot_bypass_a_verified_index() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":DEST,"source":"legacy-index","format":"turtle","content":GRAPH,
        }),
        200,
    );
    // Keep the verified index, but remove the checksum to simulate an old
    // installation whose inline document has diverged from that index.
    host.conn
        .execute_batch(
            "DELETE FROM rdf_committed_proofs WHERE source='legacy-index';
         UPDATE import_graphs SET document='<urn:s> <urn:p> <urn:x> .' || char(10)
         WHERE source='legacy-index';",
        )
        .unwrap();
    assert_eq!(
        host.conn
            .query_row(
                "SELECT count(*) FROM rdf_index_revisions WHERE source='legacy-index' AND ready=1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );
    let selector = json!({"destination":DEST,"source":"legacy-index","version":1});
    host.invoke(ROOT, "POST", CHECKSUM_BACKFILL, selector.clone(), 409);
    assert_eq!(
        host.invoke(ROOT, "POST", CHECKSUM, selector, 200)["state"],
        "unverified"
    );
}

#[test]
fn prepared_payload_replacement_fences_a_ready_stage() {
    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute(
            "INSERT INTO rdf_index_revisions(id,destination,source,bytes,assertions)
         VALUES('full',?1,'quota',134217728,262144)",
            [DEST],
        )
        .unwrap();
    let (manifest, parts) = packed(GRAPH);
    let stage = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":"replace-prepared","expected_version":0,"manifest":manifest,
        }),
        parts,
    );
    validate(&mut host, ROOT, &stage);
    host.conn.execute(
        "INSERT OR REPLACE INTO rdf_transfer_payload_parts(stage_id,part,turtle) VALUES(?1,0,?2)",
        [stage.strip_prefix("/imports/rdf-stage/").unwrap(), "<urn:s> <urn:p> <urn:x> .\n"],
    ).unwrap();
    host.invoke(ROOT, "POST", &format!("{stage}/commit"), Value::Null, 409);
}

#[test]
fn indexed_part_replacement_fences_an_in_progress_stage() {
    let mut host = Host::new();
    host.bootstrap();
    let (manifest, parts) = packed(GRAPH);
    let stage = upload(
        &mut host,
        ROOT,
        json!({
            "destination":DEST,"source":"replace-indexed","expected_version":0,"manifest":manifest,
        }),
        parts,
    );
    for _ in 0..2 {
        assert_eq!(
            host.invoke(ROOT, "POST", &format!("{stage}/advance"), Value::Null, 200)["validated"],
            false
        );
    }
    host.conn
        .execute(
            "INSERT OR REPLACE INTO rdf_part_content(digest,turtle) VALUES(?1,?2)",
            [GRAPH_PART, "<urn:s> <urn:p> <urn:x> .\n"],
        )
        .unwrap();
    validation_failure(&mut host, &stage, 409);
    host.invoke(ROOT, "POST", &format!("{stage}/commit"), Value::Null, 409);
}
