use super::*;

const ROOT_IRI: &str = "urn:fixture:intake";
const RELATION: &str = "urn:fixture:related";
const TASK: &str = "aaa-linked-intake";
const LINKED_INTAKE: &str = "/tasks/aaa-linked-intake/intake/linked";

fn publish(host: &mut Host, destination: &str, source: &str, content: &str) {
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination": destination,
            "source": source,
            "format": "turtle",
            "content": content,
            "policy": "trust_import",
        }),
        200,
    );
}

#[test]
fn signed_linked_intake_negotiates_scoped_indexed_pages_without_changing_legacy_intake() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":"Linked RDF"}),
        201,
    );
    publish(
        &mut host,
        "/spec/repository/",
        "root-module",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:a> .\n\
         <urn:fixture:intake> <urn:fixture:related> <urn:fixture:b> .",
    );
    publish(
        &mut host,
        "/spec/project/",
        "leaf-module",
        "<urn:fixture:a> <urn:fixture:related> <urn:fixture:leaf> .\n\
         <urn:fixture:b> <urn:fixture:related> <urn:fixture:leaf> .\n\
         <urn:fixture:leaf> <urn:fixture:related> <urn:fixture:intake> .",
    );
    publish(
        &mut host,
        "/history/",
        "outside-intake",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:history-only> .\n\
         <urn:fixture:history-only> <urn:fixture:label> \"Outside project spec\" .",
    );
    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    assert_eq!(claim["task"]["id"], TASK);
    let legacy = host.invoke(
        ROOT,
        "GET",
        &format!("/tasks/{TASK}/intake"),
        Value::Null,
        200,
    );
    assert_eq!(legacy["project_ontologies"].as_array().unwrap().len(), 2);
    assert!(legacy.get("neighborhood").is_none());
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    host.conn
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "import_graphs" | "rdf_inline_claim_archive",
                column_name: "document",
                ..
            }
            | AuthAction::Read {
                table_name: "rdf_part_content",
                column_name: "turtle",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
    let mut input = json!({
        "root":ROOT_IRI,"predicates":[RELATION],"direction":"outgoing","depth":2,"page_size":1,
    });
    host.invoke(CHILD, "POST", LINKED_INTAKE, input.clone(), 404);
    let first = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
    assert_eq!(first["format"], "rdf-neighborhood-v1");
    assert_eq!(first["ticket"], TASK);
    assert_eq!(first["claim_id"], claim["claim_id"]);
    assert_eq!(first["generation"], claim["generation"]);
    assert_eq!(first["neighborhood"]["entities"][0]["iri"], ROOT_IRI);
    assert!(first["neighborhood"]["sha256"].is_null());
    let mut cursor = first["neighborhood"]["cursor"].clone();
    for expected in ["urn:fixture:a", "urn:fixture:b", "urn:fixture:leaf"] {
        assert!(cursor.is_string());
        input["cursor"] = cursor;
        let page = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
        assert_eq!(page["neighborhood"]["entities"][0]["iri"], expected);
        cursor = page["neighborhood"]["cursor"].clone();
    }
    assert!(cursor.is_null());
}

#[test]
fn linked_intake_cursor_pins_old_inline_heads_until_its_original_expiry() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":"Linked RDF"}),
        201,
    );
    publish(
        &mut host,
        "/spec/repository/",
        "moving",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:old> .\n\
         <urn:fixture:old> <urn:fixture:label> \"old\" .",
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    let input = json!({
        "root":ROOT_IRI,"predicates":[RELATION],"direction":"outgoing","depth":1,"page_size":1,
    });
    let linked = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
    let standalone = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-neighborhood",
        input.clone(),
        200,
    );
    let old_revision: String = host
        .conn
        .query_row(
            "SELECT id FROM rdf_index_revisions WHERE source='moving' AND version=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    publish(
        &mut host,
        "/spec/repository/",
        "moving",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:new> .\n\
         <urn:fixture:new> <urn:fixture:label> \"new\" .",
    );
    let mut linked_continuation = input.clone();
    linked_continuation["cursor"] = linked["neighborhood"]["cursor"].clone();
    let old_page = host.invoke(
        ROOT,
        "POST",
        LINKED_INTAKE,
        linked_continuation.clone(),
        200,
    );
    assert_eq!(
        old_page["neighborhood"]["entities"][0]["iri"],
        "urn:fixture:old"
    );
    let mut standalone_continuation = input.clone();
    standalone_continuation["cursor"] = standalone["cursor"].clone();
    host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-neighborhood",
        standalone_continuation,
        409,
    );
    let current = host.invoke(ROOT, "POST", LINKED_INTAKE, input, 200);
    assert_eq!(
        current["neighborhood"]["entities"][0]["statements"][0]["object"]["value"],
        "urn:fixture:new"
    );

    host.conn
        .execute(
            "UPDATE rdf_neighborhood_sessions SET expires_at=?1
         WHERE scope_key LIKE 'intake-v1:%' AND EXISTS (
             SELECT 1 FROM json_each(source_revisions) WHERE value=?2
         )",
            rusqlite::params![host.now, old_revision],
        )
        .unwrap();
    host.invoke(ROOT, "POST", LINKED_INTAKE, linked_continuation, 409);
    publish(
        &mut host,
        "/spec/repository/",
        "sweep",
        "<urn:fixture:other> <urn:fixture:label> \"advance cleanup\" .",
    );
    let remains: bool = host
        .conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM rdf_index_revisions WHERE id=?1)",
            [old_revision],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!remains);
}

#[test]
fn linked_intake_defaults_to_acknowledged_local_specification_before_indexed_project_subjects() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    for (id, path) in [
        (TASK, format!("/task/{TASK}/")),
        ("preferred-spec", "/spec/repository/preferred/".into()),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"kind":"references","from_id":TASK,"to_id":"preferred-spec"}),
        201,
    );
    publish(
        &mut host,
        "/spec/repository/",
        "defaults",
        "<urn:aaa:unrelated> <urn:fixture:label> \"other project subject\" .\n\
         <urn:tixology:node:alpha:preferred-spec> <urn:tixology:relation:references> <urn:fixture:default-leaf> .\n\
         <urn:fixture:default-leaf> <urn:fixture:label> \"linked\" .",
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    let result = host.invoke(ROOT, "POST", LINKED_INTAKE, json!({}), 200);
    let selection = &result["selection"];
    assert_eq!(selection["root"], "urn:tixology:node:alpha:preferred-spec");
    assert_eq!(
        selection["predicates"],
        json!(["urn:tixology:relation:references"])
    );
    assert_eq!(selection["depth"], 1);
    assert_eq!(selection["direction"], "outgoing");
    let entities = result["neighborhood"]["entities"].as_array().unwrap();
    assert_eq!(entities[0]["iri"], "urn:tixology:node:alpha:preferred-spec");
    assert_eq!(entities[1]["iri"], "urn:fixture:default-leaf");
}

#[test]
fn linked_intake_recognizes_an_indexed_named_project_subject_without_a_forest_link() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":TASK}),
        201,
    );
    publish(
        &mut host,
        "/spec/project/",
        "indexed-default",
        "<urn:fixture:project-root> <urn:fixture:label> \"Project root\" .",
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    let result = host.invoke(ROOT, "POST", LINKED_INTAKE, json!({}), 200);
    assert_eq!(result["selection"]["root"], "urn:fixture:project-root");
    assert_eq!(
        result["neighborhood"]["entities"][0]["iri"],
        "urn:fixture:project-root"
    );
}

#[test]
fn classifies_linked_intake_reads_without_exempting_neighboring_mutations() {
    assert!(tixology_domain::is_read_only("POST", LINKED_INTAKE));
    for invalid in [
        "/tasks/aaa-linked-intake/intake/linked/extra",
        "/tasks/aaa-linked-intake/claim",
        "/tasks//intake/linked",
    ] {
        assert!(!tixology_domain::is_read_only("POST", invalid));
    }
}

#[test]
fn linked_claim_cursors_have_their_own_capacity_and_are_fenced_by_generation() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":TASK}),
        201,
    );
    publish(
        &mut host,
        "/spec/repository/",
        "scoped-cursors",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:leaf> .\n\
         <urn:fixture:leaf> <urn:fixture:label> \"visible\" .",
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    host.conn.execute_batch(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<64)
         INSERT INTO rdf_neighborhood_sessions(
             id,actor,scope_key,query_key,source_revisions,initial_ranges,result_sha256,coverage_complete,expires_at)
         SELECT printf('other-%d',i),'unrelated','ordinary','other','[]','[]','other',1,400
         FROM n;",
    ).unwrap();
    let input = json!({
        "root":ROOT_IRI,"predicates":[RELATION],"direction":"outgoing","depth":1,"page_size":1
    });
    let mut first = Value::Null;
    for _ in 0..4 {
        let result = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
        if first.is_null() {
            first = result["neighborhood"]["cursor"].clone();
        }
    }
    host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 429);

    let mut continuation = input.clone();
    continuation["cursor"] = first;
    host.invoke(ROOT, "POST", LINKED_INTAKE, continuation.clone(), 200);
    host.conn
        .execute(
            "UPDATE task_leases SET generation=lower(hex(randomblob(32))) WHERE task_id=?1",
            [TASK],
        )
        .unwrap();
    host.invoke(ROOT, "POST", LINKED_INTAKE, continuation, 409);
    host.invoke(ROOT, "POST", LINKED_INTAKE, input, 200);
}

#[test]
fn claim_next_negotiates_linked_live_intake_without_reloading_graph_bytes() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":TASK}),
        201,
    );
    publish(
        &mut host,
        "/spec/project/",
        "negotiated",
        "<urn:fixture:project-root> <urn:fixture:label> \"Project root\" .",
    );
    let legacy = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    assert_eq!(
        legacy["intake"]["project_ontologies"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    host.conn
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "import_graphs" | "rdf_inline_claim_archive",
                column_name: "document",
                ..
            }
            | AuthAction::Read {
                table_name: "rdf_part_content" | "rdf_stage_parts" | "rdf_publication_parts",
                column_name: "turtle",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
    let linked = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90,"linked_intake":true}),
        200,
    );
    assert_eq!(linked["claim_id"], legacy["claim_id"]);
    assert_eq!(linked["revision"], legacy["revision"]);
    assert_eq!(linked["context"]["rules"], legacy["context"]["rules"]);
    assert_eq!(linked["context"]["project_ontologies"], json!([]));
    assert_eq!(linked["intake"]["format"], "rdf-neighborhood-v1");
    assert_eq!(
        linked["intake"]["neighborhood"]["entities"][0]["iri"],
        "urn:fixture:project-root"
    );
}

#[test]
fn linked_default_rechecks_at_most_64_candidates_in_each_source() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        (TASK, format!("/task/{TASK}/")),
        ("hidden-root", "/task/other/".into()),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        json!({"id":"linked-reader-task","parent_id":"root-task","branch":format!("/task/{TASK}/"),
               "recipient":CHILD,"actions":["read","claim"],"delegable":false}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        json!({"id":"linked-reader-spec","parent_id":"root-spec","branch":"/spec/repository/",
               "recipient":CHILD,"actions":["read"],"delegable":false}),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );

    for (hidden, expected_status) in [(63, 200), (64, 429), (128, 429)] {
        let graph = (0..hidden).map(|row| format!(
            "<urn:aaa:hidden:{row:04}> <urn:fixture:edge> <urn:tixology:node:alpha:hidden-root> .\n"
        )).chain(["<urn:zzz:visible> <urn:fixture:label> \"visible\" .".to_owned()])
            .collect::<String>();
        publish(
            &mut host,
            "/spec/repository/",
            "default-root-budget",
            &graph,
        );
        let result = host.invoke(CHILD, "POST", LINKED_INTAKE, json!({}), expected_status);
        if expected_status == 200 {
            assert_eq!(result["selection"]["root"], "urn:zzz:visible");
        } else {
            assert!(result["error"].as_str().unwrap().contains("explicit root"));
        }
    }

    let explicit = host.invoke(
        CHILD,
        "POST",
        LINKED_INTAKE,
        json!({"root":"urn:zzz:visible","depth":0}),
        200,
    );
    assert_eq!(
        explicit["neighborhood"]["entities"][0]["iri"],
        "urn:zzz:visible"
    );
}

#[test]
fn negotiated_fresh_claim_pins_rules_without_loading_rdf_payloads() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        (TASK, format!("/task/{TASK}/")),
        ("pinned-rule", "/spec/rules/pinned/".into()),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"kind":"references","from_id":TASK,"to_id":"pinned-rule"}),
        201,
    );
    publish(
        &mut host,
        "/spec/project/",
        "fresh-linked",
        "<urn:fixture:fresh> <urn:fixture:label> \"indexed RDF\" .",
    );

    host.conn
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "import_graphs" | "rdf_inline_claim_archive",
                column_name: "document",
                ..
            }
            | AuthAction::Read {
                table_name:
                    "rdf_part_content"
                    | "rdf_stage_parts"
                    | "rdf_publication_parts"
                    | "rdf_transfer_payload_parts",
                column_name: "turtle",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();

    let fresh = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90,"linked_intake":true}),
        200,
    );
    assert_eq!(fresh["resumed"], false);
    assert_eq!(fresh["context"]["rules"][0]["id"], "pinned-rule");
    assert_eq!(fresh["context"]["links_complete"], true);
    assert_eq!(fresh["intake"]["format"], "rdf-neighborhood-v1");
    assert_eq!(
        fresh["intake"]["neighborhood"]["entities"][0]["iri"],
        "urn:fixture:fresh"
    );
}

#[test]
fn linked_claim_archives_keep_distinct_vintages_across_head_changes() {
    const SOURCE: &str = "recreated";
    const DESTINATION: &str = "/spec/project/";
    const ORIGINAL: &str = "<urn:fixture:original> <urn:fixture:label> \"original\" .\n";
    const REPLACEMENT: &str = "<urn:fixture:replacement> <urn:fixture:label> \"replacement\" .\n";
    const RECREATED: &str = "<urn:fixture:recreated> <urn:fixture:label> \"recreated\" .\n";
    let mut host = Host::new();
    host.bootstrap();
    publish(&mut host, DESTINATION, SOURCE, ORIGINAL);

    let claim = |host: &mut Host, id: &str| {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":format!("/task/{id}/"),"title":id}),
            201,
        );
        host.invoke(
            ROOT,
            "POST",
            &format!("/tasks/{id}/claim"),
            json!({"lease_seconds":90,"linked_intake":true}),
            200,
        );
    };
    let context = |host: &mut Host, id: &str| {
        host.invoke(
            ROOT,
            "GET",
            &format!("/tasks/{id}/context"),
            Value::Null,
            200,
        )["project_ontologies"][0]
            .clone()
    };
    claim(&mut host, "vintage-original");
    claim(&mut host, "vintage-shared");
    assert_eq!(context(&mut host, "vintage-original")["turtle"], ORIGINAL);

    publish(&mut host, DESTINATION, SOURCE, REPLACEMENT);
    claim(&mut host, "vintage-replaced");
    assert_eq!(context(&mut host, "vintage-original")["turtle"], ORIGINAL);
    assert_eq!(context(&mut host, "vintage-shared")["turtle"], ORIGINAL);

    host.conn
        .execute(
            "DELETE FROM import_graphs WHERE destination=?1 AND source=?2",
            [DESTINATION, SOURCE],
        )
        .unwrap();
    publish(&mut host, DESTINATION, SOURCE, RECREATED);
    claim(&mut host, "vintage-recreated");

    assert_eq!(
        context(&mut host, "vintage-replaced")["turtle"],
        REPLACEMENT
    );
    let recreated = context(&mut host, "vintage-recreated");
    assert_eq!(recreated["version"], 1);
    assert_eq!(recreated["turtle"], RECREATED);
    assert_eq!(context(&mut host, "vintage-original")["turtle"], ORIGINAL);
    assert_eq!(
        host.conn
            .query_row(
                "SELECT count(*) FROM rdf_inline_claim_archive WHERE source=?1",
                [SOURCE],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        3
    );
    for (id, remaining) in [("vintage-shared", 3), ("vintage-original", 2)] {
        host.conn
            .execute(
                "DELETE FROM task_revision_context WHERE task_id=?1 AND kind='project_ontologies'",
                [id],
            )
            .unwrap();
        assert_eq!(
            host.conn
                .query_row(
                    "SELECT count(*) FROM rdf_inline_claim_archive WHERE source=?1",
                    [SOURCE],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            remaining
        );
    }
}

#[test]
fn negotiated_claim_reports_unindexed_links_and_keeps_direct_rules() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    for (id, path) in [
        (TASK, format!("/task/{TASK}/")),
        ("rule-unindexed", "/spec/rules/direct/".into()),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"kind":"references","from_id":TASK,"to_id":"rule-unindexed"}),
        201,
    );
    host.conn.execute(
        "INSERT INTO import_graphs(destination,source,document) VALUES('/spec/project/','unindexed',?1)",
        ["<urn:fixture:old> <urn:fixture:label> \"pending backfill\" .\n"],
    ).unwrap();

    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90,"linked_intake":true}),
        200,
    );
    assert_eq!(claim["context"]["rules"][0]["id"], "rule-unindexed");
    assert_eq!(claim["context"]["links_complete"], false);
    assert_eq!(
        claim["context"]["incomplete_link_sources"],
        json!([{
            "destination":"/spec/project/", "source":"unindexed", "version":1,
            "reason":"index_unavailable"
        }])
    );
    let page = host.invoke(
        ROOT,
        "GET",
        &format!("/tasks/{TASK}/context/linked"),
        Value::Null,
        200,
    );
    assert_eq!(
        page["incomplete_link_sources"],
        claim["context"]["incomplete_link_sources"]
    );
}

#[test]
fn negotiated_claim_marks_only_sources_above_the_link_budget_incomplete() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":TASK}),
        201,
    );
    for index in 0..65 {
        let id = format!("bounded-rule-{index:02}");
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":format!("/spec/rules/{id}/"),"title":id}),
            201,
        );
    }
    let lines: Vec<_> = (0..65).map(|index| format!(
        "<urn:tixology:node:alpha:bounded-rule-00> <urn:tixology:relation:references> <urn:tixology:node:alpha:bounded-rule-{index:02}> ."
    )).collect();
    let at_cap = lines[..64].join("\n");
    for index in 0..15 {
        publish(
            &mut host,
            "/spec/rules/",
            &format!("cap-{index:02}"),
            &at_cap,
        );
    }
    publish(&mut host, "/spec/rules/", "over-cap", &lines.join("\n"));

    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90,"linked_intake":true}),
        200,
    );
    assert_eq!(claim["context"]["links_complete"], false);
    assert_eq!(
        claim["context"]["incomplete_link_sources"],
        json!([{
            "destination":"/spec/rules/", "source":"over-cap","version":1,"reason":"link_limit"
        }])
    );
}

#[test]
fn linked_claim_archive_changes_roll_back_with_failed_claims_and_writes() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":TASK}),
        201,
    );
    publish(
        &mut host,
        "/spec/project/",
        "rollback",
        "<urn:fixture:old> <urn:p> <urn:o> .",
    );
    let input = json!({"lease_seconds":90,"linked_intake":true});
    host.conn
        .execute_batch(
            "CREATE TRIGGER fail_pin AFTER INSERT ON task_revision_context
         BEGIN SELECT RAISE(ABORT, 'injected failed pin'); END;",
        )
        .unwrap();
    host.invoke(ROOT, "POST", "/tasks/claim-next", input.clone(), 500);
    let count_archives = |host: &Host| {
        host.conn
            .query_row("SELECT count(*) FROM rdf_inline_claim_archive", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(count_archives(&host), 0);
    host.conn.execute_batch("DROP TRIGGER fail_pin").unwrap();
    host.invoke(ROOT, "POST", "/tasks/claim-next", input, 200);
    assert_eq!(count_archives(&host), 1);

    host.conn
        .execute_batch(
            "CREATE TRIGGER fail_import AFTER UPDATE OF document ON import_graphs
         BEGIN SELECT RAISE(ABORT, 'injected failed import'); END;",
        )
        .unwrap();
    host.invoke(ROOT, "POST", "/imports", json!({
        "destination":"/spec/project/","source":"rollback","format":"turtle","policy":"trust_import",
        "content":"<urn:fixture:new> <urn:p> <urn:o> ."
    }), 500);
    let raw: Option<String> = host
        .conn
        .query_row(
            "SELECT document FROM rdf_inline_claim_archive WHERE source='rollback'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(raw.is_none());
    let context = host.invoke(
        ROOT,
        "GET",
        &format!("/tasks/{TASK}/context"),
        Value::Null,
        200,
    );
    assert_eq!(
        context["project_ontologies"][0]["turtle"],
        "<urn:fixture:old> <urn:p> <urn:o> .\n"
    );
}

#[test]
fn linked_archive_legacy_render_intersects_pinned_and_current_read_scope() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        (TASK, format!("/task/{TASK}/")),
        ("late-visible", "/spec/private/late/".into()),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    for (id, parent, path, actions) in [
        (
            "archive-task",
            "root-task",
            format!("/task/{TASK}/"),
            vec!["read", "claim"],
        ),
        (
            "archive-project",
            "root-spec",
            "/spec/project/".into(),
            vec!["read"],
        ),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, parent, CHILD, &path, &actions),
            201,
        );
    }
    publish(
        &mut host,
        "/spec/project/",
        "scoped-archive",
        "<urn:fixture:scope> <urn:p> <urn:public> .\n\
         <urn:fixture:scope> <urn:p> <urn:tixology:node:alpha:late-visible> .",
    );
    let claim = host.invoke(
        CHILD,
        "POST",
        &format!("/tasks/{TASK}/claim"),
        json!({"lease_seconds":90,"linked_intake":true}),
        200,
    );

    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "archive-late",
            "root-spec",
            CHILD,
            "/spec/private/",
            &["read"],
        ),
        201,
    );
    let revision = claim["revision"].as_i64().unwrap();
    for route in [
        format!("/tasks/{TASK}/context"),
        format!("/tasks/{TASK}/revision/{revision}"),
    ] {
        let result = host.invoke(CHILD, "GET", &route, Value::Null, 200);
        let context = result.get("context").unwrap_or(&result);
        assert_eq!(
            context["project_ontologies"][0]["turtle"],
            "<urn:fixture:scope> <urn:p> <urn:public> .\n"
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/grants/archive-project/revoke",
        json!({}),
        200,
    );
    let result = host.invoke(
        CHILD,
        "GET",
        &format!("/tasks/{TASK}/revision/{revision}"),
        Value::Null,
        200,
    );
    assert_eq!(result["context"]["project_ontologies"], json!([]));
}

#[test]
fn unreadable_links_do_not_exhaust_the_link_budget() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        (TASK, format!("/task/{TASK}/")),
        ("source-rule", "/spec/rules/source/".into()),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    for (id, parent, path, actions) in [
        (
            "hidden-task",
            "root-task",
            format!("/task/{TASK}/"),
            vec!["read", "claim"],
        ),
        (
            "hidden-rules",
            "root-spec",
            "/spec/rules/".into(),
            vec!["read"],
        ),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, parent, CHILD, &path, &actions),
            201,
        );
    }
    let mut links = Vec::new();
    for index in 0..65 {
        let id = format!("private-{index:02}");
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":format!("/spec/private/{id}/"),"title":id}),
            201,
        );
        links.push(format!(
            "<urn:tixology:node:alpha:source-rule> <urn:tixology:relation:references> <urn:tixology:node:alpha:{id}> ."
        ));
    }
    publish(&mut host, "/spec/rules/", "hidden-links", &links.join("\n"));
    let claim = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90,"linked_intake":true}),
        200,
    );
    assert_eq!(claim["context"]["links_complete"], true);
    assert_eq!(claim["context"]["incomplete_link_sources"], json!([]));
}
