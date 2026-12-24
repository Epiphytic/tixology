use super::*;

#[test]
fn unified_search_indexes_rdf_ontologies_ranks_capabilities_and_enforces_scope() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"public-ticket","path":"/task/public/t1/","title":"Standby planning"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/public-ticket/comment",
        json!({"comment":"Check role_standby.py and supervisor custody notes."}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"secret-node","path":"/task/private/secret/","title":"Restricted node"}),
        201,
    );
    let ttl = r#"
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .

tx:standbySupervisor a tx:Capability ;
    rdfs:label "Supervise role standby queues" ;
    rdfs:comment "Coordinates standby workers and custody handoffs." ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/scripts/role_standby.py> ,
        <https://github.com/Epiphytic/tixology/blob/main/crates/agent-supervisor/src/custody.rs> .

tx:repositoryCodeSearch a tx:Capability ;
    rdfs:label "Search and rank local code symbols" ;
    rdfs:comment "Ontology code search finds functions and linked capabilities." ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/crates/cli/src/code_graph/search.rs> .

tx:restrictedCap a tx:Capability ;
    rdfs:label "Secret supervisor capability" ;
    rdfs:comment "Links to a restricted node." ;
    tx:evidence <urn:tixology:node:alpha:secret-node> ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/crates/agent-supervisor/src/secret.rs> .
"#;
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":"/spec/repository/",
            "source":"specification",
            "format":"turtle",
            "content":ttl,
        }),
        200,
    );
    // Grant reader access to /task/public/ and /spec/repository/ only.
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "reader-task",
            "root-task",
            CHILD,
            "/task/public/",
            &["read"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "reader-spec",
            "root-spec",
            CHILD,
            "/spec/repository/",
            &["read"],
        ),
        201,
    );

    // Querying by filename finds the capability ABOVE the ticket comment.
    let standby = host.invoke(
        CHILD,
        "POST",
        "/search",
        json!({"mode":"unified","query":"role_standby.py","limit":10}),
        200,
    );
    let hits = standby["hits"].as_array().unwrap();
    assert!(!hits.is_empty(), "expected ontology hit: {standby}");
    assert_eq!(hits[0]["kind"], "capability");
    assert_eq!(hits[0]["id"], "urn:tixology:repo:standbySupervisor");
    assert!(
        hits[0]["score"].as_u64().unwrap()
            > hits.iter().find(|h| h["kind"] == "comment").unwrap()["score"]
                .as_u64()
                .unwrap()
    );
    assert!(
        hits[0]["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "integrations/agent-turn/scripts/role_standby.py")
    );

    // Scoped /spec/repository/ search returns ontology hits for camelCase / prose terms.
    let code_search = host.invoke(
        CHILD,
        "POST",
        "/search",
        json!({
            "mode":"unified",
            "query":"ontology code search",
            "scope":{"path":"/spec/repository/"},
            "limit":10
        }),
        200,
    );
    assert_eq!(code_search["total"], 1, "{code_search}");
    assert_eq!(
        code_search["hits"][0]["id"],
        "urn:tixology:repo:repositoryCodeSearch"
    );

    // Zero-leak: restricted capability referencing unreadable node is hidden from CHILD.
    let supervisor = host.invoke(
        CHILD,
        "POST",
        "/search",
        json!({"mode":"unified","query":"supervisor","limit":20}),
        200,
    );
    let ids: Vec<&str> = supervisor["hits"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"urn:tixology:repo:standbySupervisor"),
        "{supervisor}"
    );
    assert!(
        !ids.contains(&"urn:tixology:repo:restrictedCap"),
        "{supervisor}"
    );

    // Private branch ontology is never visible to CHILD.
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":"/spec/private/",
            "source":"secret-spec",
            "format":"turtle",
            "content":r#"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .
tx:hiddenCap a tx:Capability ; rdfs:label "Supervisor private branch" ."#,
        }),
        200,
    );
    let after_private = host.invoke(
        CHILD,
        "POST",
        "/search",
        json!({"mode":"unified","query":"supervisor","limit":20}),
        200,
    );
    assert_eq!(after_private, supervisor);

    // Rebuild regenerates rdf_search_entities cleanly from rdf_assertions.
    host.conn
        .execute("DELETE FROM rdf_search_entities", [])
        .unwrap();
    host.invoke(OP, "POST", "/search/rebuild", json!({}), 200);
    let rebuilt = host.invoke(
        CHILD,
        "POST",
        "/search",
        json!({"mode":"unified","query":"role_standby.py","limit":10}),
        200,
    );
    assert_eq!(
        rebuilt["hits"][0]["id"],
        "urn:tixology:repo:standbySupervisor"
    );
}

#[test]
fn rdf_search_preserves_whole_file_links_beyond_512_bytes_and_supersedes_revisions() {
    let mut host = Host::new();
    host.bootstrap();
    let mut links = Vec::new();
    let mut expected_paths = Vec::new();
    for i in 1..=25 {
        let path = format!("crates/module-with-long-name-{i:02}/src/implementation_file_{i:02}.rs");
        links.push(format!(
            "<https://github.com/Epiphytic/tixology/blob/main/{path}>"
        ));
        expected_paths.push(path);
    }
    let ttl_v1 = format!(
        r#"
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .

tx:manyFilesCap a tx:Capability ;
    rdfs:label "Many linked files capability v1" ;
    rdfs:comment "Contains twenty-five linked source paths exceeding 512 bytes." ;
    tx:implementedBy {} .
"#,
        links.join(" , ")
    );
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":"/spec/repository/",
            "source":"specification",
            "format":"turtle",
            "content":ttl_v1,
        }),
        200,
    );

    // 25th file must be searchable and ZERO returned paths may be truncated.
    let res = host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"mode":"unified","query":"implementation_file_25.rs","limit":10}),
        200,
    );
    let hits = res["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1, "expected 25th file hit: {res}");
    assert_eq!(hits[0]["id"], "urn:tixology:repo:manyFilesCap");
    let files: Vec<&str> = hits[0]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(files.len(), 25, "expected all 25 whole paths: {files:?}");
    for path in &expected_paths {
        assert!(
            files.contains(&path.as_str()),
            "missing or truncated path {path} in {files:?}"
        );
    }

    // Supersession: republishing replaces the old assertions in unified search.
    let ttl_v2 = r#"
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .

tx:manyFilesCap a tx:Capability ;
    rdfs:label "Superseded capability v2" ;
    rdfs:comment "Fresh revision replacing previous paths." ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/crates/replacement/src/fresh.rs> .
"#;
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":"/spec/repository/",
            "source":"specification",
            "format":"turtle",
            "content":ttl_v2,
            "policy":"trust_import",
        }),
        200,
    );
    let old = host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"mode":"unified","query":"implementation_file_25.rs","limit":10}),
        200,
    );
    assert_eq!(old["total"], 0, "old revision leaked after supersede: {old}");
    let new = host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"mode":"unified","query":"fresh.rs","limit":10}),
        200,
    );
    assert_eq!(new["total"], 1, "new revision missing after supersede: {new}");
    assert_eq!(new["hits"][0]["title"], "Superseded capability v2");
}

#[test]
fn search_rebuild_mid_stage_preserves_open_stage_for_commit_and_discovery() {
    use tixology::rdf::packing::pack_v1;

    let mut host = Host::new();
    host.bootstrap();
    let ttl = r#"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .
tx:stagedRebuildCap a tx:Capability ;
    rdfs:label "Staged rebuild survival capability" ;
    rdfs:comment "Must remain searchable after mid-stage /search/rebuild and commit." ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/crates/domain/src/imports/rdf_index.rs> .
"#;
    let mut parts = Vec::new();
    let manifest = pack_v1(ttl, None, |part| {
        parts.push(part.to_vec());
        Ok(())
    })
    .unwrap();
    let manifest_hex: String = manifest
        .encode()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let begin = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-stage",
        json!({
            "destination":"/spec/repository/",
            "source":"specification",
            "expected_version":0,
            "manifest":manifest_hex,
        }),
        200,
    );
    let stage = begin["id"].as_str().unwrap();
    let route = format!("/imports/rdf-stage/{stage}");
    let req = Request {
        method: "POST".into(),
        route: format!("{route}/parts/0"),
        body: parts[0].clone(),
        principal: ROOT.into(),
        operator: host.operator.clone(),
        event_id: format!("{:064x}", host.event),
        valid_until: host.now + 60,
        now: host.now,
    };
    host.event += 1;
    let tx = host.conn.transaction().unwrap();
    let reply = tixology_domain::dispatch_federated_project(
        &Sql(&tx, None),
        &req,
        "alpha",
        req.now * 1_000_000,
        None,
        None,
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(reply.status, 200, "{:?}", reply.body);

    // Call /search/rebuild while the stage is still open (ready=0).
    host.invoke(OP, "POST", "/search/rebuild", json!({}), 200);

    // Advance until validated, then commit the open stage.
    for _ in 0..8 {
        let prog = host.invoke(
            ROOT,
            "POST",
            &format!("{route}/advance"),
            Value::Null,
            200,
        );
        if prog["validated"].as_bool().unwrap_or(false) {
            break;
        }
    }
    host.invoke(ROOT, "POST", &format!("{route}/commit"), Value::Null, 200);

    // Committed staged capability MUST be searchable!
    let found = host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"mode":"unified","query":"stagedRebuildCap","limit":10}),
        200,
    );
    assert_eq!(found["total"], 1, "staged source lost after mid-stage rebuild: {found}");
    assert_eq!(found["hits"][0]["id"], "urn:tixology:repo:stagedRebuildCap");
}
