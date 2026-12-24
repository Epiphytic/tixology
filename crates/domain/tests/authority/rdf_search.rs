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
