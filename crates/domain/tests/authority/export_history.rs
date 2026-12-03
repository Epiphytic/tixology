use super::*;

fn fixture() -> Host {
    let mut host = Host::new();
    host.conn
        .execute_batch(include_str!("../../../../migrations/0004_history.sql"))
        .unwrap();
    host.bootstrap();
    for (id, parent, scope) in [
        ("task", "root-task", "/task/"),
        ("spec", "root-spec", "/spec/visible/"),
        ("history", "root-history", "/history/visible/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, parent, CHILD, scope, &["read"]),
            201,
        );
    }
    host.conn
        .execute_batch(
            "
        INSERT INTO nodes(id,path,title) VALUES
            ('spec','/spec/visible/','Spec'), ('child','/spec/visible/child/','Child'),
            ('hidden-spec','/spec/hidden/','Hidden spec'),
            ('old','/history/visible/old/','Old'),
            ('tie-a','/history/visible/tie-a/','Tie A'),
            ('tie-z','/history/visible/tie-z/','Tie Z'),
            ('hidden','/history/hidden/','Hidden'),
            ('detached','/history/visible/detached/','Detached');
        INSERT INTO history_entries(id,kind,commit_hash,recorded_at) VALUES
            ('old','adr','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10),
            ('tie-a','adr','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',20),
            ('tie-z','adr','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',20),
            ('hidden','adr','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',30),
            ('detached','adr','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',40);
        INSERT INTO edges(from_id,to_id,kind,history_recorded_at) VALUES
            ('old','spec','records',10), ('tie-a','spec','records',20),
            ('tie-z','spec','records',20), ('tie-z','child','records',20),
            ('hidden','spec','records',30), ('tie-z','hidden-spec','records',20),
            ('detached','hidden-spec','records',40);
    ",
        )
        .unwrap();
    host
}

fn export(host: &mut Host, body: Value) -> Value {
    host.invoke(CHILD, "POST", "/exports/jsonld", body, 200)
}

fn ids(graph: &Value) -> Vec<&str> {
    graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap())
        .collect()
}

#[test]
fn history_is_ranked_after_grants_without_consuming_structural_depth() {
    let mut host = fixture();
    let mut body = json!({
        "mode":"neighborhood","roots":[{"id":"spec","depth":0}],"history_limit":1
    });
    let graph = export(&mut host, body.clone());
    assert_eq!(ids(&graph), ["spec", "tie-z"]);
    assert_eq!(
        graph["edges"],
        json!([{"from_id":"tie-z","to_id":"spec","kind":"records"}])
    );
    assert_eq!(
        graph["boundaries"],
        json!([{"id":"child","from_id":"spec","kind":"contains","direction":"outgoing"}])
    );

    body["roots"][0]["depth"] = json!(1);
    body["history_limit"] = json!(2);
    let graph = export(&mut host, body.clone());
    assert_eq!(ids(&graph), ["child", "spec", "tie-a", "tie-z"]);
    assert_eq!(
        graph["edges"],
        json!([
            {"from_id":"spec","to_id":"child","kind":"contains"},
            {"from_id":"tie-a","to_id":"spec","kind":"records"},
            {"from_id":"tie-z","to_id":"child","kind":"records"},
            {"from_id":"tie-z","to_id":"spec","kind":"records"}
        ])
    );
    assert_eq!(graph["boundaries"], json!([]));

    body["history_limit"] = json!(0);
    assert_eq!(ids(&export(&mut host, body.clone())), ["child", "spec"]);
    body["roots"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"old","depth":0}));
    assert_eq!(ids(&export(&mut host, body)), ["child", "old", "spec"]);
}

#[test]
fn forest_and_subtree_cap_history_across_the_structural_selection() {
    let mut host = fixture();
    let graph = export(&mut host, json!({"mode":"forest","history_limit":1}));
    assert_eq!(ids(&graph), ["child", "legacy", "spec", "tie-z"]);
    assert_eq!(graph["boundaries"], json!([]));

    let graph = export(
        &mut host,
        json!({"mode":"subtree","id":"spec","history_limit":1}),
    );
    assert_eq!(ids(&graph), ["child", "spec", "tie-z"]);
    assert_eq!(graph["boundaries"], json!([]));

    let graph = export(
        &mut host,
        json!({"mode":"subtree","id":"old","history_limit":0}),
    );
    assert_eq!(ids(&graph), ["old"]);
}

#[test]
fn uncapped_exports_preserve_legacy_history_and_hidden_roots_stay_hidden() {
    let mut host = fixture();
    host.conn
        .execute_batch(
            "
        INSERT INTO nodes(id,path,title) VALUES ('legacy-adr','/history/visible/legacy/','Legacy');
        INSERT INTO edges(from_id,to_id,kind) VALUES ('legacy-adr','spec','records');
    ",
        )
        .unwrap();
    let mut body = json!({"mode":"neighborhood","roots":[{"id":"spec","depth":1}]});
    assert_eq!(
        ids(&export(&mut host, body.clone())),
        ["child", "legacy-adr", "old", "spec", "tie-a", "tie-z"]
    );
    body["history_limit"] = json!(10);
    assert_eq!(
        ids(&export(&mut host, body)),
        ["child", "old", "spec", "tie-a", "tie-z"]
    );
    host.invoke(
        CHILD,
        "POST",
        "/exports/jsonld",
        json!({"mode":"neighborhood","roots":[{"id":"hidden","depth":0}],"history_limit":0}),
        404,
    );
}
