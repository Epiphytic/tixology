mod common;
use common::{Project, pubkey};
use serde_json::json;

#[test]
fn search_respects_scopes_and_history_is_explicit() {
    let p = Project::new();
    p.bootstrap();
    for (id, path, title) in [
        ("ref", "/spec/public/csv/", "Format guide"),
        ("hidden", "/spec/private/", "Comma private"),
        ("job", "/task/job/", "Comma task"),
    ] {
        p.check(1,"POST","/nodes",Some(json!({"id":id,"path":path,"title":title,"document":{"summary":"comma notation","aliases":["delimited"]}})),201);
    }
    for (id, parent, branch) in [
        ("visible", "root-spec", "/spec/public/"),
        ("log", "root-history", "/history/"),
    ] {
        p.check(1,"POST","/grants",Some(json!({"id":id,"parent_id":parent,"branch":branch,"recipient":pubkey(2),"actions":["read"]})),201);
    }
    let query = json!({"query":"delimited","limit":1});
    let hits = p.check(2, "POST", "/search", Some(query.clone()), 200);
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["id"], "ref");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    p.check(1,"POST","/history",Some(json!({"id":"approval","path":"/history/csv-approved/","kind":"approval","title":"Comma syntax approved","commit":commit,"affected":["ref"]})),201);
    let default = p.check(2, "POST", "/search", Some(json!({"query":"comma"})), 200);
    assert!(default.as_array().unwrap().iter().all(|n| n["id"] == "ref"));
    let historical = p.check(
        2,
        "POST",
        "/search",
        Some(json!({"query":"comma","include_history":true})),
        200,
    );
    assert!(
        historical
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == "approval")
    );
    let timeline = p.check(
        2,
        "POST",
        "/history/query",
        Some(json!({"affected":"ref","limit":1})),
        200,
    );
    assert_eq!(timeline["entries"][0]["id"], "approval");
    let capped = p.check(
        2,
        "POST",
        "/exports/jsonld",
        Some(json!({"mode":"subtree","id":"ref","history_limit":1})),
        200,
    );
    assert!(capped["@graph"].as_array().unwrap().iter().any(|n| {
        n["@id"]
            .as_str()
            .is_some_and(|iri| iri.ends_with(":approval"))
    }));
    let decision = p.check(2, "GET", "/history/approval", None, 200);
    assert_eq!(decision["commit"], commit);
    assert_eq!(decision["kind"], "approval");
}
