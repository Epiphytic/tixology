mod common;

use common::{Project, pubkey};
use serde_json::json;

#[test]
fn references_are_owned_versioned_and_validated() {
    let project = Project::new();
    project.bootstrap();
    for id in ["first", "second"] {
        project.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id": id, "path": format!("/task/{id}/"), "title": id,
                "document": {"description": "Keep this field"},
            })),
            201,
        );
    }

    let jira = json!({"relation":"trackedAs","label":"Jira OPS-42",
        "target":"https://jira.example.invalid/browse/OPS-42"});
    let asana = json!({"relation":"relatedTo","label":"Asana rollout",
        "target":"https://app.asana.com/0/1/2"});
    let passage = json!({"relation":"cites","label":"Passage",
        "target":"urn:example:source","versionUri":"urn:example:source:v1",
        "selector":{"type":"line","rangeConvention":"inclusive",
            "sourceVersion":"urn:example:source:v1","value":"4-7"},
        "digest":{"algorithm":"sha256","covers":"selectedPassage","value":"abcd"}});
    let first = "/nodes/first/external-references";
    let second = "/nodes/second/external-references";
    let attach = |key, path, expected_version, reference: &serde_json::Value, status| {
        project.check(
            key,
            "POST",
            path,
            Some(json!({
                "expectedVersion":expected_version, "reference":reference,
            })),
            status,
        )
    };

    assert_eq!(
        project.check(1, "GET", first, None, 200),
        json!({"version":1,"externalReferences":[]})
    );
    for (index, reference) in [&jira, &asana, &passage].into_iter().enumerate() {
        attach(1, first, index + 1, reference, 200);
    }
    attach(1, second, 1, &jira, 200);
    attach(1, first, 1, &jira, 409);
    for (field, invalid) in [
        ("label", json!(" ")),
        ("relation", json!("tracks")),
        ("target", json!("/relative")),
        ("versionUri", json!("relative")),
    ] {
        let mut rejected = jira.clone();
        rejected[field] = invalid;
        attach(1, first, 4, &rejected, 400);
    }
    let mut oversized = jira.clone();
    oversized["label"] = json!("x".repeat(32 * 1024));
    attach(1, first, 4, &oversized, 400);
    assert_eq!(
        project.check(1, "GET", first, None, 200),
        json!({"version":4,"externalReferences":[jira,asana,passage]})
    );
    assert_eq!(
        project.check(1, "GET", second, None, 200),
        json!({"version":2,"externalReferences":[jira]})
    );

    project.check(1, "POST", "/grants", Some(json!({
        "id":"second-reader","parent_id":"root-task","recipient":pubkey(2),"tree":"task","branch":"/task/second/",
        "actions":["read"],"delegable":false,
    })), 201);
    project.check(2, "GET", first, None, 404);
    project.check(2, "GET", second, None, 200);
    attach(2, second, 2, &asana, 403);
    let node = project.check(1, "GET", "/nodes/first", None, 200);
    assert_eq!(node["document"]["description"], "Keep this field");
}

#[test]
fn claimed_references_follow_acknowledged_revisions() {
    let project = Project::new();
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"claimed", "path":"/task/claimed/", "title":"Claimed"})),
        201,
    );
    project.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"holder", "parent_id":"root-task", "recipient":pubkey(2),
            "branch":"/task/claimed/", "actions":["read","write","claim"],
        })),
        201,
    );
    let lease = project.check(
        2,
        "POST",
        "/tasks/claimed/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let route = "/nodes/claimed/external-references";
    let first = json!({"relation":"references","target":"urn:example:one","label":"One"});
    let second = json!({"relation":"references","target":"urn:example:two","label":"Two"});
    project.check(
        2,
        "POST",
        route,
        Some(json!({
            "expectedVersion":1,"reference":first,
        })),
        409,
    );
    let attached = project.check(
        2,
        "POST",
        route,
        Some(json!({
            "revision":lease["revision"],"leaseToken":lease["token"],"reference":first,
        })),
        200,
    );
    assert_eq!(attached["externalReferences"], json!([first]));
    project.check(
        1,
        "POST",
        route,
        Some(json!({
            "revision":lease["revision"],"reference":second,
        })),
        409,
    );
    let proposed = project.check(
        1,
        "POST",
        route,
        Some(json!({
            "revision":attached["revision"],"reference":second,
        })),
        200,
    );
    assert_eq!(proposed["externalReferences"], json!([first]));
    assert_eq!(
        proposed["pending_revision"]["task"]["document"]["externalReferences"],
        json!([first, second])
    );
    assert_eq!(
        project.check(2, "GET", route, None, 200)["externalReferences"],
        json!([first])
    );
    project.check(
        2,
        "POST",
        "/tasks/claimed/ack",
        Some(json!({
            "revision":proposed["pending_revision"]["revision"],"token":lease["token"],
        })),
        200,
    );
    assert_eq!(
        project.check(2, "GET", route, None, 200)["externalReferences"],
        json!([first, second])
    );
}

#[test]
fn specification_references_issue_no_requests_to_targets() {
    use std::{io::ErrorKind, net::TcpListener};

    let sink = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    sink.set_nonblocking(true).unwrap();
    let source = format!("http://{}/passage", sink.local_addr().unwrap());
    let project = Project::new();
    project.bootstrap();
    for (id, relation) in [("project", "references"), ("adr", "cites")] {
        project.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":id, "path":format!("/spec/{id}/"), "title":id,
            })),
            201,
        );
        let route = format!("/nodes/{id}/external-references");
        for version in 1..=2 {
            let reference = json!({
                "relation":relation, "target":source, "label":format!("Passage {version}"),
                "versionUri":format!("{source}?version={version}"),
            });
            project.check(
                1,
                "POST",
                &route,
                Some(json!({
                    "expectedVersion":version, "reference":reference,
                })),
                200,
            );
        }
        assert_eq!(
            project.check(1, "GET", &route, None, 200)["externalReferences"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    let body = br#"{"mode":"forest"}"#;
    let route = "/exports/turtle";
    let header = project.signed(1, "POST", route, body);
    let (status, exported) = project.send("POST", route, body, Some(&header));
    assert_eq!(status, 200, "{exported}");
    assert!(exported.contains(&source));
    assert_eq!(sink.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}
