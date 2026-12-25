use std::fmt::Write;

use tixology_identity::{
    NostrSigner,
    client::{Operation, Request},
};

#[test]
fn portable_browser_request_matches_native_wire() {
    let request = Request::new(
        "https://dashboard.example",
        "demo",
        Operation::Pair {
            invitation_id: "11".repeat(16),
            secret: "22".repeat(32),
        },
    )
    .unwrap();
    let expected_body = format!(
        r#"{{"invitation_id":"{}","secret":"{}"}}"#,
        "11".repeat(16),
        "22".repeat(32)
    );
    assert_eq!(request.body(), expected_body.as_bytes());
    assert_eq!(
        request.url().as_str(),
        "https://dashboard.example/projects/demo/dashboard/invitations/pair"
    );
    let mut key = [0; 32];
    key[31] = 1;
    let signer = NostrSigner::new(&key).unwrap();
    let authorization = signer
        .sign(
            request.url().as_str(),
            request.method(),
            request.body(),
            1_700_000_000,
            "fixture",
            &[7; 32],
        )
        .unwrap();
    assert_eq!(
        authorization,
        include_str!("fixtures/browser-pair.header").trim_end()
    );

    let event = tixology_identity::verify(
        &authorization,
        request.url().as_str(),
        "POST",
        request.body(),
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(
        event.principal,
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    );
    let mut different = expected_body;
    write!(different, " ").unwrap();
    assert!(
        tixology_identity::verify(
            &authorization,
            request.url().as_str(),
            "POST",
            different.as_bytes(),
            1_700_000_000
        )
        .is_err()
    );
}

#[test]
fn browser_operations_reject_ambiguous_and_out_of_scope_inputs() {
    for origin in [
        "http://dashboard.example",
        "https://dashboard.example/base",
        "https://user@dashboard.example",
    ] {
        assert!(Request::new(origin, "p", Operation::Task { id: "task".into() }).is_err());
    }
    assert!(
        Request::new(
            "https://dashboard.example",
            "p",
            Operation::Task { id: "../x".into() }
        )
        .is_err()
    );
    assert!(
        Request::new(
            "https://dashboard.example",
            "p",
            Operation::Tasks {
                branch: "/spec/hidden/".into(),
                limit: 20,
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            "https://dashboard.example",
            "p",
            Operation::Tasks {
                branch: "/task/demo/".into(),
                limit: 101,
            }
        )
        .is_err()
    );
}

#[test]
fn rdf_reads_sign_only_fixed_project_routes_and_validated_bodies() {
    let cursor = "ab".repeat(32);
    for (action, route, body) in [
        (
            "find",
            "/imports/rdf-retrieval/find",
            serde_json::json!({"query":"release","page_size":64,"cursor":cursor}),
        ),
        (
            "follow",
            "/imports/rdf-retrieval/follow",
            serde_json::json!({"iri":"urn:root","predicate":null,"direction":"incoming","page_size":1}),
        ),
        (
            "explain",
            "/imports/rdf-retrieval/explain",
            serde_json::json!({"subject":"urn:root","predicate":"urn:p","object":"\"value\"","page_size":8}),
        ),
        (
            "neighborhood",
            "/imports/rdf-neighborhood",
            serde_json::json!({"root":"urn:root","predicates":["urn:p"],"direction":"both","depth":2,"page_size":16,"hash_only":true,"expected_sha256":cursor}),
        ),
        (
            "neighborhood",
            "/imports/rdf-neighborhood",
            serde_json::json!({"root":"urn:root","predicates":[],"direction":"outgoing","depth":0,"page_size":1,"cursor":cursor}),
        ),
    ] {
        let origin = "https://dashboard.example";
        let json = serde_json::to_string_pretty(&body).unwrap();
        let request = Request::new(origin, "demo", Operation::rdf(action, &json).unwrap()).unwrap();
        let url = format!("{origin}/projects/demo{route}");
        assert_eq!(request.url().as_str(), url);
        assert_eq!(request.method(), "POST");
        assert_eq!(request.body(), json.as_bytes());

        let mut key = [0; 32];
        key[31] = 1;
        let now = 1_700_000_000;
        let header = NostrSigner::new(&key)
            .unwrap()
            .sign(
                request.url().as_str(),
                request.method(),
                request.body(),
                now,
                "fixture",
                &[7; 32],
            )
            .unwrap();
        assert!(tixology_identity::verify(&header, &url, "POST", request.body(), now).is_ok());
        assert!(tixology_identity::verify(&header, &url, "POST", b"{}", now).is_err());
    }
}

#[test]
fn rdf_reads_reject_unexpected_fields_and_unbounded_inputs() {
    for (action, body) in [
        (
            "https://elsewhere.example",
            r#"{"query":"x","page_size":1}"#,
        ),
        ("../find", r#"{"query":"x","page_size":1}"#),
        (
            "find",
            r#"{"query":"x","page_size":1,"operation":"follow"}"#,
        ),
        ("find", r#"{"query":"x","page_size":1,"page_size":2}"#),
        ("find", r#"{"query":"x","page_size":0}"#),
        ("find", r#"{"query":"x","page_size":65}"#),
        ("find", r#"{"query":"x","page_size":"1"}"#),
        ("find", r#"{"query":"x","page_size":1,"scope":"/spec/"}"#),
        ("find", r#"{"query":"x"}"#),
        ("find", r#"["x",1]"#),
        ("find", "{"),
        (
            "follow",
            r#"{"iri":"urn:root","direction":"both","page_size":1}"#,
        ),
        (
            "neighborhood",
            r#"{"root":"urn:root","predicates":["urn:p"],"direction":"both","depth":3,"page_size":1}"#,
        ),
        (
            "neighborhood",
            r#"{"root":"urn:root","predicates":[],"direction":"both","depth":1,"page_size":1}"#,
        ),
        (
            "neighborhood",
            r#"{"root":"urn:root","predicates":[],"direction":"both","depth":0,"page_size":1,"cursor":null}"#,
        ),
    ] {
        assert!(Operation::rdf(action, body).is_err(), "{action}: {body}");
    }

    for body in [
        serde_json::json!({"query":"x".repeat(4097),"page_size":1}),
        serde_json::json!({"query":"x","page_size":1,"cursor":"a".repeat(65)}),
    ] {
        assert!(Operation::rdf("find", &body.to_string()).is_err());
    }
    let body = serde_json::json!({"subject":"urn:s","predicate":"urn:p","object":"<urn:o>","page_size":1,"citation_predicates":vec!["urn:c";17]});
    assert!(Operation::rdf("explain", &body.to_string()).is_err());
    let oversized = " ".repeat(512 * 1024) + r#"{"query":"x","page_size":1}"#;
    assert!(Operation::rdf("find", &oversized).is_err());

    let op = Operation::rdf("find", r#"{"query":"x","page_size":1}"#).unwrap();
    assert!(op.route("../demo").is_err());
}

#[test]
fn server_validated_rdf_reads_keep_the_original_body_and_fixed_route() {
    let body = r#" { "query": "a\u0062", "page_size": 1 } "#;
    let operation = Operation::rdf_for_server_validation("find", body).unwrap();
    let request = Request::new("https://dashboard.example", "demo", operation).unwrap();
    assert_eq!(
        request.url().as_str(),
        "https://dashboard.example/projects/demo/imports/rdf-retrieval/find",
    );
    assert_eq!(request.method(), "POST");
    assert_eq!(request.body(), body.as_bytes());
    assert!(Operation::rdf_for_server_validation("../find", body).is_err());
    assert!(Operation::rdf_for_server_validation("find", "[]").is_err());
    let oversized = format!("{body}{}", " ".repeat(512 * 1024));
    assert!(Operation::rdf_for_server_validation("find", &oversized).is_err());
}

#[test]
fn dashboard_status_task_and_phase_operations_validate_routes_and_bounds() {
    let origin = "https://dashboard.example";
    let status = Request::new(
        origin,
        "demo",
        Operation::DashboardStatus {
            scope: "/task/alpha/".into(),
            limit: 50,
        },
    )
    .unwrap();
    assert_eq!(status.method(), "POST");
    assert_eq!(
        status.url().as_str(),
        "https://dashboard.example/projects/demo/dashboard/status"
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(status.body()).unwrap(),
        serde_json::json!({"scope": "/task/alpha/", "limit": 50})
    );

    let task = Request::new(
        origin,
        "demo",
        Operation::DashboardTask {
            scope: "/task/alpha/".into(),
            id: "task-1".into(),
        },
    )
    .unwrap();
    assert_eq!(
        task.url().as_str(),
        "https://dashboard.example/projects/demo/dashboard/task"
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(task.body()).unwrap(),
        serde_json::json!({"scope": "/task/alpha/", "id": "task-1"})
    );

    let phase = Request::new(
        origin,
        "demo",
        Operation::DashboardPhase {
            scope: "/task/alpha/".into(),
            phase: "phase-a".into(),
            limit: 100,
        },
    )
    .unwrap();
    assert_eq!(
        phase.url().as_str(),
        "https://dashboard.example/projects/demo/dashboard/phase"
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(phase.body()).unwrap(),
        serde_json::json!({"scope": "/task/alpha/", "phase": "phase-a", "limit": 100})
    );

    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardStatus {
                scope: "/task/alpha".into(),
                limit: 10,
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardStatus {
                scope: "/task/alpha/".into(),
                limit: 0,
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardStatus {
                scope: "/task/alpha/".into(),
                limit: 101,
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardTask {
                scope: "/task/alpha/".into(),
                id: "../secret".into(),
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardPhase {
                scope: "/history/x/".into(),
                phase: "phase-a".into(),
                limit: 10,
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardPhase {
                scope: "/task/alpha/".into(),
                phase: "bad/id".into(),
                limit: 10,
            }
        )
        .is_err()
    );
    assert!(
        Request::new(
            origin,
            "demo",
            Operation::DashboardPhase {
                scope: "/task/alpha/".into(),
                phase: "phase-a".into(),
                limit: 101,
            }
        )
        .is_err()
    );
}
