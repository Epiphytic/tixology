use super::*;

#[test]
#[ignore = "requires the disposable native binary"]
fn signed_managed_graph_observation_grants_are_independent_of_display_root() {
    let fixture = Fixture::new(0, 0);
    for (id, path) in [
        ("observations", "/task/observations/"),
        ("obs-reader", "/task/observations/obs-reader/"),
        ("obs-supervisor", "/task/observations/obs-supervisor/"),
        ("obs-operator", "/task/observations/obs-operator/"),
    ] {
        fixture.admin("/nodes", json!({"id":id,"path":path,"title":id}), 201);
    }
    let reporter = fixture.operator.public_key().unwrap();
    let now = epoch() * 1000;
    for tier in ["reader", "supervisor", "operator"] {
        let snapshot = json!({
            "version":1, "ticket":"inside", "observedAtMs":now, "edges":[
                {"from":"inside","to":format!("{tier}-assignment"),"kind":"assigned"}
            ],
            "nodes":[{"id":"inside","kind":"ticket"},{"id":format!("{tier}-assignment"),"kind":"assignment"}]
        });
        let task = format!("obs-{tier}");
        let accepted = fixture.admin(
            &format!("/tasks/{task}/comment"),
            json!({"comment":snapshot.to_string()}),
            200,
        );
        assert_eq!(accepted["owner"], reporter);
        assert_eq!(accepted["task_id"], task);
        assert_eq!(accepted["kind"], "comment");
    }
    let config = json!({
        "origin": fixture.origin, "project": PROJECT, "root":"phase", "reporter":reporter,
        "observation_prefix":"/task/observations/",
        "reader":"obs-reader", "supervisor":"obs-supervisor", "operator":"obs-operator"
    });
    let mut projection = fixture.projection();
    projection.pin_root("/task/phase/");
    projection.managed_graph = Some(
        managed_graph::Config::parse(
            &config.to_string(),
            &fixture.origin,
            PROJECT,
            "phase",
            "/task/phase/",
        )
        .unwrap(),
    );

    let display = |projection: &mut Projection| {
        projection
            .view("task/inside", |request| fixture.read(request))
            .unwrap()
    };
    assert!(display(&mut projection).get("managedGraph").is_none());
    let recipient = tixology_identity::jwt_principal(ISSUER, SUBJECT, PROJECT);
    for tier in ["reader", "supervisor"] {
        fixture.admin("/grants", json!({
            "id":format!("observation-{tier}"), "parent_id":"root-task",
            "branch":format!("/task/observations/obs-{tier}/"), "actions":["read"], "recipient":recipient
        }), 201);
        let response = fixture.request(
            Request::post(
                format!("/tasks/obs-{tier}/comment"),
                json!({"comment":"read grant cannot publish"}),
            ),
            &fixture.viewer,
            401,
        );
        assert!(response["error"].is_string());
        let page = fixture
            .read(Request::new(
                Method::GET,
                format!("/tasks/obs-{tier}/turns?after=0"),
                None,
            ))
            .unwrap();
        assert_eq!(page["updates"][0]["owner"], reporter);
        assert_eq!(page["updates"][0]["kind"], "comment");
        assert_eq!(page["cursor"], page["updates"][0]["sequence"]);
        assert!(page["next_cursor"].is_null());
        let result = display(&mut projection);
        assert_eq!(result["managedGraph"]["scope"], tier);
        assert_eq!(
            result["managedGraph"]["nodes"][1]["id"],
            format!("{tier}-assignment")
        );
        assert!(!result.to_string().contains("operator-assignment"));
    }
    let signed_reader = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 3)));
    fixture.admin(
        "/grants",
        json!({
            "id":"observation-signed-reader","parent_id":"root-task",
            "branch":"/task/observations/obs-reader/","actions":["read"],
            "recipient":signed_reader.public_key().unwrap()
        }),
        201,
    );
    let denied = fixture.request(
        Request::post(
            "/tasks/obs-reader/comment",
            json!({"comment":"signed read grant cannot publish"}),
        ),
        &signed_reader,
        403,
    );
    assert!(denied["error"].is_string());
    let forbidden = fixture.read(Request::new(
        Method::GET,
        "/tasks/obs-operator/turns?after=0",
        None,
    ));
    assert_eq!(forbidden, Err(404));
    fixture.admin("/grants/observation-supervisor/revoke", json!({}), 200);
    let result = display(&mut projection);
    assert_eq!(result["managedGraph"]["scope"], "reader");
    assert!(!result.to_string().contains("supervisor-assignment"));
    fixture.admin("/grants/observation-reader/revoke", json!({}), 200);
    assert!(display(&mut projection).get("managedGraph").is_none());
}
