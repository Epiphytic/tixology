use super::super::*;

#[test]
fn phase_directory_filters_before_pagination_and_only_returns_visible_cursors() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("reader", "root-task", CHILD, "/task/team/", &["read"]),
        201,
    );
    for i in (0..=201).rev() {
        let branch = if i % 2 == 0 { "team" } else { "team-x" };
        host.conn
            .execute(
                "INSERT INTO workflow_phases(id,path) VALUES(?1,?2)",
                [format!("p{i:03}"), format!("/task/{branch}/p{i:03}/")],
            )
            .unwrap();
    }
    host.invoke(CHILD, "GET", "/phases/p001", Value::Null, 404);
    host.invoke(CHILD, "GET", "/phases/p002", Value::Null, 200);
    let profile = Cell::new((0, 0));
    let page = dispatch(
        &Sql(&host.conn, Some(&profile)),
        &Request {
            method: "GET".into(),
            route: "/phases".into(),
            body: vec![],
            principal: CHILD.into(),
            operator: OP.into(),
            event_id: format!("{:064x}", host.event),
            now: host.now,
            valid_until: 20,
        },
    )
    .unwrap()
    .body;
    let (queries, steps) = profile.get();
    eprintln!("202 registrations, 101 readable, 100 returned. {queries} queries, {steps} VM steps");
    assert!(queries < 10);
    let items: Vec<_> = (0..200)
        .step_by(2)
        .map(|i| json!({"id":format!("p{i:03}"),"path":format!("/task/team/p{i:03}/")}))
        .collect();
    assert_eq!(page, json!({"items":items,"next_after":"p198"}));
    assert_eq!(
        host.invoke(CHILD, "GET", "/phases?after=p198", Value::Null, 200),
        json!({"items":[{"id":"p200","path":"/task/team/p200/"}],"next_after":null})
    );
    assert_eq!(
        host.invoke(GRANDCHILD, "GET", "/phases", Value::Null, 200),
        json!({"items":[],"next_after":null})
    );
}

#[test]
fn phase_directory_rejects_malformed_cursors() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(ROOT, "GET", "/phases", json!({}), 400);
    for suffix in [
        "?",
        "?after=",
        "?after=a&after=b",
        "?after=/task/",
        "?unknown=x",
    ] {
        host.invoke(ROOT, "GET", &format!("/phases{suffix}"), Value::Null, 400);
    }
}
