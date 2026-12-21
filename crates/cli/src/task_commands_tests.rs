use super::*;

#[test]
fn task_mutations_are_discoverable_and_parse_priority_endpoints() {
    for args in [
        &["create", "one", "Single tix", "--priority", "0"][..],
        &[
            "phase",
            "append",
            "delivery",
            "two",
            "Phase task",
            "--priority",
            "255",
        ][..],
        &["accept", "one"][..],
        &["priority", "255", "one", "two"][..],
        &["comments", "one", "--json"][..],
    ] {
        assert!(
            Options::try_parse_from(["tix"].into_iter().chain(args.iter().copied())).is_ok(),
            "{args:?}"
        );
    }
}

#[test]
fn task_shortcut_errors_point_to_supported_mutation_paths() {
    let args: Vec<_> = ["tix", "actions", "task-id"].map(Into::into).into();
    let failure = cli_matches(args.clone()).unwrap_err();
    assert!(
        nested_parse_hint(&failure, &args)
            .unwrap()
            .contains("tix actions list TASK")
    );
    let failure = cli_matches(["tix", "closeout"].map(Into::into).into()).unwrap_err();
    assert!(
        parse_hint(&failure)
            .unwrap()
            .contains("tix review closeout")
    );
}

#[test]
fn phase_list_and_accept_construct_their_ordinary_signed_routes() {
    let request = |args: &[&str]| {
        Options::try_parse_from(["tix"].into_iter().chain(args.iter().copied()))
            .unwrap()
            .command
            .request(&Credentials::Nostr(Zeroizing::new(String::new())))
            .unwrap()
    };
    let list = request(&["phase", "list"]);
    assert_eq!(list.method, Method::GET);
    assert_eq!(list.route, "/phases");
    assert_eq!(
        request(&["phase", "list", "--after", "delivery"]).route,
        "/phases?after=delivery"
    );
    let accepted = request(&["accept", "one"]);
    assert_eq!(accepted.method, Method::POST);
    assert_eq!(accepted.route, "/tasks/one/accept");
    assert_eq!(
        serde_json::from_slice::<Value>(accepted.body.as_ref().unwrap()).unwrap(),
        json!({})
    );
    let readmitted = request(&["accept", "one", "--expected-policy", "fingerprint"]);
    assert_eq!(
        serde_json::from_slice::<Value>(readmitted.body.as_ref().unwrap()).unwrap(),
        json!({"expected_policy":"fingerprint"})
    );
}
