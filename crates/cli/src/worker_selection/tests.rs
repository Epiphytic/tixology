use super::*;

fn signer() -> Credentials {
    Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)))
}

fn request(args: &[&str]) -> Result<Request> {
    Options::try_parse_from(std::iter::once("tix").chain(args.iter().copied()))?
        .command
        .request(&signer())
}

#[test]
fn discovery_matches_public_labels_and_is_opt_in() {
    for args in [
        &["ready"][..],
        &["blocked"],
        &["why", "task"],
        &["claim", "task"],
    ] {
        let plain = request(args).unwrap();
        assert!(!plain.route.contains("worker_selection"));
        let flag = "--discover-worker-capabilities";
        let found = request(&[args, &[flag]].concat()).unwrap();
        let labels = json!({"host.os":env::consts::OS,"host.arch":env::consts::ARCH}).to_string();
        let manual = request(&[args, &["--worker-capabilities", &labels]].concat()).unwrap();
        assert_eq!(found.route, manual.route);
        assert!(found.body == manual.body);
        assert!(found.route != plain.route || found.body != plain.body);
        assert!(request(&[args, &[flag, "--worker-capabilities", "{}"]].concat()).is_err());
    }
    assert!(
        Options::try_parse_from(["tix", "claim-next", "--discover-worker-capabilities"]).is_ok()
    );
    assert!(
        Options::try_parse_from([
            "tix",
            "claim-next",
            "--capabilities",
            "--discover-worker-capabilities"
        ])
        .is_err()
    );
}

fn register(session: &str, worker: &str, ttl: &str) -> Result<Request> {
    request(&[
        "eligibility-policy",
        "register-session",
        session,
        "--worker",
        worker,
        "--branch",
        "/task/test/",
        "--policy-revision",
        "8",
        "--capabilities",
        "{}",
        "--ttl-seconds",
        ttl,
    ])
}

#[test]
fn administrator_attests_and_revokes_independent_sessions() {
    let session = "a".repeat(64);
    let worker = "b".repeat(64);
    let issuer = signer().public_key().unwrap();
    let grant = register(&session, &worker, "3600").unwrap();
    assert_eq!(grant.method, Method::PUT);
    assert_eq!(
        grant.route,
        format!("/eligibility-policy/sessions/{session}")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&grant.body.unwrap()).unwrap(),
        json!({"worker":worker,"branch":"/task/test/","policy_revision":8,"capabilities":{},"ttl_seconds":3600})
    );
    for (s, w) in [(&worker, &worker), (&issuer, &worker), (&session, &issuer)] {
        assert!(register(s, w, "60").is_err());
    }
    assert!(register(&session, &worker, "3601").is_err());
    let revoke = request(&["eligibility-policy", "revoke-session", &session]).unwrap();
    assert_eq!(revoke.route, format!("{}/revoke", grant.route));
    assert_eq!(revoke.method, Method::POST);
    assert!(revoke.body.is_none());
    assert!(request(&["eligibility-policy", "revoke-session", "wrong"]).is_err());
    assert!(request(&["eligibility-policy", "--rdf", "revoke-session", &session]).is_err());
    assert_eq!(
        request(&["eligibility-policy", "--rdf"]).unwrap().route,
        "/eligibility-policy/rdf"
    );
}

#[test]
fn session_setup_preserves_project_globals_and_explains_missing_grants() {
    let help = Options::try_parse_from(["tix", "eligibility-policy", "register-session", "--help"])
        .err()
        .unwrap()
        .to_string();
    assert!(help.contains("separate claim grants"));
    assert!(help.contains("Sign claims with the session key"));
    assert!(
        request(&[
            "--project",
            "demo",
            "eligibility-policy",
            "revoke-session",
            &"a".repeat(64)
        ])
        .is_ok()
    );
}
