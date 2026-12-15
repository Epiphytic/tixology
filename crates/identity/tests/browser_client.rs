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
