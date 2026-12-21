mod common;

use common::{Project, nonce, pubkey};
use serde_json::{Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ROOT: u8 = 1;
const HUMAN: u8 = 2;
const DESKTOP: u8 = 3;
const LAPTOP: u8 = 4;
const DOWNSTREAM: u8 = 5;
const BRANCH: &str = "/task/contributor/";
const ACTIONS: &[&str] = &[
    "read",
    "write",
    "claim",
    "suggest",
    "approve",
    "secrets-manage",
];

fn grant(
    id: &str,
    parent: &str,
    recipient: u8,
    branch: &str,
    actions: &[&str],
    delegable: bool,
) -> Value {
    json!({"id":id,"parent_id":parent,"recipient":pubkey(recipient),"branch":branch,"actions":actions,"delegable":delegable})
}

fn issue(project: &Project, signer: u8, body: Value, expected: u16) -> Value {
    project.check(signer, "POST", "/grants", Some(body), expected)
}

fn fixture(project: &Project) {
    project.bootstrap();
    issue(
        project,
        ROOT,
        grant("human", "root-task", HUMAN, BRANCH, ACTIONS, true),
        201,
    );
    for (id, path) in [
        ("inside", "/task/contributor/nested/"),
        ("outside", "/task/contributor-other/"),
    ] {
        project.check(
            ROOT,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":path,"title":id})),
            201,
        );
    }
}

fn read_inside(project: &Project, signer: u8, expected: u16) {
    project.check(signer, "GET", "/nodes/inside", None, expected);
}

#[test]
fn local_delegation_scopes_independent_devices_and_descendants() {
    let project = Project::new();
    fixture(&project);
    read_inside(&project, DESKTOP, 404);
    issue(
        &project,
        HUMAN,
        grant("desktop", "human", DESKTOP, BRANCH, &["read"], false),
        201,
    );
    let full = issue(
        &project,
        HUMAN,
        grant("laptop", "human", LAPTOP, BRANCH, ACTIONS, true),
        201,
    );
    assert_eq!(full["issuer"], pubkey(HUMAN));
    assert_eq!(full["recipient"], pubkey(LAPTOP));
    assert_eq!(full["branch"], BRANCH);
    assert_eq!(full["delegable"], true);
    let actions = full["actions"].as_array().unwrap();
    assert_eq!(actions.len(), ACTIONS.len());
    assert!(
        ACTIONS
            .iter()
            .all(|action| actions.contains(&json!(action)))
    );
    read_inside(&project, DESKTOP, 200);
    read_inside(&project, LAPTOP, 200);
    for device in [DESKTOP, LAPTOP] {
        project.check(device, "GET", "/nodes/outside", None, 404);
    }
    let child = json!({"id":"device-write","path":"/task/contributor/device-write/","title":"Device write"});
    project.check(DESKTOP, "POST", "/nodes", Some(child.clone()), 403);
    project.check(LAPTOP, "POST", "/nodes", Some(child), 201);
    issue(
        &project,
        DESKTOP,
        grant(
            "no-redelegate",
            "desktop",
            DOWNSTREAM,
            BRANCH,
            &["read"],
            false,
        ),
        403,
    );
    issue(
        &project,
        LAPTOP,
        grant(
            "too-broad",
            "laptop",
            DOWNSTREAM,
            "/task/",
            &["read"],
            false,
        ),
        403,
    );
    issue(
        &project,
        LAPTOP,
        grant(
            "other-tree",
            "laptop",
            DOWNSTREAM,
            "/history/",
            &["append"],
            false,
        ),
        403,
    );
    issue(
        &project,
        LAPTOP,
        grant(
            "stolen-parent",
            "human",
            DOWNSTREAM,
            BRANCH,
            &["read"],
            false,
        ),
        403,
    );
    issue(
        &project,
        LAPTOP,
        grant(
            "child",
            "laptop",
            DOWNSTREAM,
            "/task/contributor/nested/",
            &["read"],
            false,
        ),
        201,
    );
    read_inside(&project, DOWNSTREAM, 200);

    for path in ["/grants/laptop/revoke", "/grants/human/revoke"] {
        project.check(DESKTOP, "POST", path, None, 403);
    }
    read_inside(&project, LAPTOP, 200);
    read_inside(&project, HUMAN, 200);
    let receipt = project.check(HUMAN, "POST", "/grants/laptop/revoke", None, 200);
    assert_eq!(receipt["id"], "laptop");
    assert!(receipt["revoked_at"].is_i64());
    read_inside(&project, LAPTOP, 404);
    read_inside(&project, DOWNSTREAM, 404);
    read_inside(&project, DESKTOP, 200);
    read_inside(&project, HUMAN, 200);
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn local_delegation_enforces_expiry_and_action_subset() {
    let project = Project::new();
    fixture(&project);
    let expiry = unix_seconds() + 3600;
    let mut read = grant("temporary", "human", DESKTOP, BRANCH, &["read"], true);
    read["expires_at"] = json!(expiry);
    issue(&project, HUMAN, read, 201);
    issue(
        &project,
        DESKTOP,
        grant(
            "no-write",
            "temporary",
            DOWNSTREAM,
            BRANCH,
            &["read", "write"],
            false,
        ),
        403,
    );
    let mut too_long = grant(
        "too-long",
        "temporary",
        DOWNSTREAM,
        BRANCH,
        &["read"],
        false,
    );
    too_long["expires_at"] = json!(expiry + 60);
    issue(&project, DESKTOP, too_long, 403);
    let receipt = issue(
        &project,
        DESKTOP,
        grant(
            "inherited-deadline",
            "temporary",
            DOWNSTREAM,
            BRANCH,
            &["read"],
            false,
        ),
        201,
    );
    assert_eq!(receipt["expires_at"], expiry);
    read_inside(&project, DESKTOP, 200);
    read_inside(&project, DOWNSTREAM, 200);
}

#[test]
#[ignore = "requires a disposable loopback origin and waits for a live grant to expire"]
fn live_grant_expiry_revokes_descendant_access() {
    let origin = std::env::var("TIXOLOGY_TEST_URL").unwrap();
    assert_loopback(&origin);
    let project = Project::new();
    fixture(&project);
    let expiry = unix_seconds() + 15;
    let mut read = grant("temporary", "human", DESKTOP, BRANCH, &["read"], true);
    read["expires_at"] = json!(expiry);
    issue(&project, HUMAN, read, 201);
    issue(
        &project,
        DESKTOP,
        grant(
            "inherited-deadline",
            "temporary",
            DOWNSTREAM,
            BRANCH,
            &["read"],
            false,
        ),
        201,
    );
    read_inside(&project, DESKTOP, 200);
    read_inside(&project, DOWNSTREAM, 200);

    let max_wait = Instant::now() + Duration::from_secs(17);
    while unix_seconds() < expiry {
        assert!(
            Instant::now() < max_wait,
            "fixture clock did not reach grant expiry"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    read_inside(&project, DESKTOP, 404);
    read_inside(&project, DOWNSTREAM, 404);
    read_inside(&project, HUMAN, 200);
    issue(
        &project,
        DESKTOP,
        grant(
            "after-expiry",
            "temporary",
            LAPTOP,
            BRANCH,
            &["read"],
            false,
        ),
        403,
    );
}

#[test]
#[ignore = "requires two separately launched disposable loopback origins"]
fn revocation_is_independent_per_origin() {
    let first = std::env::var("TIXOLOGY_TEST_URL").unwrap();
    let second = std::env::var("TIXOLOGY_TEST_SECOND_URL").unwrap();
    assert_ne!(first, second);
    assert_loopback(&first);
    assert_loopback(&second);
    let project = format!("/projects/test-{}", nonce());
    let first = Project(format!("{first}{project}"));
    let second = Project(format!("{second}{project}"));
    for origin in [&first, &second] {
        fixture(origin);
        issue(
            origin,
            HUMAN,
            grant("desktop", "human", DESKTOP, BRANCH, &["read"], false),
            201,
        );
        read_inside(origin, DESKTOP, 200);
    }
    let for_first = first.signed(DESKTOP, "GET", "/nodes/inside", b"");
    assert_eq!(
        second.send("GET", "/nodes/inside", b"", Some(&for_first)).0,
        401
    );
    first.check(HUMAN, "POST", "/grants/desktop/revoke", None, 200);
    read_inside(&first, DESKTOP, 404);
    read_inside(&second, DESKTOP, 200);
    second.check(HUMAN, "POST", "/grants/desktop/revoke", None, 200);
    read_inside(&second, DESKTOP, 404);
}

fn assert_loopback(origin: &str) {
    assert!(
        origin
            .strip_prefix("http://127.0.0.1:")
            .is_some_and(|port| port.parse::<u16>().is_ok()),
        "use a disposable loopback HTTP origin"
    );
}
