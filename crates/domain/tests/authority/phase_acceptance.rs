use super::{Host, OP, ROOT, Request, Sql};
use serde_json::{Value, json};
use tixology_domain::{
    Failure, VerifiedPhaseIntegration, drain_watch_events, record_verified_phase_integration,
};

const OLD_REVISION: &str = "1111111111111111111111111111111111111111";
const REVISION: &str = "2222222222222222222222222222222222222222";
const MERGE: &str = "3333333333333333333333333333333333333333";
const NEXT_MERGE: &str = "4444444444444444444444444444444444444444";

fn verify(host: &mut Host, revision: &str, merge_commit: &str) -> Result<Value, Failure> {
    let request = Request {
        method: "POST".into(),
        route: "/trusted-fixture".into(),
        body: vec![],
        principal: ROOT.into(),
        event_id: format!("{:064x}", host.event),
        valid_until: host.now + 60,
        now: host.now,
        operator: OP.into(),
    };
    host.event += 1;
    let tx = host.conn.transaction().unwrap();
    let result = record_verified_phase_integration(
        &Sql(&tx, None),
        &request,
        host.now * 1_000_000,
        VerifiedPhaseIntegration {
            phase_id: "producer",
            revision,
            merge_commit,
        },
    );
    if result.is_ok() {
        tx.commit().unwrap();
    }
    result
}

#[test]
fn only_current_verified_merge_evidence_releases_default_phase_edges() {
    let mut host = Host::new();
    host.invoke(OP, "POST", "/bootstrap", json!({"recipient":ROOT}), 201);
    for phase in ["producer", "consumer"] {
        host.invoke(
            ROOT,
            "POST",
            "/phases",
            json!({"id":phase,"path":format!("/task/{phase}/")}),
            201,
        );
        host.invoke(
            ROOT, "POST", "/nodes",
            json!({"id":format!("{phase}-task"),"path":format!("/task/{phase}/task/"),"title":phase}), 201,
        );
        host.invoke(
            ROOT,
            "POST",
            &format!("/tasks/{phase}-task/accept"),
            json!({}),
            200,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/phases/consumer/prerequisites",
        json!({"phase":"producer"}),
        201,
    );
    let progress = |host: &mut Host, expected: Option<&str>, revision: &str, stage: &str| {
        host.invoke(
            ROOT, "POST", "/phases/producer/progress",
            json!({"expected_revision":expected,"revision":revision,"stage":stage,"evidence":"reviewed change"}),
            200,
        );
    };
    progress(&mut host, None, OLD_REVISION, "review_approved");
    assert_eq!(
        verify(&mut host, OLD_REVISION, MERGE).unwrap_err().status,
        409
    );
    let lease = host.invoke(
        ROOT,
        "POST",
        "/tasks/producer-task/claim",
        json!({"lease_seconds":60}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/producer-task/complete",
        json!({"token":lease["token"]}),
        200,
    );
    progress(&mut host, Some(OLD_REVISION), REVISION, "review_approved");

    let db = Sql(&host.conn, None);
    assert!(
        !drain_watch_events(&db)
            .unwrap()
            .iter()
            .any(|event| { event.id == "consumer-task" && event.status == "ready" })
    );
    assert_eq!(
        verify(&mut host, OLD_REVISION, MERGE).unwrap_err().status,
        409
    );
    assert_eq!(
        verify(&mut host, REVISION, MERGE).unwrap()["stage"],
        "verified_integration"
    );
    assert!(
        drain_watch_events(&Sql(&host.conn, None))
            .unwrap()
            .iter()
            .any(|event| { event.id == "consumer-task" && event.status == "ready" })
    );
    assert_eq!(
        verify(&mut host, REVISION, MERGE).unwrap()["stage"],
        "verified_integration"
    );
    assert_eq!(
        verify(&mut host, REVISION, NEXT_MERGE).unwrap_err().status,
        409
    );

    progress(&mut host, Some(REVISION), OLD_REVISION, "review_approved");
    progress(&mut host, Some(OLD_REVISION), REVISION, "review_approved");
    assert_eq!(
        verify(&mut host, REVISION, NEXT_MERGE).unwrap()["stage"],
        "verified_integration"
    );
    assert_eq!(
        verify(&mut host, REVISION, MERGE).unwrap_err().status,
        409,
        "an older proof must not match the current integration record",
    );
}

#[test]
fn standalone_and_explicit_acceptance_use_the_same_project_clock() {
    let mut host = Host::new();
    host.invoke(OP, "POST", "/bootstrap", json!({"recipient":ROOT}), 201);
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"standalone","path":"/task/standalone/","title":"Standalone"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/phases",
        json!({"id":"phase","path":"/task/phase/"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"scoped","path":"/task/phase/scoped/","title":"Scoped"}),
        201,
    );
    host.now += 1;
    let explicit = host.invoke(ROOT, "POST", "/tasks/scoped/accept", json!({}), 200);
    let standalone: i64 = host
        .conn
        .query_row(
            "SELECT accepted_at FROM nodes WHERE id = 'standalone'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(standalone, (host.now - 1) * 1_000_000);
    assert_eq!(explicit["accepted_at"], host.now * 1_000_000);
}

mod phase_directory;
