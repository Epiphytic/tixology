use std::{
    cell::RefCell,
    collections::BTreeMap,
    future::Future,
    task::{Context, Poll, Waker},
};

use rusqlite::{Connection, params};
use tixology_identity::evidence::checks::{Statement, sign_run};
use tixology_ticket_archive::{
    ArchiveError, ArchiveKeyRing, ArchiveKeys,
    ci_log::{LogStore, LogWriter, Stream, verify_log},
};

use super::*;
use crate::authority::rdf_validation_tests::Sqlite;

const NOW: i64 = 1_767_225_661;

#[derive(Default)]
struct Archive(RefCell<BTreeMap<String, Vec<u8>>>);

impl LogStore for Archive {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError> {
        self.0.borrow_mut().entry(key.into()).or_insert(envelope);
        Ok(())
    }

    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
        let storage = self.0.borrow();
        let value = storage.get(key).ok_or(ArchiveError::Missing)?;
        if value.len() > limit {
            return Err(ArchiveError::Integrity);
        }
        Ok(value.clone())
    }

    async fn delete(&self, key: &str) -> Result<(), ArchiveError> {
        self.0.borrow_mut().remove(key);
        Ok(())
    }
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("in-memory archive unexpectedly yielded"),
    }
}

#[test]
fn sqlite_admission_requires_verified_archive_and_current_lease_and_replays_exact_receipt() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    db.0.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for migration in crate::MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    let secret = format!("{:064x}", 1);
    let signer = tixology_identity::public_key(&secret).unwrap();
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../docs/checks/examples.json")).unwrap();
    let mut check_request: CheckRequest =
        serde_json::from_value(fixture["request"].clone()).unwrap();
    check_request.ticket = "ticket".into();
    check_request.checks.truncate(1);
    let issued = (NOW - 50) * 1000;
    let expiry = (NOW + 50) * 1000;
    let dev = json!({"repository":"example/image","commit":"d".repeat(40),"version":"1","platform":"linux/amd64"});
    let image = format!("sha256:{}", "3".repeat(64));
    let run_id = "f".repeat(64);
    let scope = RunScope {
        project: check_request.project.clone(),
        ticket: check_request.ticket.clone(),
        revision: 1,
        run_id: run_id.clone(),
        attempt: 1,
        policy: check_request.policy_sha256.clone(),
        retain_until: (issued / 1000 + 100) as u64,
    };
    let store = Archive::default();
    let keys =
        ArchiveKeyRing::new(Some(1), [ArchiveKeys::new(1, [17; 32], [29; 32]).unwrap()]).unwrap();
    let (manifest, summary) = ready(async {
        let mut writer = LogWriter::new(&store, &keys, scope.clone(), vec![], 1).unwrap();
        writer
            .push(Stream::Stderr, b"error first\nerror final\n")
            .await
            .unwrap();
        writer.finish(true).await.unwrap()
    });
    let mut predicate = serde_json::to_value(&check_request).unwrap();
    let fields = predicate.as_object_mut().unwrap();
    for field in ["version", "state", "checks"] {
        fields.remove(field);
    }
    fields.extend(json!({
        "request_sha256":check_request.digest().unwrap(), "check":check_request.checks[0],
        "run_id":run_id, "attempt":1,
        "listener":"npub10xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqpkge6d",
        "generation":1, "container":"worker", "image":image, "devcontainer":dev,
        "started_at":"2026-01-01T00:00:30Z","stopped_at":"2026-01-01T00:01:00Z",
        "exit_code":0, "signal":null, "result_code":"passed",
        "archive":{"manifest":manifest.object.key,"sha256": ::hex::encode(manifest.sha256),"complete":true},
        "error_tail":summary.lines,"truncated":summary.truncated,"summary":"Completed.","review":null,
    }).as_object().unwrap().clone());
    let statement: Statement = serde_json::from_value(json!({
        "_type":"https://in-toto.io/Statement/v1",
        "predicateType":"https://tixology.org/check/v1",
        "subject":[{"name":manifest.object.key,"digest":{"sha256": ::hex::encode(manifest.sha256)}}],
        "predicate":predicate,
    })).unwrap();
    let assignment = json!({
        "listener_principal":signer,"issuer_principal":"b".repeat(64),"devcontainer":dev,"error_tail_limit":1,
        "signed":{"assignment":{"issued_at":issued,"request_sha256":check_request.digest().unwrap(),
                                 "binding":{"image":image}}},
    });
    db.0.execute(
        "INSERT INTO nodes(id,path,title) VALUES ('ticket','/task/ticket/','CI fixture')",
        [],
    )
    .unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_plans(digest,document) VALUES (?1,?2)",
        params![
            check_request.plan_sha256,
            json!({"execution":{"devcontainer":dev,"image":image,"error_tail_limit":1}})
                .to_string()
        ],
    )
    .unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_requests(request_id,task_id,revision,repository,head,tree,plan_digest,document)
         VALUES ('req-1','ticket',1,?1,?2,?3,?4,?5)",
        params![check_request.repository,check_request.head,check_request.tree,check_request.plan_sha256,
                serde_json::to_string(&check_request).unwrap()],
    ).unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_dispatch VALUES('req-1',0,'unit','operation',1)",
        [],
    )
    .unwrap();
    db.0.execute("INSERT INTO ticket_ci_listeners(id,principal,generation,document) VALUES ('fixture',?1,1,'{}')", [&signer]).unwrap();
    db.0.execute("INSERT INTO ticket_ci_runs(run_id,request_id,check_id,attempt) VALUES (?1,'req-1','unit',1)", [&run_id]).unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_assignments(run_id,listener_id,generation,sequence,expires_at,archive_retention_seconds,document)
         VALUES (?1,'fixture',1,1,?2,100,?3)", params![run_id,expiry,assignment.to_string()],
    ).unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_run_transitions VALUES (?1,1,'queued',0,?2),(?1,2,'leased',1,?2),(?1,3,'running',1,?2)",
        params![run_id,issued*1000],
    ).unwrap();
    let envelope =
        String::from_utf8(sign_run(&secret, &check_request, &statement).unwrap()).unwrap();
    let mut request = Request {
        method: "POST".into(),
        route: "/ci/receipts".into(),
        principal: signer.clone(),
        event_id: "a".repeat(64),
        now: NOW,
        valid_until: NOW + 60,
        operator: "b".repeat(64),
        body: json!({"run_id":run_id,"archive_key_version":1,"envelope":envelope})
            .to_string()
            .into_bytes(),
    };
    let upload = Request {
        method: "POST".into(),
        route: "/ci/log".into(),
        principal: signer.clone(),
        event_id: "c".repeat(64),
        now: NOW,
        valid_until: NOW + 60,
        operator: request.operator.clone(),
        body: json!({"action":"append","run_id":run_id,"generation":1,"position":0,
            "stream":"stderr","data":"ZXJyb3I="})
        .to_string()
        .into_bytes(),
    };
    let operation = Operation::new(&db, &upload, "example", NOW * 1_000_000);
    let unsupported =
        crate::dispatch_route(&operation, "/ci/log", &["ci", "log"], None).unwrap_err();
    assert_eq!(unsupported.status, 503);
    assert_eq!(
        prepare_log_upload(&db, &upload, "example", NOW * 1_000_000, None, &run_id, 1).unwrap(),
        (scope.clone(), 1),
    );
    assert_eq!(
        prepare_log_upload(&db, &upload, "example", expiry * 1000, None, &run_id, 1)
            .unwrap_err()
            .status,
        409,
    );
    let prepare_receipt =
        |request: &Request| prepare(&db, request, "example", NOW * 1_000_000, None);
    let pending = match prepare_receipt(&request).unwrap() {
        Preparation::Read(pending) => pending,
        Preparation::Replay(_) => panic!("no receipt exists"),
    };
    assert_eq!(pending.scope, scope);
    assert_eq!(pending.manifest, manifest);
    assert_eq!(
        admit(&db, &request, "example", NOW * 1_000_000, None, None)
            .err()
            .unwrap()
            .status,
        503
    );
    let proof = ready(verify_log(
        &store,
        &keys,
        &scope,
        &manifest,
        NOW as u64,
        1,
        |_| true,
    ))
    .unwrap();
    db.0.execute("UPDATE ticket_ci_listeners SET generation=2", [])
        .unwrap();
    assert_eq!(
        admit(
            &db,
            &request,
            "example",
            NOW * 1_000_000,
            None,
            Some(&proof)
        )
        .err()
        .unwrap()
        .status,
        409
    );
    db.0.execute("UPDATE ticket_ci_listeners SET generation=1", [])
        .unwrap();
    assert_eq!(
        admit(&db, &request, "example", expiry * 1000, None, Some(&proof))
            .err()
            .unwrap()
            .status,
        409
    );
    let operation = Operation::new(&db, &request, "example", NOW * 1_000_000);
    assert_ne!(
        operation.ci_dispatch_status("ticket", "req-1").unwrap()["state"],
        "passed"
    );
    db.0.execute_batch("BEGIN IMMEDIATE").unwrap();
    let receipt = admit(
        &db,
        &request,
        "example",
        NOW * 1_000_000,
        None,
        Some(&proof),
    )
    .unwrap();
    db.0.execute_batch("COMMIT").unwrap();
    assert_eq!(
        operation.ci_dispatch_status("ticket", "req-1").unwrap()["state"],
        "passed"
    );
    assert_eq!(
        admit(&db, &request, "example", NOW * 1_000_000, None, None)
            .unwrap()
            .body,
        receipt.body
    );
    db.0.execute(
        "INSERT INTO grants
         (id,parent_id,issuer,recipient,tree,branch,actions,expires_at,delegable,depth)
         VALUES ('ci-operator',NULL,'operator',?1,'task','/task/ticket/',3,NULL,0,1)",
        [&request.operator],
    )
    .unwrap();
    let supersede = Request {
        method: "POST".into(),
        route: "/tasks/ticket/ci/requests/req-1/supersede".into(),
        principal: request.operator.clone(),
        event_id: "d".repeat(64),
        now: NOW,
        valid_until: NOW + 60,
        operator: request.operator.clone(),
        body: b"{}".to_vec(),
    };
    crate::dispatch_project(&db, &supersede, "example", NOW * 1_000_000).unwrap();
    let superseded = operation.ci_dispatch_status("ticket", "req-1").unwrap();
    assert_eq!(superseded["state"], "superseded");
    assert_eq!(superseded["checks"][0]["state"], "passed");
    assert!(
        db.0.execute("UPDATE nodes SET task_open=0 WHERE id='ticket'", [])
            .is_err()
    );
    assert_eq!(
        admit(&db, &request, "example", NOW * 1_000_000, None, None)
            .unwrap()
            .body,
        receipt.body
    );
    db.0.execute(
        "INSERT INTO grants
        (id,parent_id,issuer,recipient,tree,branch,actions,expires_at,delegable,depth)
        VALUES ('ci-reader',NULL,'operator',?1,'task','/task/ticket/',1,NULL,0,1)",
        [&signer],
    )
    .unwrap();
    let mut read = Request {
        method: "GET".into(),
        route: format!("/tasks/ticket/ci/requests/req-1/runs/{run_id}/logs"),
        principal: signer.clone(),
        event_id: "9".repeat(64),
        now: NOW,
        valid_until: NOW + 60,
        operator: request.operator.clone(),
        body: Vec::new(),
    };
    let log_page =
        crate::ticket_ci_read::prepare(&db, &read, "example", NOW * 1_000_000, None).unwrap();
    assert_eq!(log_page.scope, scope);
    assert_eq!(log_page.manifest, manifest);
    assert_eq!(
        crate::dispatch_project(&db, &read, "example", NOW * 1_000_000)
            .unwrap_err()
            .status,
        503
    );
    read.principal = "reader-without-grant".into();
    assert_eq!(
        crate::dispatch_project(&db, &read, "example", NOW * 1_000_000)
            .unwrap_err()
            .status,
        404
    );
    read.principal = signer.clone();
    for attempt in 2..=123 {
        let alternate = format!("{attempt:064x}");
        db.0.execute(
            "INSERT INTO ticket_ci_runs(run_id,request_id,check_id,attempt)
            VALUES (?1,'req-1','unit',?2)",
            params![alternate, attempt],
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO ticket_ci_receipts
            SELECT ?1,envelope,archive_name,archive_sha256,verified_outcome,archive_key_version
            FROM ticket_ci_receipts WHERE run_id=?2",
            params![alternate, run_id],
        )
        .unwrap();
    }
    let mut seen = Vec::new();
    let mut after = 0;
    loop {
        read.route = format!("/tasks/ticket/ci/requests/req-1/runs?after={after}&limit=7");
        let page = crate::dispatch_project(&db, &read, "example", NOW * 1_000_000)
            .unwrap()
            .body;
        let rows = page["runs"].as_array().unwrap();
        assert!(rows.len() <= 7);
        for row in rows {
            assert!(row.get("envelope").is_none());
            seen.push(row["attempt"].as_u64().unwrap());
        }
        let Some(next) = page["next_cursor"].as_u64() else {
            break;
        };
        after = next;
    }
    assert_eq!(seen, (1..=123).collect::<Vec<_>>());
    let mut conflicting = read_input(&request).unwrap();
    conflicting.envelope.push(' ');
    request.body = json!({"run_id":run_id,"archive_key_version":1,"envelope":conflicting.envelope})
        .to_string()
        .into_bytes();
    assert_eq!(prepare_receipt(&request).err().unwrap().status, 409);
    request.principal = "0".repeat(64);
    assert_eq!(prepare_receipt(&request).err().unwrap().status, 403);
    read.route = "/tasks/ticket/ci/requests/merge-policy".into();
    let read_policy = || {
        crate::dispatch_project(&db, &read, "example", NOW * 1_000_000)
            .unwrap()
            .body
    };
    assert_eq!(read_policy()["profile_required"], true);
    assert_eq!(read_policy()["request"]["request_id"], "req-1");

    let unprofiled_digest = "1".repeat(64);
    let mut unprofiled = check_request.clone();
    unprofiled.request_id = "req-2".into();
    unprofiled.plan_sha256 = unprofiled_digest.clone();
    db.0.execute(
        "INSERT INTO ticket_ci_plans VALUES (?1,'{}')",
        [&unprofiled_digest],
    )
    .unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_requests(request_id,task_id,revision,repository,head,tree,plan_digest,document)
         VALUES ('req-2','ticket',1,?1,?2,?3,?4,?5)",
        params![unprofiled.repository,unprofiled.head,unprofiled.tree,unprofiled_digest,
                serde_json::to_string(&unprofiled).unwrap()],
    ).unwrap();
    assert_eq!(read_policy()["profile_required"], true);
    assert_eq!(read_policy()["request"]["request_id"], "req-2");
}

#[test]
fn supersede_profiled_ci_request_cancels_expired_attempt_and_replays() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in crate::MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    let run = "f".repeat(64);
    db.0.execute_batch(
        "INSERT INTO nodes(id,path,title) VALUES ('ticket','/task/ticket/','CI fixture');
         INSERT INTO grants
             (id,parent_id,issuer,recipient,tree,branch,actions,expires_at,delegable,depth)
             VALUES ('ci-operator',NULL,'operator','operator','task','/task/ticket/',3,NULL,0,1);
         INSERT INTO ticket_ci_plans VALUES ('plan','{\"execution\":{}}');
         INSERT INTO ticket_ci_requests(request_id,task_id,revision,repository,head,tree,plan_digest,document)
             VALUES ('req-1','ticket',1,'repo','head','tree','plan','{}');
         INSERT INTO ticket_ci_dispatch VALUES ('req-1',0,'unit','operation',1);
         INSERT INTO ticket_ci_listeners(id,principal,generation,document) VALUES ('fixture','listener',1,'{}');",
    ).unwrap();
    db.0.execute_batch(&format!(
        "INSERT INTO ticket_ci_runs(run_id,request_id,check_id,attempt) VALUES ('{run}','req-1','unit',1);
         INSERT INTO ticket_ci_run_transitions VALUES ('{run}',1,'queued',0,1),('{run}',2,'leased',1,1);
         INSERT INTO ticket_ci_assignments(run_id,listener_id,generation,sequence,expires_at,archive_retention_seconds,document)
             VALUES ('{run}','fixture',1,1,1,100,'{{}}');"
    )).unwrap();

    let mut request = Request {
        method: "POST".into(),
        route: "/tasks/ticket/ci/requests/req-1/supersede".into(),
        principal: "operator".into(),
        operator: "operator".into(),
        event_id: "a".repeat(64),
        now: NOW,
        valid_until: NOW + 60,
        body: b"{}".to_vec(),
    };
    let dispatch =
        |request: &Request| crate::dispatch_project(&db, request, "example", NOW * 1_000_000);
    request.body = b"{\"extra\":true}".to_vec();
    assert_eq!(dispatch(&request).unwrap_err().status, 400);
    request.body = b"{}".to_vec();
    let first = dispatch(&request).unwrap().body;
    assert!(first["superseded_at"].as_i64().unwrap() > 0);
    db.0.execute_batch(
        "INSERT INTO ticket_ci_requests(request_id,task_id,revision,repository,head,tree,plan_digest,document)
             VALUES ('req-2','ticket',1,'repo','head-2','tree','plan','{}');",
    ).unwrap();
    assert_eq!(dispatch(&request).unwrap().body, first);
    request.method = "GET".into();
    request.route = "/tasks/ticket/ci/requests/req-1/dispatch".into();
    let status = dispatch(&request).unwrap().body;
    assert_eq!(status["state"], "superseded");
    assert_eq!(status["superseded_at"], first["superseded_at"]);
    assert_eq!(status["checks"][0]["state"], "cancelled");

    // An expired attempt that is not already cancelled cannot be cancelled by the listener.
    let expired_run = "e".repeat(64);
    db.0.execute_batch(&format!(
        "INSERT INTO ticket_ci_dispatch VALUES ('req-2',0,'unit','operation-2',1);
         INSERT INTO ticket_ci_runs(run_id,request_id,check_id,attempt) VALUES ('{expired_run}','req-2','unit',1);
         INSERT INTO ticket_ci_run_transitions VALUES ('{expired_run}',1,'queued',0,1),('{expired_run}',2,'leased',1,1);
         INSERT INTO ticket_ci_assignments(run_id,listener_id,generation,sequence,expires_at,archive_retention_seconds,document)
             VALUES ('{expired_run}','fixture',1,2,1,100,'{{}}');"
    )).unwrap();
    request.method = "POST".into();
    request.route = "/ci/update".into();
    request.principal = "listener".into();
    request.event_id = "c".repeat(64);
    request.body = json!({"run_id":expired_run,"state":"cancelled","generation":1})
        .to_string()
        .into_bytes();
    assert_eq!(dispatch(&request).unwrap_err().status, 409);

    request.method = "POST".into();
    request.route = "/ci/update".into();
    request.principal = "listener".into();
    request.event_id = "b".repeat(64);
    request.body = json!({"run_id":run,"state":"cancelled","generation":1})
        .to_string()
        .into_bytes();
    assert_eq!(dispatch(&request).unwrap().body["state"], "cancelled");
    assert!(
        db.0.query_row(
            "SELECT cancellation_confirmed_at FROM ticket_ci_assignments WHERE run_id=?1",
            [&run],
            |row| row.get::<_, i64>(0)
        )
        .unwrap()
            > 0
    );
}
