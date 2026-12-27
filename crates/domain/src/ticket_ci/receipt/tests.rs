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

#[test]
fn ci_queue_telemetry_tracks_capacity_platforms_and_wait() {
    use sha2::Digest as _;
    use tixology_identity::managed_authority::{
        Permission, Request as SignedAuthRequest, sign_request,
    };

    fn hex_to_npub(principal: &str) -> String {
        let bytes = ::hex::decode(principal).unwrap();
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("npub").unwrap(), &bytes).unwrap()
    }

    let db = Sqlite(Connection::open_in_memory().unwrap());
    db.0.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for migration in crate::MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }

    let op_secret = format!("{:064x}", 1);
    let op_pub = tixology_identity::public_key(&op_secret).unwrap();
    let op_npub = hex_to_npub(&op_pub);
    let l1_secret = format!("{:064x}", 2);
    let l1_pub = tixology_identity::public_key(&l1_secret).unwrap();
    let l1_npub = hex_to_npub(&l1_pub);
    let l2_secret = format!("{:064x}", 3);
    let l2_pub = tixology_identity::public_key(&l2_secret).unwrap();
    let l2_npub = hex_to_npub(&l2_pub);
    let l3_secret = format!("{:064x}", 4);
    let l3_pub = tixology_identity::public_key(&l3_secret).unwrap();
    let l3_npub = hex_to_npub(&l3_pub);

    let event_seq = std::cell::Cell::new(0u64);
    let call = |now: i64, principal: &str, method: &str, route: &str, body: Option<Value>| {
        let next = event_seq.get() + 1;
        event_seq.set(next);
        let request = Request {
            method: method.into(),
            route: route.into(),
            principal: principal.into(),
            operator: op_pub.clone(),
            event_id: format!("{next:064x}"),
            now,
            valid_until: now + 60,
            body: body
                .map(|value| serde_json::to_vec(&value).unwrap())
                .unwrap_or_default(),
        };
        crate::dispatch_project(&db, &request, "ci-telemetry", now * 1_000_000)
    };

    let sign_claim = |assignment: &Value, listener_secret: &str, listener_pub: &str| {
        let binding = &assignment["binding"];
        // Preserve the CI-06 struct field order (serde_json::Value sorts keys alphabetically).
        let canonical_assignment = format!(
            "{{\"listener\":{},\"actor\":{},\"audience\":{},\"generation\":{},\"sequence\":{},\"run\":{},\"binding\":{{\"project\":{},\"policy_sha256\":{},\"check\":{},\"platform\":{},\"image\":{}}},\"request_sha256\":{},\"issued_at\":{},\"expires_at\":{}}}",
            assignment["listener"],
            assignment["actor"],
            assignment["audience"],
            assignment["generation"],
            assignment["sequence"],
            assignment["run"],
            binding["project"],
            binding["policy_sha256"],
            binding["check"],
            binding["platform"],
            binding["image"],
            assignment["request_sha256"],
            assignment["issued_at"],
            assignment["expires_at"],
        );
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"tixology/agentd/ci-assignment/v1\0");
        hasher.update(canonical_assignment.as_bytes());
        let env_digest: [u8; 32] = hasher.finalize().into();
        let grant_digest: [u8; 32] = sha2::Sha256::digest(b"ci-telemetry").into();
        let sign = |secret: &str, actor: &str| {
            sign_request(
                secret,
                SignedAuthRequest {
                    actor: actor.into(),
                    permission: Permission::Execute,
                    grant_digest,
                    envelope_digest: env_digest,
                },
            )
            .unwrap()
        };
        let ordered: Value = serde_json::from_str(&canonical_assignment).unwrap();
        json!({
            "assignment": ordered,
            "issuer": sign(&op_secret, &op_pub),
            "listener": sign(listener_secret, listener_pub),
        })
    };

    call(
        NOW,
        &op_pub,
        "POST",
        "/bootstrap",
        Some(json!({"recipient": op_pub})),
    )
    .unwrap();

    // Non-operator principal cannot read queue telemetry.
    assert_eq!(
        call(NOW, &l1_pub, "GET", "/ci/queue", None)
            .unwrap_err()
            .status,
        403
    );

    // Empty project baseline.
    let empty = call(NOW, &op_pub, "GET", "/ci/queue", None).unwrap().body;
    assert_eq!(empty["observed_at_ms"], NOW * 1000);
    assert_eq!(empty["listener_freshness_ms"], 60_000);
    assert_eq!(empty["project_capacity"], 32);
    assert_eq!(empty["active_leases"], 0);
    assert_eq!(empty["leased_checks"], 0);
    assert_eq!(empty["running_checks"], 0);
    assert_eq!(empty["cancellation_pending"], 0);
    assert_eq!(empty["available_capacity"], 32);
    assert_eq!(empty["queued_checks"], 0);
    assert!(empty["oldest_queued_at_ms"].is_null());
    assert!(empty["oldest_queued_wait_ms"].is_null());
    assert_eq!(empty["unknown_queued_wait_checks"], 0);
    assert_eq!(empty["listeners"], json!([]));
    assert_eq!(empty["platforms"], json!([]));

    let policy = "c".repeat(64);
    let image = format!("sha256:{}", "e".repeat(64));
    let exec = |platform: &str| {
        json!({
            "approval": "9".repeat(64),
            "devcontainer": {"repository":"example/image","commit":"d".repeat(40),"version":"1","platform":platform},
            "image": image,
            "error_tail_limit": 10,
        })
    };
    let make_plan = |platform: &str, checks: Value| {
        call(
            NOW,
            &op_pub,
            "POST",
            "/ci/plans",
            Some(json!({
                "repository":"example/code","head":"a".repeat(40),"tree":"b".repeat(40),
                "policy_sha256":policy,"execution_sha256":"d".repeat(64),
                "execution":exec(platform),"checks":checks,
            })),
        )
        .unwrap()
        .body["plan_sha256"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // Enroll three listeners across linux/amd64 (2 duplicate platform bindings), linux/arm64, darwin/arm64.
    let enroll = |now: i64,
                  id: &str,
                  principal: &str,
                  npub: &str,
                  generation: i64,
                  capacity: i64,
                  lease_seconds: i64,
                  bindings: Value| {
        call(
            now,
            &op_pub,
            "POST",
            "/ci/listeners",
            Some(json!({
                "id": id, "principal": principal, "npub": npub,
                "issuer_principal": op_pub, "issuer_npub": op_npub,
                "audience": "fixture-host", "generation": generation,
                "capacity": capacity, "lease_seconds": lease_seconds,
                "archive_retention_seconds": 600, "bindings": bindings,
            })),
        )
        .unwrap();
    };
    enroll(
        NOW,
        "l-amd64",
        &l1_pub,
        &l1_npub,
        1,
        2,
        60,
        json!([
            {"project":"ci-telemetry","policy_sha256":policy,"check":"c1","platform":"linux/amd64","image":image},
            {"project":"ci-telemetry","policy_sha256":policy,"check":"c2","platform":"linux/amd64","image":image},
        ]),
    );
    enroll(
        NOW,
        "l-arm64",
        &l2_pub,
        &l2_npub,
        1,
        1,
        60,
        json!([
            {"project":"ci-telemetry","policy_sha256":policy,"check":"c1","platform":"linux/arm64","image":image},
        ]),
    );
    enroll(
        NOW,
        "l-darwin",
        &l3_pub,
        &l3_npub,
        1,
        1,
        60,
        json!([
            {"project":"ci-telemetry","policy_sha256":policy,"check":"c1","platform":"darwin/arm64","image":image},
        ]),
    );

    // Fresh vs stale boundary: l-amd64 polls at NOW (fresh at NOW+59, stale at NOW+60).
    call(
        NOW,
        &l1_pub,
        "POST",
        "/ci/ready",
        Some(json!({"listener":"l-amd64","generation":1})),
    )
    .unwrap();
    // Set l-arm64 last_poll_at exactly to cutoff (NOW*1000 + 10_000 - 60_000) to confirm strict > check.
    db.0.execute(
        "UPDATE ticket_ci_listeners SET last_poll_at=?1 WHERE id='l-arm64'",
        params![(NOW + 10) * 1000 - 60_000],
    )
    .unwrap();

    let q_t0 = call(NOW + 10, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    let encoded = serde_json::to_string(&q_t0).unwrap();
    for secret_id in [
        &op_pub, &op_npub, &l1_pub, &l1_npub, &l2_pub, &l2_npub, &l3_pub, &l3_npub,
    ] {
        assert!(
            !encoded.contains(secret_id),
            "queue leaked identity {secret_id}"
        );
    }
    let plat = |q: &Value, name: &str| {
        q["platforms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["platform"] == name)
            .unwrap()
            .clone()
    };
    let p_amd = plat(&q_t0, "linux/amd64");
    assert_eq!(p_amd["enrolled_listeners"], 1);
    assert_eq!(p_amd["fresh_listeners"], 1);
    assert_eq!(p_amd["enrolled_capacity"], 2);
    assert_eq!(p_amd["fresh_capacity"], 2);
    assert_eq!(plat(&q_t0, "linux/arm64")["fresh_listeners"], 0);
    assert_eq!(plat(&q_t0, "darwin/arm64")["fresh_listeners"], 0);

    // Enqueue requests: 2 checks on amd64 at NOW+1, 1 check on arm64 at NOW+3, 1 check on darwin at NOW+4.
    let amd_plan = make_plan(
        "linux/amd64",
        json!([
            {"check_id":"c1","version":"1","kind":"command","argv":["true"]},
            {"check_id":"c2","version":"1","kind":"command","argv":["true"]},
        ]),
    );
    let amd_single = make_plan(
        "linux/amd64",
        json!([{"check_id":"c1","version":"1","kind":"command","argv":["true"]}]),
    );
    let arm_plan = make_plan(
        "linux/arm64",
        json!([{"check_id":"c1","version":"1","kind":"command","argv":["true"]}]),
    );
    let darwin_plan = make_plan(
        "darwin/arm64",
        json!([{"check_id":"c1","version":"1","kind":"command","argv":["true"]}]),
    );

    for (id, plan, checks, t) in [
        ("t-amd", &amd_plan, json!(["c1", "c2"]), NOW + 1),
        ("t-amd-extra", &amd_single, json!(["c1"]), NOW + 2),
        ("t-arm", &arm_plan, json!(["c1"]), NOW + 3),
        ("t-darwin", &darwin_plan, json!(["c1"]), NOW + 4),
    ] {
        call(
            t,
            &op_pub,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":format!("/task/{id}/"),"title":id})),
        )
        .unwrap();
        call(
            t,
            &op_pub,
            "POST",
            &format!("/tasks/{id}/ci/requests"),
            Some(json!({"revision":1,"plan_sha256":plan,"check_ids":checks})),
        )
        .unwrap();
    }

    // Legacy pre-0163 request with recorded_at = NULL increments unknown_queued_wait_checks.
    call(
        NOW + 5,
        &op_pub,
        "POST",
        "/nodes",
        Some(json!({"id":"t-legacy","path":"/task/t-legacy/","title":"legacy"})),
    )
    .unwrap();
    let legacy_req = call(
        NOW + 5,
        &op_pub,
        "POST",
        "/tasks/t-legacy/ci/requests",
        Some(json!({"revision":1,"plan_sha256":amd_single,"check_ids":["c1"]})),
    )
    .unwrap()
    .body["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    db.0.execute(
        "UPDATE ticket_ci_requests SET recorded_at=NULL WHERE request_id=?1",
        [&legacy_req],
    )
    .unwrap();

    // Unmapped pr_review check must be excluded from queued_checks.
    let review_plan = make_plan(
        "linux/amd64",
        json!([{
            "check_id":"review","version":"1","kind":"pr_review","pr":7,"base":"f".repeat(40),
            "diff_sha256":"1".repeat(64),"prompt_sha256":"2".repeat(64),
            "author":op_npub,"reviewer":l1_npub,"harness":"claude-code","model":"claude-opus-5-6","harness_version":"2.1.356",
        }]),
    );
    call(
        NOW + 5,
        &op_pub,
        "POST",
        "/nodes",
        Some(json!({"id":"t-review","path":"/task/t-review/","title":"review"})),
    )
    .unwrap();
    call(
        NOW + 5,
        &op_pub,
        "POST",
        "/tasks/t-review/ci/requests",
        Some(json!({"revision":1,"plan_sha256":review_plan,"check_ids":["review"]})),
    )
    .unwrap();

    // Superseded request leaves queued_checks immediately.
    call(
        NOW + 5,
        &op_pub,
        "POST",
        "/nodes",
        Some(json!({"id":"t-sup","path":"/task/t-sup/","title":"sup"})),
    )
    .unwrap();
    let sup_req = call(
        NOW + 5,
        &op_pub,
        "POST",
        "/tasks/t-sup/ci/requests",
        Some(json!({"revision":1,"plan_sha256":amd_single,"check_ids":["c1"]})),
    )
    .unwrap()
    .body["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    call(
        NOW + 6,
        &op_pub,
        "POST",
        &format!("/tasks/t-sup/ci/requests/{sup_req}/supersede"),
        Some(json!({})),
    )
    .unwrap();

    let q_queued = call(NOW + 10, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(q_queued["queued_checks"], 6); // 2 + 1 + 1 + 1 + 1(legacy), excluding review and superseded
    assert_eq!(q_queued["oldest_queued_at_ms"], (NOW + 1) * 1000);
    assert_eq!(q_queued["oldest_queued_wait_ms"], 9000);
    assert_eq!(q_queued["unknown_queued_wait_checks"], 1);
    assert_eq!(plat(&q_queued, "linux/amd64")["queued_checks"], 4);
    assert_eq!(
        plat(&q_queued, "linux/amd64")["unknown_queued_wait_checks"],
        1
    );
    assert_eq!(plat(&q_queued, "linux/arm64")["queued_checks"], 1);
    assert_eq!(plat(&q_queued, "darwin/arm64")["queued_checks"], 1);

    // Claim 2 checks on l-amd64 (capacity=2), move first to running.
    let o1 = call(
        NOW + 11,
        &l1_pub,
        "POST",
        "/ci/ready",
        Some(json!({"listener":"l-amd64","generation":1})),
    )
    .unwrap()
    .body;
    let a1 = o1["assignment"].clone();
    call(
        NOW + 11,
        &l1_pub,
        "POST",
        "/ci/claim",
        Some(sign_claim(&a1, &l1_secret, &l1_pub)),
    )
    .unwrap();
    call(
        NOW + 11,
        &l1_pub,
        "POST",
        "/ci/update",
        Some(json!({"run_id":a1["run"],"state":"running","generation":1})),
    )
    .unwrap();

    let o2 = call(
        NOW + 12,
        &l1_pub,
        "POST",
        "/ci/ready",
        Some(json!({"listener":"l-amd64","generation":1})),
    )
    .unwrap()
    .body;
    let a2 = o2["assignment"].clone();
    call(
        NOW + 12,
        &l1_pub,
        "POST",
        "/ci/claim",
        Some(sign_claim(&a2, &l1_secret, &l1_pub)),
    )
    .unwrap();

    // Upgrade l-amd64 to generation 2: prior-gen active leases still consume capacity.
    enroll(
        NOW + 13,
        "l-amd64",
        &l1_pub,
        &l1_npub,
        2,
        2,
        60,
        json!([
            {"project":"ci-telemetry","policy_sha256":policy,"check":"c1","platform":"linux/amd64","image":image},
            {"project":"ci-telemetry","policy_sha256":policy,"check":"c2","platform":"linux/amd64","image":image},
        ]),
    );
    assert!(
        call(
            NOW + 13,
            &l1_pub,
            "POST",
            "/ci/ready",
            Some(json!({"listener":"l-amd64","generation":2}))
        )
        .unwrap()
        .body["assignment"]
            .is_null()
    );

    // Operator cancels a1 without listener confirmation: capacity stays held and cancellation_pending increments.
    let t_amd_req = o1["request"]["request_id"].as_str().unwrap();
    call(
        NOW + 13,
        &op_pub,
        "POST",
        &format!(
            "/tasks/t-amd/ci/requests/{t_amd_req}/attempts/{}",
            a1["run"].as_str().unwrap()
        ),
        Some(json!({"state":"cancelled","generation":1})),
    )
    .unwrap();

    let q_active = call(NOW + 14, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(q_active["active_leases"], 2);
    assert_eq!(q_active["leased_checks"], 1);
    assert_eq!(q_active["running_checks"], 0);
    assert_eq!(q_active["cancellation_pending"], 1);
    let l1_row = q_active["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == "l-amd64")
        .unwrap()
        .clone();
    assert_eq!(l1_row["generation"], 2);
    assert_eq!(l1_row["active_leases"], 2);
    assert_eq!(l1_row["available_capacity"], 0);
    assert_eq!(l1_row["cancellation_pending"], 1);

    // Expire a2: it stops consuming capacity and re-enters queued_checks with eligible_at_ms = expires_at.
    let a2_expiry = a2["expires_at"].as_i64().unwrap();
    let after_a2 = a2_expiry / 1000 + 1;
    let q_expired = call(after_a2, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(q_expired["active_leases"], 0); // a1 also expired at NOW+71
    assert_eq!(q_expired["queued_checks"], 5); // t-amd c2(expired) + t-amd-extra + t-arm + t-darwin + t-legacy (t-amd c1 is cancelled)
    assert_eq!(q_expired["oldest_queued_at_ms"], (NOW + 2) * 1000);

    // Retryable receipt (timeout) re-enters queued_checks with unknown eligible_at_ms.
    let arm_offer = call(
        after_a2,
        &l2_pub,
        "POST",
        "/ci/ready",
        Some(json!({"listener":"l-arm64","generation":1})),
    )
    .unwrap()
    .body;
    let arm_run = arm_offer["assignment"]["run"].as_str().unwrap().to_owned();
    let arm_req = arm_offer["request"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    call(
        after_a2,
        &l2_pub,
        "POST",
        "/ci/claim",
        Some(sign_claim(&arm_offer["assignment"], &l2_secret, &l2_pub)),
    )
    .unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_receipts(run_id,envelope,archive_name,archive_sha256,verified_outcome,archive_key_version)
         VALUES (?1,'{}','v1/0','0','timeout',1)",
        [&arm_run],
    ).unwrap();
    let q_retry = call(after_a2 + 1, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(plat(&q_retry, "linux/arm64")["queued_checks"], 1);
    assert_eq!(
        plat(&q_retry, "linux/arm64")["unknown_queued_wait_checks"],
        1
    );
    assert!(plat(&q_retry, "linux/arm64")["oldest_queued_at_ms"].is_null());

    // Operator-authorized rerun of failed receipt re-enters queued_checks with eligible_at_ms = authorized_at / 1000.
    let darwin_offer = call(
        after_a2 + 1,
        &l3_pub,
        "POST",
        "/ci/ready",
        Some(json!({"listener":"l-darwin","generation":1})),
    )
    .unwrap()
    .body;
    let darwin_run = darwin_offer["assignment"]["run"]
        .as_str()
        .unwrap()
        .to_owned();
    let darwin_req = darwin_offer["request"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    call(
        after_a2 + 1,
        &l3_pub,
        "POST",
        "/ci/claim",
        Some(sign_claim(&darwin_offer["assignment"], &l3_secret, &l3_pub)),
    )
    .unwrap();
    db.0.execute(
        "INSERT INTO ticket_ci_receipts(run_id,envelope,archive_name,archive_sha256,verified_outcome,archive_key_version)
         VALUES (?1,'{}','v1/1','1','failed',1)",
        [&darwin_run],
    ).unwrap();
    let rerun_at = after_a2 + 5;
    call(
        rerun_at,
        &op_pub,
        "POST",
        &format!("/tasks/t-darwin/ci/requests/{darwin_req}/reruns"),
        Some(json!({"run_id":darwin_run})),
    )
    .unwrap();
    let q_rerun = call(rerun_at + 3, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(plat(&q_rerun, "darwin/arm64")["queued_checks"], 1);
    assert_eq!(
        plat(&q_rerun, "darwin/arm64")["oldest_queued_at_ms"],
        rerun_at * 1000
    );
    assert_eq!(
        plat(&q_rerun, "darwin/arm64")["oldest_queued_wait_ms"],
        3000
    );
    assert_eq!(
        plat(&q_rerun, "darwin/arm64")["unknown_queued_wait_checks"],
        0
    );
    let _ = arm_req;

    // Project-wide capacity saturation (PROJECT_CAPACITY = 32 across two capacity-20 listeners).
    let cap_db = Sqlite(Connection::open_in_memory().unwrap());
    cap_db.0.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for migration in crate::MIGRATIONS {
        cap_db.0.execute_batch(migration).unwrap();
    }
    let cap_seq = std::cell::Cell::new(0u64);
    let cap_call = |now: i64, principal: &str, method: &str, route: &str, body: Option<Value>| {
        let next = cap_seq.get() + 1;
        cap_seq.set(next);
        let request = Request {
            method: method.into(),
            route: route.into(),
            principal: principal.into(),
            operator: op_pub.clone(),
            event_id: format!("{next:064x}"),
            now,
            valid_until: now + 60,
            body: body
                .map(|value| serde_json::to_vec(&value).unwrap())
                .unwrap_or_default(),
        };
        crate::dispatch_project(&cap_db, &request, "ci-telemetry", now * 1_000_000)
    };
    cap_call(
        NOW,
        &op_pub,
        "POST",
        "/bootstrap",
        Some(json!({"recipient": op_pub})),
    )
    .unwrap();
    for (id, pubkey, npub, platform) in [
        ("cap-a", &l1_pub, &l1_npub, "linux/amd64"),
        ("cap-b", &l2_pub, &l2_npub, "linux/arm64"),
    ] {
        cap_call(NOW, &op_pub, "POST", "/ci/listeners", Some(json!({
            "id": id, "principal": pubkey, "npub": npub,
            "issuer_principal": op_pub, "issuer_npub": op_npub,
            "audience": "fixture-host", "generation": 1,
            "capacity": 20, "lease_seconds": 300,
            "archive_retention_seconds": 600,
            "bindings": [{"project":"ci-telemetry","policy_sha256":policy,"check":"c1","platform":platform,"image":image}],
        }))).unwrap();
    }
    let cap_amd_plan = cap_call(
        NOW,
        &op_pub,
        "POST",
        "/ci/plans",
        Some(json!({
            "repository":"example/code","head":"a".repeat(40),"tree":"b".repeat(40),
            "policy_sha256":policy,"execution_sha256":"d".repeat(64),
            "execution":exec("linux/amd64"),
            "checks":[{"check_id":"c1","version":"1","kind":"command","argv":["true"]}],
        })),
    )
    .unwrap()
    .body["plan_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let cap_arm_plan = cap_call(
        NOW,
        &op_pub,
        "POST",
        "/ci/plans",
        Some(json!({
            "repository":"example/code","head":"a".repeat(40),"tree":"b".repeat(40),
            "policy_sha256":policy,"execution_sha256":"d".repeat(64),
            "execution":exec("linux/arm64"),
            "checks":[{"check_id":"c1","version":"1","kind":"command","argv":["true"]}],
        })),
    )
    .unwrap()
    .body["plan_sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut first_run = None;
    for i in 0..20 {
        let task = format!("cap-a-{i}");
        cap_call(
            NOW,
            &op_pub,
            "POST",
            "/nodes",
            Some(json!({"id":task,"path":format!("/task/{task}/"),"title":task})),
        )
        .unwrap();
        cap_call(
            NOW,
            &op_pub,
            "POST",
            &format!("/tasks/{task}/ci/requests"),
            Some(json!({"revision":1,"plan_sha256":cap_amd_plan,"check_ids":["c1"]})),
        )
        .unwrap();
        let offer = cap_call(
            NOW,
            &l1_pub,
            "POST",
            "/ci/ready",
            Some(json!({"listener":"cap-a","generation":1})),
        )
        .unwrap()
        .body;
        let a = offer["assignment"].clone();
        cap_call(
            NOW,
            &l1_pub,
            "POST",
            "/ci/claim",
            Some(sign_claim(&a, &l1_secret, &l1_pub)),
        )
        .unwrap();
        if first_run.is_none() {
            first_run = Some(a["run"].as_str().unwrap().to_owned());
        }
    }
    for i in 0..13 {
        let task = format!("cap-b-{i}");
        cap_call(
            NOW,
            &op_pub,
            "POST",
            "/nodes",
            Some(json!({"id":task,"path":format!("/task/{task}/"),"title":task})),
        )
        .unwrap();
        cap_call(
            NOW,
            &op_pub,
            "POST",
            &format!("/tasks/{task}/ci/requests"),
            Some(json!({"revision":1,"plan_sha256":cap_arm_plan,"check_ids":["c1"]})),
        )
        .unwrap();
    }
    for _ in 0..12 {
        let offer = cap_call(
            NOW,
            &l2_pub,
            "POST",
            "/ci/ready",
            Some(json!({"listener":"cap-b","generation":1})),
        )
        .unwrap()
        .body;
        let a = offer["assignment"].clone();
        cap_call(
            NOW,
            &l2_pub,
            "POST",
            "/ci/claim",
            Some(sign_claim(&a, &l2_secret, &l2_pub)),
        )
        .unwrap();
    }
    // 33rd check withheld by PROJECT_CAPACITY = 32 even though cap-b has 8 free slots.
    assert!(
        cap_call(
            NOW,
            &l2_pub,
            "POST",
            "/ci/ready",
            Some(json!({"listener":"cap-b","generation":1}))
        )
        .unwrap()
        .body["assignment"]
            .is_null()
    );
    let sat = cap_call(NOW, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(sat["project_capacity"], 32);
    assert_eq!(sat["active_leases"], 32);
    assert_eq!(sat["available_capacity"], 0);
    assert_eq!(sat["queued_checks"], 1);
    let cap_b_row = sat["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == "cap-b")
        .unwrap()
        .clone();
    assert_eq!(cap_b_row["available_capacity"], 8);

    // Release one lease on cap-a and verify cap-b can claim the 33rd check.
    cap_call(
        NOW,
        &l1_pub,
        "POST",
        "/ci/update",
        Some(json!({"run_id":first_run.unwrap(),"state":"cancelled","generation":1})),
    )
    .unwrap();
    let freed = cap_call(NOW, &op_pub, "GET", "/ci/queue", None)
        .unwrap()
        .body;
    assert_eq!(freed["active_leases"], 31);
    assert_eq!(freed["available_capacity"], 1);
    let last_offer = cap_call(
        NOW,
        &l2_pub,
        "POST",
        "/ci/ready",
        Some(json!({"listener":"cap-b","generation":1})),
    )
    .unwrap()
    .body;
    assert!(!last_offer["assignment"].is_null());
}
