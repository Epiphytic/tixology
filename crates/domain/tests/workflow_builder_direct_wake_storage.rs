use rusqlite::{Connection, OptionalExtension, limits::Limit, params};
use tixology_domain::MIGRATIONS;

const DIGEST: &str = "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";
const OTHER_DIGEST: &str = "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c";
const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREFIX: &str = "https://tixology.dev/workflows/reviewed-build#";
const DUE: i64 = 4_000_001;
const DUE_BATCH: &str = "
    SELECT task_id, attempt, generation, grant_id, expires_at
    FROM workflow_builder_lease_tickets WHERE expires_at <= ?1
    ORDER BY expires_at, task_id, attempt, generation LIMIT 128";

fn schema_38() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 5)
        .unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in &MIGRATIONS[..38] {
        conn.execute_batch(migration).unwrap();
    }
    for (digest, version) in [
        (DIGEST, "2.0.0-role-lease-preview.11"),
        (OTHER_DIGEST, "2.0.0-role-lease-preview.10"),
    ] {
        conn.execute(
            "INSERT INTO workflow_packages VALUES (?1,?2,?3,'')",
            params![digest, FAMILY, version],
        )
        .unwrap();
    }
    activate(&conn, DIGEST, 1);
    conn.execute_batch(
        "INSERT INTO grants (id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('issuer-root','operator','issuer','task','/task/',5,1,1);",
    )
    .unwrap();
    conn
}

fn activate(conn: &Connection, digest: &str, generation: i64) {
    conn.execute(
        "INSERT INTO workflow_activations
         VALUES (?1,?2,?3,'admin','activate-' || ?2,'request','key-' || ?2,?2)",
        params![FAMILY, generation, digest],
    )
    .unwrap();
}

fn enroll(conn: &Connection, task: &str, digest: &str) {
    conn.execute(
        "INSERT INTO nodes (id,path,title,version) VALUES (?1,'/task/' || ?1 || '/',?1,7)",
        [task],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_task_integration_targets
         (task_id,digest,provider,host,repository_id,repository_owner,repository_name,target_ref,
          initial_enrollment_issuer,actor,event_id,request_digest,recorded_at)
         VALUES (?1,?2,'github','github.com','123','example','fixture','refs/heads/main',
                 'issuer','admin',?1 || '-accept','request',10)",
        params![task, digest],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES (?1 || '-grant','issuer-root','issuer','builder','task','/task/' || ?1 || '/',4,0,2)",
        [task],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_enrollment_grants VALUES (?1 || '-grant',?1,?2,7,'[]')",
        params![task, digest],
    )
    .unwrap();
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?2 WHERE task_id = ?1",
        params![task, format!("{PREFIX}enrollment")],
    )
    .unwrap();
    transition(
        conn,
        task,
        digest,
        "accept-phase-transition",
        "phase-dependency-review",
        "enrollment",
    );
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?2 WHERE task_id = ?1",
        params![task, format!("{PREFIX}artifact-ready")],
    )
    .unwrap();
    transition(
        conn,
        task,
        digest,
        "enroll-transition",
        "enrollment",
        "artifact-ready",
    );
    conn.execute(
        "INSERT INTO workflow_attempts VALUES (?1,1,?2,7,?1 || '-enroll-transition',200)",
        params![task, digest],
    )
    .unwrap();
}

fn transition(conn: &Connection, task: &str, digest: &str, transition: &str, from: &str, to: &str) {
    let evidence = serde_json::json!({
        "issuer": "issuer",
        "intake_event_id": format!("{task}-accept-phase-transition"),
    });
    conn.execute(
        "INSERT INTO workflow_transition_receipts
         (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,
          request_digest,work_revision,acceptance_actor,builder,authority_grant,authority_lineage,
          evidence,evidence_digest,recorded_at)
         VALUES (?1,?2,?3,?4,?5,?6,?1 || '-' || ?7,?7,'request',7,'admin',?8,?9,'[]',?10,'evidence',200)",
        params![
            task,
            format!("{PREFIX}{transition}"),
            digest,
            format!("{PREFIX}{from}"),
            format!("{PREFIX}{to}"),
            if transition == "enroll-transition" { "builder" } else { "admin" },
            transition,
            (transition == "enroll-transition").then_some("builder"),
            format!("{task}-grant"),
            evidence.to_string(),
        ],
    )
    .unwrap();
}

fn claim(
    conn: &Connection,
    task: &str,
    generation: i64,
    recorded_at: i64,
    expires_at: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
         (task_id,attempt,role,generation,digest,work_revision,state,holder,grant_id,
          expires_at,event_id,idempotency_key,request_digest,recorded_at)
         SELECT task_id,1,?2,?3,digest,7,?4,'builder',?1 || '-grant',?5,
                ?1 || '-claim-' || ?3,'claim-' || ?3,'request',?6
         FROM task_workflow_pins WHERE task_id = ?1",
        params![
            task,
            format!("{PREFIX}builder"),
            generation,
            format!("{PREFIX}artifact-ready"),
            expires_at,
            recorded_at,
        ],
    )
}

fn upgrade(conn: &Connection) {
    conn.execute_batch(MIGRATIONS.get(38).expect("schema 39 migration is absent"))
        .unwrap();
}

fn version(conn: &Connection, grant: &str) -> Option<i64> {
    conn.query_row(
        "SELECT version FROM workflow_builder_wake_versions WHERE grant_id = ?1",
        [grant],
        |row| row.get(0),
    )
    .optional()
    .unwrap()
}

type Ticket = (String, i64, i64, String, i64);

fn due(conn: &Connection, now: i64) -> Vec<Ticket> {
    conn.prepare(DUE_BATCH)
        .unwrap()
        .query_map([now], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn upgrade_backfills_only_the_current_lease_without_a_historical_version() {
    let conn = schema_38();
    enroll(&conn, "work", DIGEST);
    claim(&conn, "work", 1, 1_000_000, 2_000_000).unwrap();
    claim(&conn, "work", 2, 2_000_000, DUE).unwrap();

    upgrade(&conn);

    assert!(due(&conn, DUE - 1).is_empty());
    assert_eq!(
        due(&conn, DUE),
        [("work".into(), 1, 2, "work-grant".into(), DUE)]
    );
    assert_eq!(version(&conn, "work-grant"), None);
}

#[test]
fn claim_replacement_and_rollback_keep_one_ticket_and_exact_versions() {
    let conn = schema_38();
    upgrade(&conn);
    enroll(&conn, "work", DIGEST);
    assert_eq!(version(&conn, "work-grant"), Some(1));
    assert!(due(&conn, i64::MAX).is_empty());

    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();
    assert_eq!(version(&conn, "work-grant"), Some(2));
    assert!(claim(&conn, "work", 1, 1_000_000, DUE).is_err());
    assert_eq!(version(&conn, "work-grant"), Some(2));

    let change = conn.unchecked_transaction().unwrap();
    claim(&change, "work", 2, DUE, DUE + 1_000_000).unwrap();
    assert!(due(&change, DUE).is_empty());
    assert_eq!(version(&change, "work-grant"), Some(3));
    change.rollback().unwrap();
    assert_eq!(version(&conn, "work-grant"), Some(2));
    assert_eq!(
        due(&conn, DUE),
        [("work".into(), 1, 1, "work-grant".into(), DUE)]
    );

    claim(&conn, "work", 2, DUE, DUE + 1_000_000).unwrap();
    assert_eq!(version(&conn, "work-grant"), Some(3));
    assert_eq!(
        due(&conn, i64::MAX),
        [("work".into(), 1, 2, "work-grant".into(), DUE + 1_000_000)]
    );
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM workflow_role_lease_claims",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
}

#[test]
fn equal_microsecond_deadlines_use_an_index_and_keep_the_129th_ticket() {
    let conn = schema_38();
    upgrade(&conn);
    // Seed the queue directly to isolate the deadline seek from claim admission.
    conn.execute(
        "WITH RECURSIVE tickets(n) AS (VALUES (128) UNION ALL SELECT n - 1 FROM tickets WHERE n > 0)
         INSERT INTO workflow_builder_lease_tickets
         SELECT printf('task-%03d', n), 1, 1, printf('task-%03d-grant', n), ?1 FROM tickets",
        [DUE],
    )
    .unwrap();
    assert!(due(&conn, DUE - 1).is_empty());
    let mut statement = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {DUE_BATCH}"))
        .unwrap();
    let plan = statement
        .query_map([DUE], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter().any(|step| {
            step.contains("SEARCH") && step.contains("workflow_builder_lease_tickets_due")
        }),
        "{plan:?}"
    );
    assert!(
        plan.iter().all(|step| !step.contains("TEMP B-TREE")),
        "{plan:?}"
    );

    let batch = due(&conn, DUE);
    assert_eq!(batch.len(), 128);
    assert_eq!(batch.first().unwrap().0, "task-000");
    assert_eq!(batch.last().unwrap().0, "task-127");
    let change = conn.unchecked_transaction().unwrap();
    for (task, attempt, generation, grant, expires_at) in batch {
        assert_eq!(
            change
                .execute(
                    "DELETE FROM workflow_builder_lease_tickets
             WHERE task_id=?1 AND attempt=?2 AND generation=?3 AND grant_id=?4 AND expires_at=?5",
                    params![task, attempt, generation, grant, expires_at],
                )
                .unwrap(),
            1
        );
    }
    change.commit().unwrap();
    assert_eq!(
        due(&conn, DUE),
        [("task-128".into(), 1, 1, "task-128-grant".into(), DUE)]
    );
}

#[test]
fn an_older_preview_has_no_direct_wake_state() {
    let conn = schema_38();
    upgrade(&conn);
    activate(&conn, OTHER_DIGEST, 2);
    enroll(&conn, "other", OTHER_DIGEST);
    claim(&conn, "other", 1, 1_000_000, DUE).unwrap();
    assert_eq!(version(&conn, "other-grant"), None);
    assert!(due(&conn, DUE).is_empty());
}

fn stage_artifact(conn: &Connection) {
    let lineage = serde_json::json!([
        {"id":"work-grant","parent_id":"issuer-root","issuer":"issuer","recipient":"builder"},
        {"id":"issuer-root","parent_id":null,"issuer":"operator","recipient":"issuer"}
    ]);
    conn.execute_batch(&format!(
        "INSERT INTO workflow_attempt_build_starts
         (task_id,attempt,role,generation,digest,work_revision,state,enrollment_event,lease_event,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,'{PREFIX}builder',1,'{DIGEST}',7,'{PREFIX}artifact-ready',
                 'work-enroll-transition','work-claim-1','builder','work-grant','{lineage}',
                 'start','start','request',1500000);
         INSERT INTO workflow_attempt_artifacts VALUES
         ('work',1,'artifact','2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881',
          '1111111111111111111111111111111111111111','2222222222222222222222222222222222222222',1,'x');
         INSERT INTO workflow_attempt_builder_evidence
         (task_id,attempt,digest,work_revision,generation,actor,grant_id,event_id,
          enrollment_event,intake_event,acceptance_actor,enrollment_issuer,authority_lineage,recorded_at)
         VALUES ('work',1,'{DIGEST}',7,1,'builder','work-grant','artifact',
                 'work-enroll-transition','work-accept-phase-transition','admin','issuer','{lineage}',2000000);"
    )).unwrap();
}

fn submit(conn: &Connection) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,
          generation,actor,grant_id,event_id,artifact_event,idempotency_key,
          request_digest,evidence_digest,recorded_at)
         VALUES ('work',1,?1,?2,7,?3,?4,?5,1,'builder','work-grant',
                 'artifact','artifact','submit','request','evidence',2000000)",
        params![
            format!("{PREFIX}submit-transition"),
            DIGEST,
            format!("{PREFIX}artifact-ready"),
            format!("{PREFIX}artifact-committed"),
            format!("{PREFIX}builder"),
        ],
    )
}

#[test]
fn artifact_receipt_and_wake_commit_together_even_when_pin_application_aborts() {
    let conn = schema_38();
    upgrade(&conn);
    enroll(&conn, "work", DIGEST);
    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();
    stage_artifact(&conn);

    conn.execute_batch(
        "CREATE TEMP TRIGGER refuse_pin_application BEFORE INSERT ON workflow_attempt_pin_applications
         BEGIN SELECT RAISE(ABORT, 'test pin application failure'); END;",
    ).unwrap();
    let error = submit(&conn).unwrap_err();
    assert!(
        error.to_string().contains("test pin application failure"),
        "{error}"
    );
    assert_eq!(version(&conn, "work-grant"), Some(2));
    assert_eq!(due(&conn, DUE).len(), 1);
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM workflow_attempt_receipts",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );

    conn.execute_batch("DROP TRIGGER refuse_pin_application")
        .unwrap();
    submit(&conn).unwrap();
    assert_eq!(version(&conn, "work-grant"), Some(3));
    assert!(due(&conn, i64::MAX).is_empty());
    assert!(submit(&conn).is_err());
    assert_eq!(version(&conn, "work-grant"), Some(3));
}

#[test]
fn upgrade_does_not_backfill_a_submitted_lease() {
    let conn = schema_38();
    enroll(&conn, "work", DIGEST);
    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();
    stage_artifact(&conn);
    submit(&conn).unwrap();

    upgrade(&conn);

    assert!(due(&conn, i64::MAX).is_empty());
    assert_eq!(version(&conn, "work-grant"), None);
}

#[test]
fn a_claim_only_invalidates_its_exact_enrollment_grant() {
    let conn = schema_38();
    upgrade(&conn);
    enroll(&conn, "work", DIGEST);
    enroll(&conn, "sibling", DIGEST);

    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();

    assert_eq!(version(&conn, "work-grant"), Some(2));
    assert_eq!(version(&conn, "sibling-grant"), Some(1));
    assert_eq!(version(&conn, "issuer-root"), None);
    assert_eq!(
        due(&conn, DUE),
        [("work".into(), 1, 1, "work-grant".into(), DUE)]
    );
}

#[test]
fn the_frozen_pin_backfills_even_after_an_activation_switch() {
    let conn = schema_38();
    enroll(&conn, "work", DIGEST);
    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();
    activate(&conn, OTHER_DIGEST, 2);

    upgrade(&conn);
    assert_eq!(
        due(&conn, DUE),
        [("work".into(), 1, 1, "work-grant".into(), DUE)]
    );
    assert_eq!(version(&conn, "work-grant"), None);
    claim(&conn, "work", 2, DUE, DUE + 1_000_000).unwrap();
    assert_eq!(
        due(&conn, i64::MAX),
        [("work".into(), 1, 2, "work-grant".into(), DUE + 1_000_000)]
    );
    assert_eq!(version(&conn, "work-grant"), Some(1));
}

#[test]
fn an_artifact_receipt_invalidates_its_scope_after_deadline_observation() {
    let conn = schema_38();
    upgrade(&conn);
    enroll(&conn, "work", DIGEST);
    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();

    // Storage state after a pulse at DUE. The signed submit time then regresses
    // into the immutable lease interval.
    let pulse = conn.unchecked_transaction().unwrap();
    assert_eq!(due(&pulse, DUE).len(), 1);
    pulse
        .execute_batch(
            "DELETE FROM workflow_builder_lease_tickets WHERE task_id='work' AND attempt=1 AND generation=1;
             UPDATE workflow_builder_wake_versions SET version=version+1 WHERE grant_id='work-grant';",
        )
        .unwrap();
    pulse.commit().unwrap();
    stage_artifact(&conn);
    submit(&conn).unwrap();

    assert_eq!(version(&conn, "work-grant"), Some(4));
    assert!(due(&conn, i64::MAX).is_empty());
}

#[test]
fn a_claim_after_an_activation_switch_retires_the_superseded_ticket() {
    let conn = schema_38();
    upgrade(&conn);
    enroll(&conn, "work", DIGEST);
    claim(&conn, "work", 1, 1_000_000, DUE).unwrap();
    activate(&conn, OTHER_DIGEST, 2);

    claim(&conn, "work", 2, DUE, DUE + 1_000_000).unwrap();

    assert_eq!(
        due(&conn, i64::MAX),
        [("work".into(), 1, 2, "work-grant".into(), DUE + 1_000_000)]
    );
    assert_eq!(version(&conn, "work-grant"), Some(3));
}
