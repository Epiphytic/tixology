use rusqlite::{Connection, ErrorCode, limits::Limit, params};
use serde_json::json;
use tixology_domain::MIGRATIONS;

const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREVIEW_3: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
const PREVIEW_5: &str = "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582";
const P: &str = "https://tixology.dev/workflows/reviewed-build#";
const ROLE: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const SEC: i64 = 1_000_000;
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";
const SHA_X: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

fn schema29() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 5)
        .unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in &MIGRATIONS[..29] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES
         ('{PREVIEW_3}', '{FAMILY}', '2.0.0-role-lease-preview.3', ''),
         ('{PREVIEW_5}', '{FAMILY}', '2.0.0-role-lease-preview.5', '');
         INSERT INTO workflow_activations VALUES
         ('{FAMILY}', 1, '{PREVIEW_5}', 'admin', 'activate', 'request', 'activation', 1);
         INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by)
         VALUES ('work','/task/work/','Work',7,1,'acceptor');
         INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES ('builder-root','operator','issuer','task','/task/',4,1,1),
                ('hold-root','operator','hold-admin','task','/task/',33,1,1);
         INSERT INTO grants
          (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth, expires_at)
         VALUES ('builder-grant','builder-root','issuer','builder','task','/task/work/',4,0,2,NULL),
                ('hold-grant','hold-root','hold-admin','controller','task','/task/work/',32,0,2,NULL),
                ('bad-grant','hold-root','hold-admin','builder','task','/task/work/',32,0,2,NULL);"
    )).unwrap();
    conn
}

fn upgrade(conn: &Connection) {
    conn.execute_batch(MIGRATIONS.get(29).expect("schema 30 migration is absent"))
        .unwrap();
}

fn lineage(grant: &str, actor: &str, issuer: &str, root: &str) -> String {
    json!([
        {"id":grant,"parent_id":root,"issuer":issuer,"recipient":actor},
        {"id":root,"parent_id":null,"issuer":"operator","recipient":issuer}
    ])
    .to_string()
}

fn builder_lineage() -> String {
    lineage("builder-grant", "builder", "issuer", "builder-root")
}

fn controller_lineage(grant: &str, actor: &str) -> String {
    lineage(grant, actor, "hold-admin", "hold-root")
}

fn enroll(conn: &Connection, digest: &str) {
    let builder = builder_lineage();
    conn.execute_batch(&format!(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work','{digest}','{P}enrollment','issuer');
         INSERT INTO workflow_transition_receipts
          (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,
           request_digest,work_revision,acceptance_actor,authority_grant,authority_lineage,
           evidence,evidence_digest,recorded_at)
         VALUES ('work','{P}accept-phase-transition','{digest}','{P}phase-dependency-review','{P}enrollment',
                 'intake-reviewer','intake','intake','request',7,'acceptor','hold-root','[]','{{}}','proof',5);
         INSERT INTO workflow_enrollment_grants VALUES ('builder-grant','work','{digest}',7,'[]');
         UPDATE task_workflow_pins SET state = '{READY}' WHERE task_id = 'work';
         INSERT INTO workflow_transition_receipts
          (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,request_digest,
           work_revision,acceptance_actor,builder,authority_grant,authority_lineage,evidence,evidence_digest,recorded_at)
         VALUES ('work','{P}enroll-transition','{digest}','{P}enrollment','{READY}','builder','enrollment','enrollment',
                 'request',7,'acceptor','builder','builder-grant','{builder}',
                 '{{\"issuer\":\"issuer\",\"intake_event_id\":\"intake\"}}','proof',10);
         INSERT INTO workflow_attempts VALUES ('work',1,'{digest}',7,'enrollment',10);"
    )).unwrap();
}

fn designate(conn: &Connection, grant: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_hold_authority (grant_id, task_id, designated_by, event_id, recorded_at)
         VALUES (?1, 'work', 'admin', 'designation-' || ?1, 11)",
        [grant],
    )
}

fn fixture() -> Connection {
    let conn = schema29();
    upgrade(&conn);
    enroll(&conn, PREVIEW_5);
    designate(&conn, "hold-grant").unwrap();
    conn
}

fn claim(
    conn: &Connection,
    generation: i64,
    time: i64,
    end: i64,
    key: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
         (task_id,attempt,role,generation,digest,work_revision,state,holder,grant_id,expires_at,
          event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,?3,7,?4,'builder','builder-grant',?5,'claim-' || ?2,?6,'request',?7)",
        params![ROLE, generation, PREVIEW_5, READY, end, key, time],
    )
}

fn open_hold(
    conn: &Connection,
    sequence: i64,
    observed: i64,
    active: Option<i64>,
    deadline: Option<i64>,
    (actor, grant): (&str, &str),
    time: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_holds
         (task_id,attempt,hold_sequence,digest,work_revision,enrollment_event,role,observed_generation,
          active_generation,deadline_micros,reason,actor,grant_id,authority_lineage,event_id,
          idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,7,'enrollment',?3,?4,?5,?6,'pause requested',?7,?8,?9,
                 'hold-' || ?1,'hold-' || ?1,'request',?10)",
        params![sequence, PREVIEW_5, ROLE, observed, active, deadline, actor, grant,
            controller_lineage(grant, actor), time],
    )
}

fn open(
    conn: &Connection,
    sequence: i64,
    observed: i64,
    deadline: Option<i64>,
    time: i64,
) -> rusqlite::Result<usize> {
    open_hold(
        conn,
        sequence,
        observed,
        deadline.map(|_| observed),
        deadline,
        ("controller", "hold-grant"),
        time,
    )
}

fn checkpoint(
    conn: &Connection,
    sequence: i64,
    generation: i64,
    has_patch: bool,
    time: i64,
) -> rusqlite::Result<usize> {
    let kind = if has_patch { "patch" } else { "no_progress" };
    conn.execute(
        "INSERT INTO workflow_attempt_hold_checkpoints
         (task_id,attempt,hold_sequence,role,lease_generation,digest,work_revision,actor,grant_id,authority_lineage,
          kind,base,head,sha256,bytes,patch,checkpoint_digest,event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,?3,?4,7,'builder','builder-grant',?5,?6,?7,?8,?9,?10,?11,
                 ?12,'checkpoint-' || ?1,'checkpoint-' || ?1,'request',?13)",
        params![sequence, ROLE, generation, PREVIEW_5, builder_lineage(), kind, has_patch.then_some(BASE),
            has_patch.then_some(HEAD), has_patch.then_some(SHA_X), has_patch.then_some(1_i64), has_patch.then_some("x"),
            SHA_X, time],
    )
}

fn expire(
    conn: &Connection,
    sequence: i64,
    generation: i64,
    deadline: i64,
    prior: Option<i64>,
    time: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_hold_resolutions
         (task_id,attempt,hold_sequence,role,fenced_generation,kind,checkpoint_event,
          last_verified_checkpoint_sequence,event_id,deadline_micros,recorded_at)
         VALUES ('work',1,?1,?2,?3,'expired_unconfirmed',NULL,?4,
                 'system-hold-expiry:' || json_array('work',1,?1,?3,?5),?5,?6)",
        params![sequence, ROLE, generation, prior, deadline, time],
    )
}

fn resume(
    conn: &Connection,
    sequence: i64,
    resolution: Option<&str>,
    prior: Option<i64>,
    time: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_hold_resumes
         (task_id,attempt,hold_sequence,digest,work_revision,role,resolution_event,last_verified_checkpoint_sequence,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,7,?3,?4,?5,'controller','hold-grant',?6,'resume-' || ?1,
                 'resume-' || ?1,'request',?7)",
        params![sequence, PREVIEW_5, ROLE, resolution, prior, controller_lineage("hold-grant","controller"), time],
    )
}

fn status(conn: &Connection) -> (i64, String, Option<i64>, Option<i64>) {
    conn.query_row(
        "SELECT hold_sequence,status,deadline_micros,last_verified_checkpoint_sequence
         FROM workflow_attempt_hold_current WHERE task_id = 'work' AND attempt = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .unwrap()
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn stage_artifact(conn: &Connection) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts VALUES ('work',1,'artifact',?1,?2,?3,1,'x')",
        params![SHA_X, BASE, HEAD],
    )
}

fn refused(result: rusqlite::Result<usize>) {
    let error = result.expect_err("invalid write succeeded");
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{error}"
    );
}

#[test]
fn default_schema_exposes_hold_capability_only_for_preview_five() {
    let conn = schema29();
    upgrade(&conn);
    let versions: Vec<(String, i64, i64, i64)> = conn
        .prepare(
            "SELECT version,supports_review,supports_rework,supports_hold
         FROM workflow_role_preview_packages ORDER BY version",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        versions,
        vec![
            ("2.0.0-role-lease-preview.3".into(), 1, 1, 0),
            ("2.0.0-role-lease-preview.5".into(), 1, 1, 1)
        ]
    );
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1,2,?2,'admin','prior','request','previous-activation',2)",
        params![FAMILY,PREVIEW_3],
    ).unwrap();
    enroll(&conn, PREVIEW_3);
    refused(designate(&conn, "hold-grant"));
    assert_eq!(count(&conn, "workflow_hold_builder_context"), 0);
}

#[test]
fn idle_hold_opens_held_without_fence_and_can_resume_once() {
    let conn = fixture();
    refused(open(&conn, 1, 1, None, SEC));
    refused(open(&conn, 1, 0, Some(5 * SEC), SEC));
    open(&conn, 1, 0, None, SEC).unwrap();
    assert_eq!(status(&conn), (1, "held".into(), None, None));
    assert_eq!(count(&conn, "workflow_attempt_hold_resolutions"), 0);
    refused(open(&conn, 2, 0, None, 2 * SEC));
    refused(claim(&conn, 1, 2 * SEC, 5 * SEC, "builder-claim"));
    resume(&conn, 1, None, None, 2 * SEC).unwrap();
    refused(resume(&conn, 1, None, None, 2 * SEC));
    assert_eq!(status(&conn), (1, "resumed".into(), None, None));
    claim(&conn, 1, 2 * SEC, 5 * SEC, "builder-claim").unwrap();
}

#[test]
fn acknowledged_live_lease_fences_old_generation_even_after_early_resume() {
    let conn = fixture();
    claim(&conn, 1, SEC, 8 * SEC, "builder-claim-1").unwrap();
    refused(open(&conn, 1, 1, None, 2 * SEC));
    refused(open(&conn, 1, 1, Some(7 * SEC), 2 * SEC));
    open(&conn, 1, 1, Some(8 * SEC), 2 * SEC).unwrap();
    assert_eq!(status(&conn), (1, "pending".into(), Some(8 * SEC), None));
    refused(claim(&conn, 2, 8 * SEC, 10 * SEC, "builder-claim-2"));
    refused(conn.execute(
        "UPDATE workflow_attempt_hold_current SET status = 'resumed'",
        [],
    ));
    refused(conn.execute("DELETE FROM workflow_attempt_hold_current", []));
    refused(stage_artifact(&conn));
    checkpoint(&conn, 1, 1, true, 3 * SEC).unwrap();
    assert_eq!(status(&conn), (1, "held".into(), None, Some(1)));
    refused(checkpoint(&conn, 1, 1, false, 4 * SEC));
    resume(&conn, 1, Some("checkpoint-1"), Some(1), 4 * SEC).unwrap();
    refused(stage_artifact(&conn));
    refused(claim(&conn, 2, 4 * SEC, 7 * SEC, "checkpoint-1"));
    assert_eq!(
        claim(&conn, 2, 4 * SEC, 7 * SEC, "builder-claim-2").unwrap(),
        1
    );
    stage_artifact(&conn).unwrap();
    let fences: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workflow_attempt_hold_resolutions WHERE fenced_generation = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(fences, 1);
    let events: i64 = conn.query_row(
        "SELECT COUNT(*) FROM workflow_attempt_operation_events WHERE event_id = 'checkpoint-1'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(events, 1);
}

#[test]
fn expiry_is_inclusive_and_no_progress_preserves_prior_verified_patch() {
    let conn = fixture();
    claim(&conn, 1, SEC, 8 * SEC, "lease-1").unwrap();
    open(&conn, 1, 1, Some(8 * SEC), 2 * SEC).unwrap();
    checkpoint(&conn, 1, 1, true, 3 * SEC).unwrap();
    resume(&conn, 1, Some("checkpoint-1"), Some(1), 4 * SEC).unwrap();
    claim(&conn, 2, 4 * SEC, 8 * SEC, "lease-2").unwrap();
    open(&conn, 2, 2, Some(8 * SEC), 5 * SEC).unwrap();
    checkpoint(&conn, 2, 2, false, 6 * SEC).unwrap();
    assert_eq!(status(&conn), (2, "held".into(), None, Some(1)));
    resume(&conn, 2, Some("checkpoint-2"), Some(1), 7 * SEC).unwrap();
    claim(&conn, 3, 7 * SEC, 10 * SEC, "lease-3").unwrap();
    open(&conn, 3, 3, Some(10 * SEC), 8 * SEC).unwrap();
    refused(expire(&conn, 3, 3, 10 * SEC, Some(1), 10 * SEC - 1));
    refused(checkpoint(&conn, 3, 3, false, 10 * SEC));
    refused(expire(&conn, 3, 3, 10 * SEC, None, 10 * SEC));
    expire(&conn, 3, 3, 10 * SEC, Some(1), 10 * SEC).unwrap();
    assert_eq!(status(&conn), (3, "held".into(), None, Some(1)));
    let outcome: (String,String,i64) = conn.query_row(
        "SELECT kind,event_id,fenced_generation FROM workflow_attempt_hold_resolutions WHERE hold_sequence = 3",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(
        outcome,
        (
            "expired_unconfirmed".into(),
            "system-hold-expiry:[\"work\",1,3,3,10000000]".into(),
            3
        )
    );
    resume(&conn, 3, Some(&outcome.1), Some(1), 10 * SEC).unwrap();
    claim(&conn, 4, 10 * SEC, 12 * SEC, "lease-4").unwrap();
}

#[test]
fn pending_revision_allows_current_checkpoint_but_blocks_resume_and_new_claim() {
    let conn = fixture();
    claim(&conn, 1, SEC, 8 * SEC, "lease-1").unwrap();
    open(&conn, 1, 1, Some(8 * SEC), 2 * SEC).unwrap();
    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id,revision,author,recorded_at,content)
         VALUES ('work',7,'builder',1,'old'),('work',8,'builder',2,'pending');
         INSERT INTO task_work_state VALUES ('work',7,8);",
    )
    .unwrap();
    checkpoint(&conn, 1, 1, true, 3 * SEC).unwrap();
    refused(resume(&conn, 1, Some("checkpoint-1"), Some(1), 4 * SEC));
    conn.execute("UPDATE task_work_state SET pending_revision = NULL", [])
        .unwrap();
    resume(&conn, 1, Some("checkpoint-1"), Some(1), 4 * SEC).unwrap();
    conn.execute("UPDATE task_work_state SET pending_revision = 8", [])
        .unwrap();
    refused(claim(&conn, 2, 4 * SEC, 8 * SEC, "lease-2"));
    conn.execute("UPDATE task_work_state SET pending_revision = NULL", [])
        .unwrap();
    claim(&conn, 2, 4 * SEC, 8 * SEC, "lease-2").unwrap();
}

#[test]
fn expiry_survives_stale_revision_and_due_projection_is_indexed() {
    let conn = fixture();
    claim(&conn, 1, SEC, 5 * SEC, "lease-1").unwrap();
    open(&conn, 1, 1, Some(5 * SEC), 2 * SEC).unwrap();
    conn.execute("UPDATE nodes SET version = 8 WHERE id = 'work'", [])
        .unwrap();
    let explain: String = conn
        .query_row(
            "EXPLAIN QUERY PLAN SELECT task_id,attempt,hold_sequence,deadline_micros
         FROM workflow_attempt_hold_current
         WHERE status = 'pending' AND deadline_micros <= 5000000
         ORDER BY deadline_micros,task_id,attempt,hold_sequence LIMIT 128",
            [],
            |row| row.get(3),
        )
        .unwrap();
    assert!(explain.contains("workflow_attempt_hold_due"), "{explain}");
    expire(&conn, 1, 1, 5 * SEC, None, 6 * SEC).unwrap();
    refused(resume(
        &conn,
        1,
        Some("system-hold-expiry:[\"work\",1,1,1,5000000]"),
        None,
        7 * SEC,
    ));
    assert_eq!(status(&conn), (1, "held".into(), None, None));
}

#[test]
fn ignored_checkpoint_resolution_or_projection_write_rolls_back_ack() {
    let conn = fixture();
    claim(&conn, 1, SEC, 5 * SEC, "lease-1").unwrap();
    open(&conn, 1, 1, Some(5 * SEC), 2 * SEC).unwrap();
    for (table, operation) in [
        ("workflow_attempt_hold_resolutions", "INSERT"),
        ("workflow_attempt_hold_current", "UPDATE"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER fail_hold BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(checkpoint(&conn, 1, 1, true, 3 * SEC));
        assert_eq!(count(&conn, "workflow_attempt_hold_checkpoints"), 0);
        assert_eq!(count(&conn, "workflow_attempt_hold_resolutions"), 0);
        assert_eq!(status(&conn), (1, "pending".into(), Some(5 * SEC), None));
        conn.execute_batch("DROP TRIGGER fail_hold").unwrap();
    }
    checkpoint(&conn, 1, 1, true, 3 * SEC).unwrap();
}

#[test]
fn hold_nominations_cannot_reuse_other_role_grants_or_builder_identity() {
    let conn = fixture();
    refused(conn.execute(
        "INSERT INTO workflow_review_authority VALUES ('hold-grant','ontology','admin',20)",
        [],
    ));
    designate(&conn, "bad-grant").unwrap();
    refused(open_hold(
        &conn,
        1,
        0,
        None,
        None,
        ("builder", "bad-grant"),
        SEC,
    ));
    open(&conn, 1, 0, None, SEC).unwrap();
}
