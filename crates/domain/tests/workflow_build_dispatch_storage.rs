use rusqlite::{Connection, ErrorCode, limits::Limit, params};
use serde_json::json;
use tixology_domain::MIGRATIONS;

const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREVIEW_3: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
const PREVIEW_7: &str = "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254";
const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
const INITIAL: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
const READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const COMMITTED: &str = "https://tixology.dev/workflows/reviewed-build#artifact-committed";
const ONTOLOGY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const PHASE: &str = "https://tixology.dev/workflows/reviewed-build#phase-reviewer";
const REVIEWER: &str = "https://tixology.dev/workflows/reviewed-build#ontology-reviewer";
const DISPATCH: &str = "https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition";
const START: &str = "https://tixology.dev/workflows/reviewed-build#start-build-transition";
const SUBMIT: &str = "https://tixology.dev/workflows/reviewed-build#submit-transition";
const SHA: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";
const SECOND: i64 = 1_000_000;

fn schema() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 5)
        .unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in MIGRATIONS {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES
         ('{PREVIEW_3}','{FAMILY}','2.0.0-role-lease-preview.3',''),
         ('{PREVIEW_7}','{FAMILY}','2.0.0-role-lease-preview.7','');
         INSERT INTO workflow_activations VALUES
         ('{FAMILY}',1,'{PREVIEW_3}','admin','activate-3','request','activation-3',1),
         ('{FAMILY}',2,'{PREVIEW_7}','admin','activate-7','request','activation-7',2);
         INSERT INTO nodes (id,path,title,version,accepted_at,accepted_by)
         VALUES ('work','/task/work/','Work',7,1,'acceptor');
         INSERT INTO grants (id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('builder-root','operator','issuer','task','/task/',4,1,1),
                ('phase-root','operator','phase-admin','task','/task/',33,1,1);
         INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('builder-grant','builder-root','issuer','builder','task','/task/work/',4,0,2),
                ('dispatch-grant','phase-root','phase-admin','dispatcher','task','/task/work/',33,0,2),
                ('builder-phase','phase-root','phase-admin','builder','task','/task/work/',33,0,2),
                ('reviewer-grant','phase-root','phase-admin','reviewer','task','/task/work/',33,0,2);
         INSERT INTO workflow_phase_authority VALUES
         ('dispatch-grant','admin',3),('builder-phase','admin',3),('reviewer-grant','admin',3);
         INSERT INTO workflow_review_authority VALUES ('reviewer-grant','ontology','admin',3);"
    )).unwrap();
    conn
}

fn lineage(grant: &str, actor: &str) -> String {
    let (issuer, parent) = if grant == "builder-grant" {
        ("issuer", "builder-root")
    } else {
        ("phase-admin", "phase-root")
    };
    json!([
        {"id":grant,"parent_id":parent,"issuer":issuer,"recipient":actor},
        {"id":parent,"parent_id":null,"issuer":"operator","recipient":issuer}
    ])
    .to_string()
}

fn pin(conn: &Connection, digest: &str, state: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work',?1,?2,'issuer')",
        params![digest, state],
    )
}

fn advance(conn: &Connection, state: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'work'",
        [state],
    )
}

fn phase_enrollment(conn: &Connection, digest: &str) {
    pin(conn, digest, INITIAL).unwrap();
    advance(conn, ENROLLMENT).unwrap();
    let builder = lineage("builder-grant", "builder");
    conn.execute_batch(&format!(
        "INSERT INTO workflow_transition_receipts
          (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,
           request_digest,work_revision,acceptance_actor,authority_grant,authority_lineage,
           evidence,evidence_digest,recorded_at)
         VALUES ('work','{BUILD}accept-phase-transition','{digest}','{INITIAL}','{ENROLLMENT}',
                 'intake-reviewer','intake','intake','request',7,'acceptor','phase-root','[]','{{}}','proof',5);
         INSERT INTO workflow_enrollment_grants VALUES ('builder-grant','work','{digest}',7,'[]');
         UPDATE task_workflow_pins SET state = '{READY}' WHERE task_id = 'work';
         INSERT INTO workflow_transition_receipts
          (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,request_digest,
           work_revision,acceptance_actor,builder,authority_grant,authority_lineage,evidence,evidence_digest,recorded_at)
         VALUES ('work','{BUILD}enroll-transition','{digest}','{ENROLLMENT}','{READY}','builder','enrollment','enrollment',
                 'request',7,'acceptor','builder','builder-grant','{builder}',
                 '{{\"issuer\":\"issuer\",\"intake_event_id\":\"intake\"}}','proof',10);"
    )).unwrap();
}

fn activate_older(conn: &Connection) {
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1,3,?2,'admin','activate-old','request','activation-old',3)",
        params![FAMILY, PREVIEW_3],
    ).unwrap();
}

fn fixture(digest: &str) -> Connection {
    let conn = schema();
    if digest == PREVIEW_3 {
        activate_older(&conn);
    }
    phase_enrollment(&conn, digest);
    conn.execute(
        "INSERT INTO workflow_attempts VALUES ('work',1,?1,7,'enrollment',10)",
        [digest],
    )
    .unwrap();
    conn
}

fn claim(
    conn: &Connection,
    digest: &str,
    generation: i64,
    at: i64,
    expires: i64,
    key: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
         (task_id,attempt,role,generation,digest,work_revision,state,holder,grant_id,expires_at,
          event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,?3,7,?4,'builder','builder-grant',?5,'lease-' || ?2,?6,'claim-body',?7)",
        params![BUILDER, generation, digest, READY, expires, key, at],
    )
}

fn start(
    conn: &Connection,
    generation: i64,
    lease: &str,
    clock: i64,
    key: &str,
) -> rusqlite::Result<usize> {
    start_with_transition(conn, generation, lease, clock, key, Some(START))
}

fn start_with_transition(
    conn: &Connection,
    generation: i64,
    lease: &str,
    clock: i64,
    key: &str,
    transition: Option<&str>,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_build_starts
         (task_id,attempt,role,generation,digest,work_revision,state,enrollment_event,lease_event,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at,transition)
         VALUES ('work',1,?1,?2,?3,7,?4,'enrollment',?5,'builder','builder-grant',?6,
                 'start-' || ?2,?7,'start-body',?8,?9)",
        params![
            BUILDER,
            generation,
            PREVIEW_7,
            READY,
            lease,
            lineage("builder-grant", "builder"),
            key,
            clock,
            transition
        ],
    )
}

fn artifact(conn: &Connection) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts VALUES ('work',1,'artifact-event',?1,?2,?3,1,'x')",
        params![SHA, BASE, HEAD],
    )
}

fn evidence(
    conn: &Connection,
    digest: &str,
    generation: i64,
    clock: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_builder_evidence
         VALUES ('work',1,?1,7,?2,'builder','builder-grant','artifact-event','enrollment',
                 'intake','acceptor','issuer',?3,?4)",
        params![
            digest,
            generation,
            lineage("builder-grant", "builder"),
            clock
        ],
    )
}

fn commit(
    conn: &Connection,
    digest: &str,
    generation: i64,
    clock: i64,
    to: &str,
    key: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_receipts
         VALUES ('work',1,?1,?2,7,?3,?4,?5,?6,'builder','builder-grant','artifact-event',
                 'artifact-event',?7,'submit-body','evidence',?8)",
        params![SUBMIT, digest, READY, to, BUILDER, generation, key, clock],
    )
}

fn dispatch(
    conn: &Connection,
    (actor, grant): (&str, &str),
    digest: &str,
    destination: &str,
    clock: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_dispatch_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,destination_role,
          actor,grant_id,authority_lineage,enrollment_event,artifact_event,build_start_event,generation,
          base,head,sha256,event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,7,?3,?4,?5,?6,?7,?8,?9,'enrollment','artifact-event',
                 'start-1',1,?10,?11,?12,'dispatch-event','dispatch-key','dispatch-body',?13)",
        params![DISPATCH,PREVIEW_7,COMMITTED,ONTOLOGY,PHASE,destination,actor,grant,lineage(grant,actor),BASE,HEAD,digest,clock],
    )
}

fn ontology_claim(conn: &Connection, clock: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_review_claims
         (task_id,attempt,role,generation,digest,work_revision,state,actor,grant_id,authority_lineage,
          authority_expires_at,expires_at,enrollment_event,artifact_event,base,head,sha256,ontology_event,
          event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,1,?2,7,?3,'reviewer','reviewer-grant',?4,NULL,?5,'enrollment',
                 'artifact-event',?6,?7,?8,NULL,'review-event','review-key','review-body',?9)",
        params![REVIEWER,PREVIEW_7,ONTOLOGY,lineage("reviewer-grant","reviewer"),clock+SECOND,BASE,HEAD,SHA,clock],
    )
}

fn state(conn: &Connection) -> String {
    conn.query_row(
        "SELECT state FROM task_workflow_pins WHERE task_id = 'work'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn refused(result: rusqlite::Result<usize>) {
    let error = result.expect_err("invalid write succeeded");
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{error}"
    );
}

fn commit_preview_seven(conn: &Connection) {
    claim(conn, PREVIEW_7, 1, SECOND, 5 * SECOND, "claim").unwrap();
    start(conn, 1, "lease-1", 2 * SECOND, "start").unwrap();
    artifact(conn).unwrap();
    evidence(conn, PREVIEW_7, 1, 3 * SECOND).unwrap();
    commit(conn, PREVIEW_7, 1, 3 * SECOND, COMMITTED, "commit").unwrap();
}

#[test]
fn fresh_preview_seven_pin_cannot_begin_after_intake() {
    let conn = schema();
    refused(pin(&conn, PREVIEW_7, COMMITTED));
    pin(&conn, PREVIEW_7, INITIAL).unwrap();
}

#[test]
fn preview_seven_cannot_jump_to_review_before_attempt_or_dispatch() {
    let conn = schema();
    pin(&conn, PREVIEW_7, INITIAL).unwrap();
    refused(advance(&conn, COMMITTED));
    refused(advance(&conn, ONTOLOGY));
    assert_eq!(state(&conn), INITIAL);
}

#[test]
fn preview_seven_cannot_remove_dispatch_by_pre_intake_pin_migration() {
    let conn = schema();
    pin(&conn, PREVIEW_7, INITIAL).unwrap();
    conn.execute(
        "INSERT INTO workflow_packages VALUES ('legacy-replacement',?1,'1.0.1','')",
        [FAMILY],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1,3,'legacy-replacement','admin','activate-old','request','new-activation',3)",
        [FAMILY],
    ).unwrap();
    refused(conn.execute(
        "INSERT INTO workflow_pin_migrations
         (task_id,generation,workflow_id,old_digest,new_digest,state,work_revision,activation_generation,
          actor,event_id,idempotency_key,request_digest,recorded_at,source_transition)
         VALUES ('work',1,?1,?2,'legacy-replacement',?3,7,3,'admin','move','migration-key','request',4,NULL)",
        params![FAMILY,PREVIEW_7,INITIAL],
    ));
}

#[test]
fn old_builder_receipt_retains_direct_ontology_ready_only() {
    let conn = fixture(PREVIEW_3);
    claim(&conn, PREVIEW_3, 1, SECOND, 5 * SECOND, "claim").unwrap();
    artifact(&conn).unwrap();
    evidence(&conn, PREVIEW_3, 1, 3 * SECOND).unwrap();
    refused(commit(
        &conn,
        PREVIEW_3,
        1,
        3 * SECOND,
        COMMITTED,
        "new-state",
    ));
    commit(&conn, PREVIEW_3, 1, 3 * SECOND, ONTOLOGY, "old-state").unwrap();
    assert_eq!(state(&conn), ONTOLOGY);
}

#[test]
fn new_builder_start_requires_transition() {
    let conn = fixture(PREVIEW_7);
    claim(&conn, PREVIEW_7, 1, SECOND, 5 * SECOND, "claim").unwrap();
    refused(start_with_transition(
        &conn,
        1,
        "lease-1",
        2 * SECOND,
        "start",
        None,
    ));
    start(&conn, 1, "lease-1", 2 * SECOND, "start").unwrap();
}

#[test]
fn new_builder_start_rejects_other_declared_transition() {
    let conn = fixture(PREVIEW_7);
    claim(&conn, PREVIEW_7, 1, SECOND, 5 * SECOND, "claim").unwrap();
    refused(start_with_transition(
        &conn,
        1,
        "lease-1",
        2 * SECOND,
        "start",
        Some(SUBMIT),
    ));
    start(&conn, 1, "lease-1", 2 * SECOND, "start").unwrap();
}

#[test]
fn builder_start_exclusive_clock_and_same_generation_are_required_for_submission() {
    let conn = fixture(PREVIEW_7);
    claim(&conn, PREVIEW_7, 1, SECOND, 5 * SECOND, "claim").unwrap();
    refused(artifact(&conn));
    refused(start(&conn, 1, "wrong", 2 * SECOND, "wrong-claim"));
    refused(start(&conn, 1, "lease-1", SECOND - 1, "too-early"));
    refused(start(&conn, 1, "lease-1", 5 * SECOND, "expired"));
    refused(start(&conn, 1, "lease-1", 2 * SECOND, "claim"));
    start(&conn, 1, "lease-1", 3 * SECOND, "start").unwrap();
    assert_eq!(state(&conn), READY);
    refused(start(&conn, 1, "lease-1", 3 * SECOND, "replace"));
    refused(conn.execute(
        "UPDATE workflow_attempt_build_starts SET transition = NULL",
        [],
    ));
    refused(conn.execute("DELETE FROM workflow_attempt_build_starts", []));
    artifact(&conn).unwrap();
    refused(evidence(&conn, PREVIEW_7, 1, 2 * SECOND));
    evidence(&conn, PREVIEW_7, 1, 4 * SECOND).unwrap();
    refused(commit(
        &conn,
        PREVIEW_7,
        1,
        4 * SECOND,
        ONTOLOGY,
        "wrong-target",
    ));
    refused(commit(&conn, PREVIEW_7, 1, 4 * SECOND, COMMITTED, "start"));
    commit(&conn, PREVIEW_7, 1, 4 * SECOND, COMMITTED, "commit").unwrap();
    assert_eq!(state(&conn), COMMITTED);
}

#[test]
fn prior_start_does_not_start_the_replacement_generation() {
    let conn = fixture(PREVIEW_7);
    claim(&conn, PREVIEW_7, 1, SECOND, 5 * SECOND, "claim").unwrap();
    start(&conn, 1, "lease-1", 2 * SECOND, "start").unwrap();
    refused(claim(&conn, PREVIEW_7, 2, 5 * SECOND, 10 * SECOND, "start"));
    claim(&conn, PREVIEW_7, 2, 5 * SECOND, 10 * SECOND, "claim-next").unwrap();
    let latest: (i64, Option<String>) = conn
        .query_row(
            "SELECT generation,start_event FROM workflow_current_build_execution WHERE task_id = 'work'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(latest, (2, None));
    refused(artifact(&conn));
    refused(start(&conn, 1, "lease-1", 2 * SECOND, "purported-old"));
    refused(start(&conn, 2, "lease-1", 6 * SECOND, "wrong"));
    start(&conn, 2, "lease-2", 6 * SECOND, "start-next").unwrap();
    artifact(&conn).unwrap();
    refused(evidence(&conn, PREVIEW_7, 1, 4 * SECOND));
    evidence(&conn, PREVIEW_7, 2, 7 * SECOND).unwrap();
    commit(&conn, PREVIEW_7, 2, 7 * SECOND, COMMITTED, "commit").unwrap();
}

#[test]
fn staged_artifact_cannot_supply_new_generation_evidence_before_its_start() {
    let conn = fixture(PREVIEW_7);
    claim(&conn, PREVIEW_7, 1, SECOND, 5 * SECOND, "claim").unwrap();
    start(&conn, 1, "lease-1", 2 * SECOND, "start").unwrap();
    artifact(&conn).unwrap();
    claim(&conn, PREVIEW_7, 2, 5 * SECOND, 10 * SECOND, "claim-next").unwrap();
    refused(evidence(&conn, PREVIEW_7, 2, 6 * SECOND));
    start(&conn, 2, "lease-2", 6 * SECOND, "start-next").unwrap();
    evidence(&conn, PREVIEW_7, 2, 6 * SECOND).unwrap();
    commit(&conn, PREVIEW_7, 2, 6 * SECOND, COMMITTED, "commit").unwrap();
}

#[test]
fn start_and_commit_can_share_last_microsecond_of_maximum_length_lease() {
    let conn = fixture(PREVIEW_7);
    let claimed_at = 1_800_000_000_000_000;
    let deadline = claimed_at + 300 * SECOND;
    claim(&conn, PREVIEW_7, 1, claimed_at, deadline, "claim").unwrap();
    refused(start(&conn, 1, "lease-1", deadline, "expired"));
    start(&conn, 1, "lease-1", deadline - 1, "last-start").unwrap();
    artifact(&conn).unwrap();
    refused(evidence(&conn, PREVIEW_7, 1, deadline));
    evidence(&conn, PREVIEW_7, 1, deadline - 1).unwrap();
    commit(&conn, PREVIEW_7, 1, deadline - 1, COMMITTED, "commit").unwrap();
}

#[test]
fn commit_waits_for_distinct_dispatch_and_review_cannot_be_backdated() {
    let conn = fixture(PREVIEW_7);
    commit_preview_seven(&conn);
    refused(advance(&conn, ONTOLOGY));
    refused(ontology_claim(&conn, 4 * SECOND));
    refused(dispatch(
        &conn,
        ("builder", "builder-phase"),
        SHA,
        REVIEWER,
        4 * SECOND,
    ));
    refused(dispatch(
        &conn,
        ("reviewer", "reviewer-grant"),
        SHA,
        REVIEWER,
        4 * SECOND,
    ));
    refused(dispatch(
        &conn,
        ("dispatcher", "dispatch-grant"),
        HEAD,
        REVIEWER,
        4 * SECOND,
    ));
    refused(dispatch(
        &conn,
        ("dispatcher", "dispatch-grant"),
        SHA,
        PHASE,
        4 * SECOND,
    ));
    refused(dispatch(
        &conn,
        ("dispatcher", "dispatch-grant"),
        SHA,
        REVIEWER,
        3 * SECOND - 1,
    ));
    conn.execute(
        "UPDATE grants SET revoked_at = 4 WHERE id = 'builder-grant'",
        [],
    )
    .unwrap();
    dispatch(
        &conn,
        ("dispatcher", "dispatch-grant"),
        SHA,
        REVIEWER,
        8 * SECOND,
    )
    .unwrap();
    assert_eq!(state(&conn), ONTOLOGY);
    refused(ontology_claim(&conn, 4 * SECOND));
    ontology_claim(&conn, 8 * SECOND).unwrap();
    refused(dispatch(
        &conn,
        ("dispatcher", "dispatch-grant"),
        SHA,
        REVIEWER,
        9 * SECOND,
    ));
    refused(conn.execute("DELETE FROM workflow_attempt_dispatch_receipts", []));
    let stages: (String, String, String) = conn.query_row(
        "SELECT start_event,artifact_event,dispatch_event FROM workflow_current_build_execution WHERE task_id = 'work'",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(
        stages,
        (
            "start-1".into(),
            "artifact-event".into(),
            "dispatch-event".into()
        )
    );
}

#[test]
fn ignored_dispatch_pin_update_or_marker_cannot_leave_partial_receipt() {
    let conn = fixture(PREVIEW_7);
    commit_preview_seven(&conn);
    for (table, statement) in [
        ("task_workflow_pins", "UPDATE OF state"),
        ("workflow_attempt_pin_applications", "INSERT"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER ignore_write BEFORE {statement} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(dispatch(
            &conn,
            ("dispatcher", "dispatch-grant"),
            SHA,
            REVIEWER,
            6 * SECOND,
        ));
        assert_eq!(state(&conn), COMMITTED);
        let attempts: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workflow_attempt_dispatch_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(attempts, 0);
        conn.execute_batch("DROP TRIGGER ignore_write").unwrap();
    }
    dispatch(
        &conn,
        ("dispatcher", "dispatch-grant"),
        SHA,
        REVIEWER,
        6 * SECOND,
    )
    .unwrap();
    let markers: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workflow_attempt_pin_applications",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(markers, 2);
}
