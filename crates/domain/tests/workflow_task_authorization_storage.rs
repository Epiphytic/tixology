use rusqlite::{Connection, ErrorCode, limits::Limit, params};
use serde_json::{Value, json};
use tixology_domain::MIGRATIONS;

const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREVIEW_3: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
const PREVIEW_6: &str = "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91";
const INITIAL: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
const INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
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
         ('{PREVIEW_6}','{FAMILY}','2.0.0-role-lease-preview.6','');
         INSERT INTO workflow_activations VALUES
         ('{FAMILY}',1,'{PREVIEW_3}','admin','activate-3','request','activation-3',1),
         ('{FAMILY}',2,'{PREVIEW_6}','admin','activate-6','request','activation-6',2);
         INSERT INTO nodes (id,path,title,version,accepted_at,accepted_by)
         VALUES ('work','/task/work/','Work',7,1,'acceptor');
         INSERT INTO grants (id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('root','operator','policy','task','/task/',35,1,1);
         INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('owner-write','root','policy','owner','task','/task/work/',3,0,2),
                ('gate-approve','root','policy','approver','task','/task/work/',33,0,2),
                ('gate-acceptor','root','policy','acceptor','task','/task/work/',33,0,2),
                ('gate-owner','root','policy','owner','task','/task/work/',33,0,2),
                ('phase-approve','root','policy','intaker','task','/task/work/',33,0,2);
         INSERT INTO workflow_phase_authority VALUES ('phase-approve','admin',3);"
    ))
    .unwrap();
    conn
}

fn pin(conn: &Connection, digest: &str, initial_state: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work',?1,?2,'owner')",
        params![digest, initial_state],
    )
}

fn fixture() -> Connection {
    let conn = schema();
    pin(&conn, PREVIEW_6, INITIAL).unwrap();
    conn
}

fn lineage(grant: &str, actor: &str) -> String {
    json!([
        {"id": grant, "parent_id": "root", "issuer": "policy", "recipient": actor},
        {"id": "root", "parent_id": null, "issuer": "operator", "recipient": "policy"}
    ])
    .to_string()
}

fn designate(conn: &Connection, grant: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_task_authorization_authority
         (grant_id,task_id,designated_by,event_id,recorded_at)
         VALUES (?1,'work','admin','designation-' || ?1,10)",
        [grant],
    )
}

fn request(
    conn: &Connection,
    generation: i64,
    revision: i64,
    previous: (Option<&str>, Option<&str>),
    time: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_task_authorization_requests
         (task_id,generation,digest,work_revision,previous_request_event,previous_decision_event,
          actor,acceptance_actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',?1,?2,?3,?4,?5,'owner','acceptor','owner-write',?6,
                 'request-' || ?1,'request-key-' || ?1,'request-body',?7)",
        params![generation, PREVIEW_6, revision, previous.0, previous.1, lineage("owner-write", "owner"), time],
    )
}

fn decide(
    conn: &Connection,
    generation: i64,
    revision: i64,
    (outcome, reason): (&str, Option<&str>),
    (actor, grant): (&str, &str),
    time: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_task_authorization_decisions
         (task_id,generation,digest,work_revision,request_event,outcome,reason,actor,grant_id,authority_lineage,
          event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',?1,?2,?3,'request-' || ?1,?4,?5,?6,?7,?8,
                 'decision-' || ?1,'decision-key-' || ?1,'decision-body',?9)",
        params![generation, PREVIEW_6, revision, outcome, reason, actor, grant, lineage(grant, actor), time],
    )
}

fn first_offer(conn: &Connection) {
    request(conn, 1, 7, (None, None), SECOND).unwrap();
    designate(conn, "gate-approve").unwrap();
}

fn approve(conn: &Connection, generation: i64, revision: i64) {
    decide(
        conn,
        generation,
        revision,
        ("approved", None),
        ("approver", "gate-approve"),
        2 * SECOND * generation,
    )
    .unwrap();
}

fn witness(generation: i64) -> Value {
    json!({
        "generation": generation,
        "request_event": format!("request-{generation}"),
        "decision_event": format!("decision-{generation}")
    })
}

fn receipt(
    conn: &Connection,
    digest: &str,
    revision: i64,
    (actor, grant): (&str, &str),
    authorization: Value,
    key: &str,
) -> rusqlite::Result<usize> {
    let evidence = json!({"kind": "phaseReview", "task_authorization": authorization});
    conn.execute(
        "INSERT INTO workflow_transition_receipts
         (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,request_digest,
          work_revision,acceptance_actor,authority_grant,authority_lineage,evidence,evidence_digest,recorded_at)
         VALUES ('work',?1,?2,?3,?4,?5,'intake-event',?6,'intake-body',?7,'acceptor',?8,?9,?10,'proof',9000000)",
        params![INTAKE,digest,INITIAL,ENROLLMENT,actor,key,revision,grant,lineage(grant,actor),evidence.to_string()],
    )
}

fn intake(conn: &Connection, revision: i64, authorization: Value) -> rusqlite::Result<usize> {
    receipt(
        conn,
        PREVIEW_6,
        revision,
        ("intaker", "phase-approve"),
        authorization,
        "intake-key",
    )
}

fn advance(conn: &Connection, state: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'work'",
        [state],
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

#[test]
fn an_unapproved_preview_six_pin_and_raw_intake_stay_at_initial_state() {
    let conn = fixture();
    refused(advance(&conn, ENROLLMENT));
    refused(intake(&conn, 7, witness(1)));
    assert_eq!(state(&conn), INITIAL);
}

#[test]
fn new_preview_six_pins_cannot_start_after_the_gate() {
    let conn = schema();
    refused(pin(&conn, PREVIEW_6, ENROLLMENT));
    pin(&conn, PREVIEW_6, INITIAL).unwrap();
}

#[test]
fn preview_six_gate_cannot_be_removed_by_a_pre_intake_pin_migration() {
    let conn = fixture();
    conn.execute(
        "INSERT INTO workflow_packages VALUES ('legacy-replacement',?1,'1.0.1','')",
        [FAMILY],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1,3,'legacy-replacement','admin','activate-legacy','request','new-activation',3)",
        [FAMILY],
    ).unwrap();
    refused(conn.execute(
        "INSERT INTO workflow_pin_migrations
         (task_id,generation,workflow_id,old_digest,new_digest,state,work_revision,activation_generation,
          actor,event_id,idempotency_key,request_digest,recorded_at,source_transition)
         VALUES ('work',1,?1,?2,'legacy-replacement',?3,7,3,'admin','move','migration-key','request',4,NULL)",
        params![FAMILY,PREVIEW_6,INITIAL],
    ));
}

#[test]
fn gate_history_exists_and_prior_package_attributes_are_preserved_at_low_sqlite_limit() {
    let conn = fixture();
    assert_eq!(
        conn.query_row(
            "SELECT supports_review,supports_rework,supports_hold,supports_integration,supports_task_authorization
             FROM workflow_role_preview_packages WHERE digest = ?1",
            [PREVIEW_6],
            |row| Ok((row.get::<_, i64>(0)?,row.get::<_, i64>(1)?,row.get::<_, i64>(2)?,row.get::<_, i64>(3)?,row.get::<_, i64>(4)?)),
        ).unwrap(),
        (1, 1, 0, 0, 1)
    );
    first_offer(&conn);
    approve(&conn, 1, 7);
    assert_eq!(
        conn.query_row(
            "SELECT outcome FROM workflow_current_task_authorization WHERE task_id = 'work'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap(),
        "approved"
    );
}

#[test]
fn historical_approval_requires_both_exact_events_and_one_atomic_intake_receipt() {
    let conn = fixture();
    first_offer(&conn);
    refused(intake(&conn, 7, witness(1)));
    approve(&conn, 1, 7);
    refused(advance(&conn, ENROLLMENT));
    refused(intake(
        &conn,
        7,
        json!({"generation":1,"request_event":"wrong","decision_event":"decision-1"}),
    ));
    refused(intake(
        &conn,
        7,
        json!({"generation":1,"request_event":"request-1","decision_event":"wrong"}),
    ));
    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id,revision,author,recorded_at,content) VALUES ('work',7,'owner',1,'current');
         INSERT INTO task_work_state VALUES ('work',7,NULL);
         UPDATE grants SET revoked_at = 3 WHERE id = 'gate-approve';"
    ).unwrap();
    intake(&conn, 7, witness(1)).unwrap();
    assert_eq!(state(&conn), ENROLLMENT);
    refused(advance(&conn, INITIAL));
    refused(intake(&conn, 7, witness(1)));
}

#[test]
fn intake_event_witness_requires_text_ids_without_sqlite_coercion() {
    let conn = fixture();
    designate(&conn, "gate-approve").unwrap();
    conn.execute(
        "INSERT INTO workflow_task_authorization_requests
         VALUES ('work',1,?1,7,NULL,NULL,'owner','acceptor','owner-write',?2,
                 '101','offer-key','request-body',1000000)",
        params![PREVIEW_6, lineage("owner-write", "owner")],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_task_authorization_decisions
         VALUES ('work',1,?1,7,'101','approved',NULL,'approver','gate-approve',?2,
                 '102','decision-key','decision-body',2000000)",
        params![PREVIEW_6, lineage("gate-approve", "approver")],
    )
    .unwrap();
    refused(intake(
        &conn,
        7,
        json!({"generation":1,"request_event":101,"decision_event":"102"}),
    ));
    refused(intake(
        &conn,
        7,
        json!({"generation":1,"request_event":"101","decision_event":102}),
    ));
    intake(
        &conn,
        7,
        json!({"generation":1,"request_event":"101","decision_event":"102"}),
    )
    .unwrap();
}

#[test]
fn exact_rejection_can_be_reoffered_only_at_a_new_effective_revision() {
    let conn = fixture();
    first_offer(&conn);
    refused(decide(
        &conn,
        1,
        7,
        ("rejected", Some(" \t ")),
        ("approver", "gate-approve"),
        2 * SECOND,
    ));
    decide(
        &conn,
        1,
        7,
        ("rejected", Some("clarify owner scope")),
        ("approver", "gate-approve"),
        2 * SECOND,
    )
    .unwrap();
    refused(intake(&conn, 7, witness(1)));
    refused(request(
        &conn,
        2,
        7,
        (Some("request-1"), Some("decision-1")),
        3 * SECOND,
    ));
    conn.execute("UPDATE nodes SET version = 8 WHERE id = 'work'", [])
        .unwrap();
    refused(request(&conn, 2, 8, (Some("request-1"), None), 3 * SECOND));
    request(
        &conn,
        2,
        8,
        (Some("request-1"), Some("decision-1")),
        3 * SECOND,
    )
    .unwrap();
    approve(&conn, 2, 8);
    refused(intake(&conn, 8, witness(1)));
    intake(&conn, 8, witness(2)).unwrap();
    assert_eq!(state(&conn), ENROLLMENT);
}

#[test]
fn outdated_undecided_offer_cannot_block_a_new_revision_forever() {
    let conn = fixture();
    first_offer(&conn);
    conn.execute("UPDATE nodes SET version = 8 WHERE id = 'work'", [])
        .unwrap();
    refused(decide(
        &conn,
        1,
        7,
        ("approved", None),
        ("approver", "gate-approve"),
        2 * SECOND,
    ));
    request(&conn, 2, 8, (Some("request-1"), None), 3 * SECOND).unwrap();
    approve(&conn, 2, 8);
}

#[test]
fn ignoring_nested_pin_update_aborts_receipt_and_supports_retry() {
    let conn = fixture();
    first_offer(&conn);
    approve(&conn, 1, 7);
    conn.execute_batch(
        "CREATE TRIGGER ignore_advance BEFORE UPDATE OF state ON task_workflow_pins
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    refused(intake(&conn, 7, witness(1)));
    assert_eq!(state(&conn), INITIAL);
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM workflow_transition_receipts",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    conn.execute_batch("DROP TRIGGER ignore_advance").unwrap();
    intake(&conn, 7, witness(1)).unwrap();
    assert_eq!(state(&conn), ENROLLMENT);
}

#[test]
fn dedicated_approver_cannot_intake_and_existing_designations_are_exclusive() {
    let conn = fixture();
    refused(designate(&conn, "phase-approve"));
    first_offer(&conn);
    refused(conn.execute(
        "INSERT INTO workflow_phase_authority VALUES ('gate-approve','admin',30)",
        [],
    ));
    refused(conn.execute(
        "INSERT INTO workflow_review_authority VALUES ('gate-approve','ontology','admin',30)",
        [],
    ));
    approve(&conn, 1, 7);
    conn.execute_batch(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('second-phase','root','policy','approver','task','/task/work/',33,0,2);
         INSERT INTO workflow_phase_authority VALUES ('second-phase','admin',30);",
    )
    .unwrap();
    refused(receipt(
        &conn,
        PREVIEW_6,
        7,
        ("approver", "gate-approve"),
        witness(1),
        "intake-key",
    ));
    refused(receipt(
        &conn,
        PREVIEW_6,
        7,
        ("approver", "second-phase"),
        witness(1),
        "independent-grant-only",
    ));
    intake(&conn, 7, witness(1)).unwrap();
}

#[test]
fn phase_receipt_cannot_reuse_the_same_actors_gate_request_key() {
    let conn = fixture();
    first_offer(&conn);
    approve(&conn, 1, 7);
    conn.execute_batch(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('owner-phase','root','policy','owner','task','/task/work/',33,0,2);
         INSERT INTO workflow_phase_authority VALUES ('owner-phase','admin',30);",
    )
    .unwrap();
    refused(receipt(
        &conn,
        PREVIEW_6,
        7,
        ("owner", "owner-phase"),
        witness(1),
        "request-key-1",
    ));
    receipt(
        &conn,
        PREVIEW_6,
        7,
        ("owner", "owner-phase"),
        witness(1),
        "fresh-intake-key",
    )
    .unwrap();
}

#[test]
fn a_pending_work_revision_closes_phase_intake_with_a_current_approval() {
    let conn = fixture();
    first_offer(&conn);
    approve(&conn, 1, 7);
    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id,revision,author,recorded_at,content)
         VALUES ('work',7,'owner',1,'current'),('work',8,'owner',2,'draft');
         INSERT INTO task_work_state VALUES ('work',7,8);",
    )
    .unwrap();
    refused(intake(&conn, 7, witness(1)));
    conn.execute("UPDATE task_work_state SET pending_revision = NULL", [])
        .unwrap();
    intake(&conn, 7, witness(1)).unwrap();
}

#[test]
fn existing_preview_three_keeps_pin_first_intake_without_optional_evidence() {
    let conn = schema();
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1,3,?2,'admin','reactivate-3','request','reactivation-3',3)",
        params![FAMILY, PREVIEW_3],
    ).unwrap();
    pin(&conn, PREVIEW_3, INITIAL).unwrap();
    advance(&conn, ENROLLMENT).unwrap();
    receipt(
        &conn,
        PREVIEW_3,
        7,
        ("intaker", "phase-approve"),
        Value::Null,
        "legacy-intake",
    )
    .unwrap();
    assert_eq!(state(&conn), ENROLLMENT);
}
