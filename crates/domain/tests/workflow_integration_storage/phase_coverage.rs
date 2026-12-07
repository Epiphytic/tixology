use super::*;

const PHASE: &str = "nearest";
const PATH: &str = "/task/outer/nearest/";
const REVIEW_REVISION: &str = "phase-review-a";
const SET_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EVIDENCE_DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const REQUEST_DIGEST: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const CLOCK: i64 = 13_000_000;

fn finished_child() -> Connection {
    finish(phase_child::ready_child())
}

fn finish(conn: Connection) -> Connection {
    closeout::work_revision(&conn);
    claim_valid_integration(&conn);
    single_parent_result(&conn, Report::default()).unwrap();
    closeout::closeout_result(&conn, closeout::Closeout::default()).unwrap();
    conn.execute(
        "UPDATE workflow_phases SET revision=?1,stage='review_approved' WHERE id=?2",
        params![REVIEW_REVISION, PHASE],
    )
    .unwrap();
    conn
}

fn designate(conn: &Connection, grant: &str, event: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_phase_coverage_authority
         (grant_id,phase_id,phase_path,designated_by,event_id,recorded_at)
         VALUES (?1,?2,?3,'admin',?4,12000000)",
        params![grant, PHASE, PATH, event],
    )
}

fn reviewer_grant(conn: &Connection, grant: &str, actor: &str) {
    conn.execute(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES (?1,'review-root','review-admin',?2,'task',?3,33,0,2)",
        params![grant, actor, PATH],
    )
    .unwrap();
}

fn child(task: &str) -> serde_json::Value {
    json!({
        "attempt": 1, "closeout_event": "closeout", "integration_event": "single-parent-result",
        "task_id": task, "work_revision": 7,
    })
}

struct Header<'a> {
    epoch: i64,
    actor: &'a str,
    grant: &'a str,
    event: &'a str,
    key: &'a str,
    clock: i64,
    set_digest: &'a str,
    manifest: String,
}

impl Default for Header<'_> {
    fn default() -> Self {
        Self {
            epoch: 2,
            actor: "coverage-reviewer",
            grant: "coverage-grant",
            event: "coverage-event",
            key: "coverage-key",
            clock: CLOCK,
            set_digest: SET_DIGEST,
            manifest: json!([child("work")]).to_string(),
        }
    }
}

fn record(conn: &Connection, input: Header<'_>) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_phase_coverage_receipts
         (phase_id,phase_path,phase_accepted_by,phase_revision,epoch,actor,grant_id,authority_lineage,
          event_id,idempotency_key,request_digest,evidence_digest,child_set_digest,children_json,recorded_at)
         VALUES (?1,?2,'phase-acceptor',?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![
            PHASE, PATH, REVIEW_REVISION, input.epoch, input.actor, input.grant,
            lineage(input.grant,input.actor,"review-admin","review-root"),input.event,input.key,
            REQUEST_DIGEST,EVIDENCE_DIGEST,input.set_digest,input.manifest,input.clock
        ],
    )
}

#[test]
fn a_preexisting_phase_identifier_cannot_be_replaced_to_reset_its_epoch() {
    let conn = current_schema();
    conn.execute(
        "INSERT INTO workflow_phases (id,path,stage,revision) VALUES ('old','/task/old/','review_approved','A')",
        [],
    ).unwrap();
    refused(conn.execute(
        "INSERT OR REPLACE INTO workflow_phases (id,path,stage,revision)
         VALUES ('old','/task/replaced/','review_approved','A')",
        [],
    ));
}

#[test]
fn repeated_and_returning_phase_progress_cannot_reuse_an_old_epoch() {
    let conn = current_schema();
    conn.execute(
        "INSERT INTO workflow_phases (id,path,accepted_at,accepted_by,stage,revision)
         VALUES ('old','/task/old/',1,'owner','review_approved','A')",
        [],
    )
    .unwrap();
    for sql in [
        "UPDATE workflow_phases SET stage='review_approved' WHERE id='old'",
        "UPDATE workflow_phases SET stage='suspended',revision='B' WHERE id='old'",
        "UPDATE workflow_phases SET stage='review_approved',revision='A' WHERE id='old'",
    ] {
        conn.execute(sql, []).unwrap();
    }
    let final_epoch: (i64,String,String) = conn.query_row(
        "SELECT epoch,phase_revision,stage FROM workflow_current_phase_coverage_scope WHERE phase_id='old'",
        [],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).unwrap();
    assert_eq!(final_epoch, (4, "A".into(), "review_approved".into()));
    refused(conn.execute("UPDATE workflow_phase_epochs SET epoch=1 WHERE epoch=4", []));
    refused(conn.execute("DELETE FROM workflow_phase_epochs WHERE epoch=4", []));
}

#[test]
fn an_independent_review_records_one_normalized_owned_child_without_progress_or_queue_effects() {
    let conn = finished_child();
    reviewer_grant(&conn, "coverage-grant", "coverage-reviewer");
    designate(&conn, "coverage-grant", "designation").unwrap();
    conn.execute_batch("DELETE FROM task_queue_dirty; DELETE FROM task_watch_dirty;")
        .unwrap();
    record(&conn, Header::default()).unwrap();
    let child: (String, String, String, i64, String) = conn.query_row(
        "SELECT task_id,integration_event,closeout_event,position,merge_commit FROM workflow_phase_coverage_children",
        [],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
    ).unwrap();
    assert_eq!(
        child,
        (
            "work".into(),
            "single-parent-result".into(),
            "closeout".into(),
            0,
            MERGE.into()
        )
    );
    assert_eq!(
        count(&conn, "workflow_phase_epochs WHERE phase_id='nearest'"),
        2
    );
    assert_eq!(count(&conn, "workflow_phase_coverage_receipts"), 1);
    assert_eq!(count(&conn, "task_queue_dirty"), 0);
    assert_eq!(count(&conn, "task_watch_dirty"), 0);
    assert_eq!(state(&conn), format!("{PREFIX}done"));
}

#[test]
fn an_ignored_normalized_write_rolls_back_the_header_and_allows_same_key_retry() {
    let conn = finished_child();
    reviewer_grant(&conn, "coverage-grant", "coverage-reviewer");
    designate(&conn, "coverage-grant", "designation").unwrap();
    conn.execute_batch(
        "CREATE TRIGGER ignore_coverage_child BEFORE INSERT ON workflow_phase_coverage_children
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    refused(record(&conn, Header::default()));
    assert_eq!(count(&conn, "workflow_phase_coverage_receipts"), 0);
    conn.execute_batch("DROP TRIGGER ignore_coverage_child")
        .unwrap();
    record(&conn, Header::default()).unwrap();
}

fn reviewed() -> Connection {
    let conn = finished_child();
    reviewer_grant(&conn, "coverage-grant", "coverage-reviewer");
    designate(&conn, "coverage-grant", "designation").unwrap();
    conn
}

#[test]
fn phase_epochs_backfill_and_failed_inner_advance_never_leaves_live_progress_out_of_sync() {
    let conn = schema_through(36);
    conn.execute(
        "INSERT INTO workflow_phases (id,path,accepted_at,accepted_by,revision,stage)
         VALUES ('existing','/task/existing/',1,'owner','existing-revision','review_approved')",
        [],
    )
    .unwrap();
    conn.execute_batch(MIGRATIONS[36]).unwrap();
    let scope = || {
        conn.query_row(
            "SELECT json_array(epoch,phase_revision,stage) FROM workflow_current_phase_coverage_scope WHERE phase_id='existing'",
            [],
            |r| r.get::<_,String>(0),
        ).unwrap()
    };
    let original = json!([1, "existing-revision", "review_approved"]).to_string();
    assert_eq!(scope(), original);
    refused(conn.execute(
        "INSERT INTO workflow_phase_epochs VALUES ('existing',4,'existing-revision','review_approved',NULL)",
        [],
    ));
    conn.execute_batch(
        "CREATE TRIGGER skip_epoch BEFORE INSERT ON workflow_phase_epochs BEGIN SELECT RAISE(IGNORE); END;",
    ).unwrap();
    refused(conn.execute(
        "UPDATE workflow_phases SET revision='unapplied' WHERE id='existing'",
        [],
    ));
    assert_eq!(scope(), original);
    conn.execute_batch("DROP TRIGGER skip_epoch").unwrap();
    conn.execute(
        "UPDATE workflow_phases SET revision='new' WHERE id='existing'",
        [],
    )
    .unwrap();
    assert_eq!(scope(), json!([2, "new", "review_approved"]).to_string());
}

#[test]
fn a_coverage_set_is_unique_at_each_epoch_and_archived_when_a_revision_returns() {
    let conn = reviewed();
    record(&conn, Header::default()).unwrap();
    refused(record(
        &conn,
        Header {
            event: "second-event",
            key: "second-key",
            set_digest: EVIDENCE_DIGEST,
            ..Header::default()
        },
    ));
    conn.execute_batch(
        "UPDATE workflow_phases SET revision='phase-review-b',stage='suspended' WHERE id='nearest';
         UPDATE workflow_phases SET revision='phase-review-a',stage='review_approved' WHERE id='nearest';"
    ).unwrap();
    refused(record(
        &conn,
        Header {
            event: "second-event",
            key: "second-key",
            ..Header::default()
        },
    ));
    refused(record(
        &conn,
        Header {
            epoch: 4,
            event: "second-event",
            ..Header::default()
        },
    ));
    record(
        &conn,
        Header {
            epoch: 4,
            event: "second-event",
            key: "second-key",
            ..Header::default()
        },
    )
    .unwrap();
    assert_eq!(count(&conn, "workflow_phase_coverage_receipts"), 2);
    assert_eq!(count(&conn, "workflow_phase_coverage_children"), 2);
    refused(conn.execute("DELETE FROM workflow_phase_coverage_children", []));
    refused(conn.execute(
        "UPDATE workflow_phase_coverage_receipts SET epoch=4 WHERE event_id='coverage-event'",
        [],
    ));
}

#[test]
fn the_manifest_requires_bounded_exact_typed_and_immediately_owned_children() {
    let conn = reviewed();
    let mut wrong_revision = child("work");
    wrong_revision["work_revision"] = json!(8);
    let mut wrong_event = child("work");
    wrong_event["closeout_event"] = json!("unrelated");
    let mut extra = child("work");
    extra["extra"] = json!(1);
    let mut wrong_type = child("work");
    wrong_type["attempt"] = json!("1");
    for manifest in [
        "{".into(),
        "[]".into(),
        "[null]".into(),
        json!([child("work"), child("work")]).to_string(),
        json!(vec![child("work"); 33]).to_string(),
        serde_json::to_string_pretty(&json!([child("work")])).unwrap(),
        json!([child("unknown")]).to_string(),
        json!([wrong_revision]).to_string(),
        json!([wrong_event]).to_string(),
        json!([wrong_type]).to_string(),
        json!([extra]).to_string(),
    ] {
        refused(record(
            &conn,
            Header {
                manifest,
                ..Header::default()
            },
        ));
    }
    assert_eq!(count(&conn, "workflow_phase_coverage_receipts"), 0);
    record(&conn, Header::default()).unwrap();
    assert_eq!(
        count(
            &conn,
            "workflow_phase_coverage_terminal_children WHERE phase_id='outer'"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "workflow_phase_coverage_terminal_children WHERE phase_id='nearest'"
        ),
        1
    );
}

#[test]
fn an_old_child_or_phase_participant_cannot_record_coverage_under_another_leaf() {
    let conn = reviewed();
    conn.execute(
        "INSERT INTO workflow_phase_audit VALUES ('audit','nearest','earlier-phase-reviewer',10,'progress','{}')",[],
    ).unwrap();
    for (grant, actor) in [
        ("historical-phase-grant", "earlier-phase-reviewer"),
        ("historical-child-grant", "technician"),
        ("historical-issuer-grant", "issuer"),
    ] {
        reviewer_grant(&conn, grant, actor);
        designate(&conn, grant, grant).unwrap();
        refused(record(
            &conn,
            Header {
                actor,
                grant,
                ..Header::default()
            },
        ));
    }
    assert_eq!(count(&conn, "workflow_phase_coverage_receipts"), 0);
    record(&conn, Header::default()).unwrap();
    let (issuer, technician, technician_lineage, integrator, integration_lineage) = conn
        .query_row(
            "SELECT enrollment_issuer, technical_actor, technical_lineage,
                    integrator, integration_lineage
             FROM workflow_phase_coverage_terminal_chain
             WHERE phase_id = ?1 AND task_id = 'work' AND attempt = 1",
            [PHASE],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(issuer, "issuer");
    assert_eq!(technician, "technician");
    assert_eq!(integrator, "integrator");
    assert!(
        serde_json::from_str::<serde_json::Value>(&technician_lineage)
            .unwrap()
            .is_array()
    );
    assert!(
        serde_json::from_str::<serde_json::Value>(&integration_lineage)
            .unwrap()
            .is_array()
    );
}

#[test]
fn phase_coverage_designation_and_audit_have_disjoint_roles_and_phase_events() {
    let conn = finished_child();
    reviewer_grant(&conn, "earlier-phase-grant", "earlier-reviewer");
    conn.execute(
        "INSERT INTO workflow_phase_authority VALUES ('earlier-phase-grant','admin',1)",
        [],
    )
    .unwrap();
    refused(designate(&conn, "earlier-phase-grant", "designation"));
    reviewer_grant(&conn, "coverage-grant", "coverage-reviewer");
    conn.execute(
        "INSERT INTO workflow_phase_audit VALUES ('audit','nearest','audit-actor',10,'progress','{}')",[],
    ).unwrap();
    refused(designate(&conn, "coverage-grant", "audit"));
    designate(&conn, "coverage-grant", "designation").unwrap();
    let reverse = conn
        .execute(
            "INSERT INTO workflow_phase_authority VALUES ('coverage-grant','admin',1)",
            [],
        )
        .unwrap_err();
    assert!(
        reverse
            .to_string()
            .contains("cannot designate another workflow authority"),
        "{reverse}"
    );
    refused(record(
        &conn,
        Header {
            event: "designation",
            ..Header::default()
        },
    ));
    refused(record(
        &conn,
        Header {
            event: "audit",
            ..Header::default()
        },
    ));
    record(&conn, Header::default()).unwrap();
    refused(conn.execute("INSERT INTO workflow_phase_audit VALUES ('coverage-event','nearest','audit-actor',10,'progress','{}')",[]));
}

#[test]
fn opted_in_phase_audit_preserves_original_actor_and_accepts_new_events() {
    let conn = finished_child();
    conn.execute(
        "INSERT INTO workflow_phase_audit VALUES ('legacy','nearest','original',1,'progress','{}')",
        [],
    )
    .unwrap();
    reviewer_grant(&conn, "coverage-grant", "coverage-reviewer");
    designate(&conn, "coverage-grant", "designation").unwrap();
    for invalid in [
        "DELETE FROM workflow_phase_audit WHERE event_id='legacy'",
        "UPDATE workflow_phase_audit SET actor='other' WHERE event_id='legacy'",
        "INSERT OR REPLACE INTO workflow_phase_audit VALUES ('legacy','nearest','other',2,'progress','{}')",
    ] {
        refused(conn.execute(invalid, []));
    }
    conn.execute(
        "INSERT INTO workflow_phase_audit VALUES ('fresh','nearest','other',3,'progress','{}')",
        [],
    )
    .unwrap();
    assert_eq!(count(&conn, "workflow_phase_audit"), 2);
}

#[test]
fn an_exact_phase_path_task_is_eligible_when_the_owned_target_proof_matches() {
    let conn = finish(phase_child::ready_child_at(PATH));
    assert_eq!(
        count(
            &conn,
            "workflow_phase_coverage_terminal_children WHERE path = '/task/outer/nearest/'"
        ),
        1
    );
    reviewer_grant(&conn, "coverage-grant", "coverage-reviewer");
    designate(&conn, "coverage-grant", "designation").unwrap();
    record(&conn, Header::default()).unwrap();
    assert_eq!(count(&conn, "workflow_phase_coverage_children"), 1);
}
