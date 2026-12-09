use super::*;

const PREVIEW_7: &str = "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254";
const PREVIEW_8: &str = "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32";
const TABLE: &str = "workflow_attempt_single_parent_integration_receipts";

fn schema_through(version: usize) -> Connection {
    let conn = schema28();
    for migration in MIGRATIONS.iter().take(version).skip(28) {
        conn.execute_batch(migration).unwrap();
    }
    conn
}

fn current_schema() -> Connection {
    schema_through(MIGRATIONS.len())
}

fn migrate_33(conn: &Connection) {
    conn.execute_batch(MIGRATIONS.get(32).expect("schema 33 migration is absent"))
        .unwrap();
}

fn activate_preview(conn: &Connection, digest: &str, version: &str) {
    conn.execute(
        "INSERT INTO workflow_packages VALUES (?1,?2,?3,'')",
        params![digest, FAMILY, version],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1,2,?2,'admin','activate-new','request','activation-new',2)",
        params![FAMILY,digest],
    ).unwrap();
}

fn start_build(conn: &Connection, digest: &str) {
    builder_claim(conn, digest);
    let builder = lineage("builder-grant", "builder", "issuer", "issuer-root");
    // Historical upgrade fixtures still insert starts before migration 51.
    let has_transition: bool = conn.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM pragma_table_info('workflow_attempt_build_starts') WHERE name = 'transition'
        )",
        [],
        |row| row.get(0),
    ).unwrap();
    let (column, value) = if has_transition {
        (",transition", format!(",'{PREFIX}start-build-transition'"))
    } else {
        ("", String::new())
    };
    conn.execute(
        &format!("INSERT INTO workflow_attempt_build_starts
         (task_id,attempt,role,generation,digest,work_revision,state,enrollment_event,lease_event,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at{column})
         VALUES ('work',1,?1,1,?2,7,?3,'enrollment','builder-claim','builder','builder-grant',?4,
                 'start','start','request',1500000{value})"),
        params![
            format!("{PREFIX}builder"),
            digest,
            format!("{PREFIX}artifact-ready"),
            builder
        ],
    )
    .unwrap();
}

fn dispatch_build(conn: &Connection, digest: &str) {
    let dispatcher = lineage(
        "dispatch-grant",
        "dispatcher",
        "review-admin",
        "review-root",
    );
    conn.execute_batch(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('dispatch-grant','review-root','review-admin','dispatcher','task',
                 (SELECT path FROM nodes WHERE id='work'),33,0,2);
         INSERT INTO workflow_phase_authority VALUES ('dispatch-grant','admin',3);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_attempt_dispatch_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,destination_role,
          actor,grant_id,authority_lineage,enrollment_event,artifact_event,build_start_event,generation,
          base,head,sha256,event_id,idempotency_key,request_digest,recorded_at)
         VALUES ('work',1,?1,?2,7,?3,?4,?5,?6,'dispatcher','dispatch-grant',?7,'enrollment',
                 'artifact','start',1,?8,?9,?10,'dispatch','dispatch','request',2500000)",
        params![format!("{PREFIX}dispatch-artifact-transition"),digest,format!("{PREFIX}artifact-committed"),
            format!("{PREFIX}ontology-ready"),format!("{PREFIX}phase-reviewer"),format!("{PREFIX}ontology-reviewer"),
            dispatcher,BASE,HEAD,SHA],
    ).unwrap();
}

fn integration_fixture(conn: &Connection, digest: &str) {
    target(conn, digest, REPO, REF).unwrap();
    initial_enroll(conn, digest);
    if [PREVIEW_8, closeout::PREVIEW_9, changed_head::PREVIEW_10].contains(&digest) {
        start_build(conn, digest);
        artifact(conn, BASE, HEAD).unwrap();
        submit_record(conn, digest, "artifact-committed");
        dispatch_build(conn, digest);
    } else {
        artifact(conn, BASE, HEAD).unwrap();
        submit(conn, digest);
    }
    approve(conn, digest, false);
    approve(conn, digest, true);
    nominate(conn, "maintainer-grant", "maintainer").unwrap();
    nominate(conn, "integrator-grant", "integrator").unwrap();
}

#[path = "closeout.rs"]
mod closeout;

fn claim_valid_integration(conn: &Connection) {
    authorize(conn, REPO, REPO, "1", "ontologist-approved").unwrap();
    integration_claim(
        conn,
        1,
        "integrator",
        "integrator-grant",
        LEASE_AT,
        LEASE_END,
    )
    .unwrap();
}

fn single_parent_context() -> Connection {
    let conn = current_schema();
    activate_preview(&conn, PREVIEW_8, "2.0.0-role-lease-preview.8");
    integration_fixture(&conn, PREVIEW_8);
    conn
}

fn claimed_single_parent() -> Connection {
    let conn = single_parent_context();
    claim_valid_integration(&conn);
    conn
}

struct Report<'a> {
    first_parent: &'a str,
    pull_head: &'a str,
    merge_commit: &'a str,
    merge_tree: &'a str,
    repository_id: &'a str,
    pull_id: &'a str,
    parent_count: i64,
    reported_at: i64,
    recorded_at: i64,
    event: &'a str,
    key: &'a str,
}

impl Default for Report<'_> {
    fn default() -> Self {
        Self {
            first_parent: BASE,
            pull_head: HEAD,
            merge_commit: MERGE,
            merge_tree: TREE,
            repository_id: REPO,
            pull_id: "1",
            parent_count: 1,
            reported_at: MERGED_AT,
            recorded_at: RECORD_AT,
            event: "single-parent-result",
            key: "single-parent-key",
        }
    }
}

fn single_parent_result(conn: &Connection, report: Report<'_>) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_single_parent_integration_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,generation,authorization_event,
          actor,grant_id,authority_lineage,repository_id,target_ref,base_repository_id,head_repository_id,
          pull_request_id,pull_request_number,pull_state,pull_merged,pull_head,merge_commit,first_parent,
          merge_parent_count,merge_tree,reviewed_head_tree,target_tip,target_contains_merge,report_merged_at,
          verification_method,event_id,idempotency_key,request_digest,evidence_digest,recorded_at)
         VALUES ('work',1,?1,?2,7,?3,?4,?5,1,'authorization','integrator','integrator-grant',
                 ?6,?7,?8,?7,?7,?9,'17','closed',1,?10,?11,?12,?13,?14,?15,?16,1,?17,
                 'githubSingleParentReviewedTreeAttestation',?18,?19,'request','evidence',?20)",
        params![format!("{PREFIX}integrate-transition"), pin_digest(conn), format!("{PREFIX}integration-ready"),
            format!("{PREFIX}closeout-ready"), format!("{PREFIX}integrator"),
            lineage("integrator-grant", "integrator", "integration-admin", "integration-root"),
            report.repository_id,REF,report.pull_id,report.pull_head,report.merge_commit,report.first_parent,
            report.parent_count,report.merge_tree,TREE,TIP,report.reported_at,report.event,report.key,report.recorded_at],
    )
}

#[test]
fn preview_eight_requires_its_atomic_standalone_target() {
    let conn = current_schema();
    activate_preview(&conn, PREVIEW_8, "2.0.0-role-lease-preview.8");
    refused(conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work',?1,?2,'issuer')",
        params![PREVIEW_8, format!("{PREFIX}phase-dependency-review")],
    ));
    target(&conn, PREVIEW_8, REPO, REF).unwrap();
    refused(conn.execute(
        "UPDATE workflow_task_integration_targets SET target_ref = 'refs/heads/other'",
        [],
    ));
}

#[test]
fn preview_eight_applies_only_its_exact_single_parent_result() {
    let conn = claimed_single_parent();
    refused(pin_update(&conn, "closeout-ready"));
    refused(receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT));
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
    single_parent_result(&conn, Report::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
    assert_eq!(count(&conn, "workflow_attempt_integration_receipts"), 0);
    let row: (String, Option<String>, String) = conn.query_row(
        "SELECT merge_method,second_parent,verification_method FROM workflow_attempt_integration_results WHERE task_id = 'work'",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(
        row,
        (
            "single_parent".into(),
            None,
            "githubSingleParentReviewedTreeAttestation".into()
        )
    );
    let registered: (bool, bool) = conn
        .query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM workflow_attempt_operation_keys
                 WHERE task_id = 'work' AND actor = 'integrator' AND idempotency_key = 'single-parent-key'
             ), EXISTS (
                 SELECT 1 FROM workflow_attempt_operation_events WHERE event_id = 'single-parent-result'
             )",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(registered, (true, true));
    refused(pin_update(&conn, "integration-ready"));
    refused(single_parent_result(
        &conn,
        Report {
            event: "new-proof",
            key: "new-proof",
            ..Report::default()
        },
    ));
}

#[test]
fn provider_and_git_assertions_must_match_the_exact_authorization() {
    let conn = claimed_single_parent();
    for report in [
        Report {
            first_parent: HEAD,
            ..Report::default()
        },
        Report {
            pull_head: MERGE,
            ..Report::default()
        },
        Report {
            merge_commit: HEAD,
            ..Report::default()
        },
        Report {
            merge_commit: BASE,
            ..Report::default()
        },
        Report {
            merge_tree: TIP,
            ..Report::default()
        },
        Report {
            repository_id: "9007199254740992",
            ..Report::default()
        },
        Report {
            pull_id: "2",
            ..Report::default()
        },
        Report {
            parent_count: 2,
            ..Report::default()
        },
        Report {
            reported_at: 7_000_000,
            ..Report::default()
        },
        Report {
            recorded_at: LEASE_END,
            ..Report::default()
        },
        Report {
            key: "integration-claim-1",
            ..Report::default()
        },
        Report {
            event: "dispatch",
            ..Report::default()
        },
    ] {
        refused(single_parent_result(&conn, report));
        assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
    }
    single_parent_result(&conn, Report::default()).unwrap();
}

#[test]
fn preview_four_cannot_use_the_single_parent_result_table() {
    let conn = current_schema();
    integration_fixture(&conn, PREVIEW_4);
    claim_valid_integration(&conn);
    refused(single_parent_result(&conn, Report::default()));
    receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
}

#[test]
fn a_wrong_method_cannot_store_a_receipt_without_its_application() {
    let conn = claimed_single_parent();
    conn.execute_batch("DROP TRIGGER workflow_attempt_integration_receipts_guard")
        .unwrap();
    refused(receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT));
    assert_eq!(count(&conn, "workflow_attempt_integration_receipts"), 0);
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));

    let classic = current_schema();
    integration_fixture(&classic, PREVIEW_4);
    claim_valid_integration(&classic);
    classic
        .execute_batch("DROP TRIGGER workflow_attempt_single_parent_integration_receipts_guard")
        .unwrap();
    refused(single_parent_result(&classic, Report::default()));
    assert_eq!(count(&classic, TABLE), 0);
    assert_eq!(state(&classic), format!("{PREFIX}integration-ready"));
}

#[test]
fn an_unfinished_prerequisite_blocks_recording_a_single_parent_result() {
    let conn = claimed_single_parent();
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title) VALUES ('dependency','/task/dependency/','Dependency');
         INSERT INTO edges (from_id,to_id,kind) VALUES ('work','dependency','depends_on');",
    )
    .unwrap();
    refused(single_parent_result(&conn, Report::default()));
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
    conn.execute("DELETE FROM edges WHERE from_id = 'work'", [])
        .unwrap();
    single_parent_result(&conn, Report::default()).unwrap();
}

#[test]
fn classic_record_survives_an_actual_schema_32_to_33_upgrade() {
    let conn = schema_through(32);
    integration_fixture(&conn, PREVIEW_4);
    claim_valid_integration(&conn);
    receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT).unwrap();
    migrate_33(&conn);
    let row: (String, String, String, i64) = conn.query_row(
        "SELECT merge_method,second_parent,event_id,recorded_at FROM workflow_attempt_integration_results WHERE task_id = 'work'",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).unwrap();
    assert_eq!(
        row,
        (
            "classic".into(),
            HEAD.into(),
            "integration".into(),
            RECORD_AT
        )
    );
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
}

#[test]
fn preview_seven_preserves_live_start_across_schema_upgrade() {
    let conn = schema_through(32);
    activate_preview(&conn, PREVIEW_7, "2.0.0-role-lease-preview.7");
    refused(target(&conn, PREVIEW_7, REPO, REF));
    conn.execute(
        "UPDATE nodes SET accepted_at = 10, accepted_by = 'admin' WHERE id = 'work'",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work',?1,?2,'issuer')",
        params![PREVIEW_7, format!("{PREFIX}phase-dependency-review")],
    )
    .unwrap();
    initial_enroll(&conn, PREVIEW_7);
    start_build(&conn, PREVIEW_7);
    migrate_33(&conn);
    artifact(&conn, BASE, HEAD).unwrap();
    submit_record(&conn, PREVIEW_7, "artifact-committed");
    dispatch_build(&conn, PREVIEW_7);
    assert_eq!(state(&conn), format!("{PREFIX}ontology-ready"));
}

#[test]
fn dispatcher_cannot_gain_integration_authority_with_another_grant() {
    let conn = single_parent_context();
    conn.execute_batch(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth,expires_at)
         VALUES ('dispatcher-maintainer','integration-root','integration-admin','dispatcher','task','/task/work/',33,0,2,20),
                ('dispatcher-integrator','integration-root','integration-admin','dispatcher','task','/task/work/',32,0,2,20);",
    ).unwrap();
    nominate(&conn, "dispatcher-maintainer", "maintainer").unwrap();
    nominate(&conn, "dispatcher-integrator", "integrator").unwrap();
    refused(conn.execute(
        "INSERT INTO workflow_attempt_integration_authorizations
         SELECT task_id,attempt,digest,work_revision,artifact_event,base,head,sha256,ontology_event,technical_event,
                repository_id,target_ref,repository_id,repository_id,'1','17','open',0,'dispatcher','dispatcher-maintainer',
                ?1,'bad-authorize','bad-authorize','request','evidence',?2
         FROM workflow_current_integration_context WHERE task_id = 'work'",
        params![lineage("dispatcher-maintainer", "dispatcher", "integration-admin", "integration-root"), AUTHORIZE_AT],
    ));
    authorize(&conn, REPO, REPO, "1", "ontologist-approved").unwrap();
    refused(integration_claim(
        &conn,
        1,
        "dispatcher",
        "dispatcher-integrator",
        LEASE_AT,
        LEASE_END,
    ));
    integration_claim(
        &conn,
        1,
        "integrator",
        "integrator-grant",
        LEASE_AT,
        LEASE_END,
    )
    .unwrap();
}

#[test]
fn ignored_pin_or_marker_write_leaves_no_single_parent_result() {
    let conn = claimed_single_parent();
    for (table, operation) in [
        ("task_workflow_pins", "UPDATE OF state"),
        ("workflow_attempt_pin_applications", "INSERT"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER ignore_result BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(single_parent_result(&conn, Report::default()));
        assert_eq!(count(&conn, TABLE), 0);
        assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
        conn.execute_batch("DROP TRIGGER ignore_result").unwrap();
    }
    single_parent_result(&conn, Report::default()).unwrap();
    let markers: i64 = conn.query_row(
        "SELECT COUNT(*) FROM workflow_attempt_pin_applications WHERE event_id = 'single-parent-result'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(markers, 1);
    refused(conn.execute(
        "UPDATE workflow_attempt_single_parent_integration_receipts SET target_tip = ?1",
        [HEAD],
    ));
}

#[path = "changed_head.rs"]
mod changed_head;

#[path = "phase_child.rs"]
mod phase_child;

#[path = "phase_coverage.rs"]
mod phase_coverage;
