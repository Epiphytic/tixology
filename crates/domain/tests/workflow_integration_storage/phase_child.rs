use super::*;

const DIGEST: &str = "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";
const VERSION: &str = "2.0.0-role-lease-preview.11";

fn schema() -> Connection {
    let conn = current_schema();
    activate_preview(&conn, DIGEST, VERSION);
    conn
}

fn phases(conn: &Connection) {
    conn.execute_batch(
        "UPDATE nodes SET path='/task/outer/nearest/work/' WHERE id='work';
         UPDATE grants SET branch='/task/outer/nearest/work/' WHERE branch='/task/work/';
         INSERT INTO workflow_phases (id,path,accepted_at,accepted_by) VALUES
            ('outer','/task/outer/',2,'outer-acceptor'),
            ('nearest','/task/outer/nearest/',4,'phase-acceptor'),
            ('producer','/task/producer/',3,'producer-acceptor');
         INSERT INTO workflow_phase_members (phase_id,task_id) VALUES
            ('outer','work'),('nearest','work');",
    )
    .unwrap();
}

fn child_target(
    conn: &Connection,
    owner: Option<&str>,
    path: Option<&str>,
    accepted_at: Option<i64>,
    accepted_by: Option<&str>,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_task_integration_targets
         (task_id,digest,provider,host,repository_id,repository_owner,repository_name,target_ref,
          initial_enrollment_issuer,actor,event_id,request_digest,recorded_at,
          owning_phase_id,owning_phase_path,owning_phase_accepted_at,owning_phase_accepted_by)
         VALUES ('work',?1,'github','github.com',?2,'example','fixture',?3,
                 'issuer','admin','accept','accept-request',10,?4,?5,?6,?7)",
        params![DIGEST, REPO, REF, owner, path, accepted_at, accepted_by],
    )
}

fn admit_child(conn: &Connection) -> rusqlite::Result<usize> {
    child_target(
        conn,
        Some("nearest"),
        Some("/task/outer/nearest/"),
        Some(4),
        Some("phase-acceptor"),
    )
}

#[test]
fn preview_eleven_requires_the_exact_target_at_fresh_pin_admission() {
    let conn = schema();
    refused(conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work',?1,?2,'issuer')",
        params![DIGEST, format!("{PREFIX}phase-dependency-review")],
    ));
}

#[test]
fn a_nearest_accepted_phase_child_commits_the_exact_owner_with_target_and_acceptance() {
    let conn = schema();
    phases(&conn);
    refused(child_target(&conn, None, None, None, None));
    refused(child_target(
        &conn,
        Some("outer"),
        Some("/task/outer/"),
        Some(2),
        Some("outer-acceptor"),
    ));
    refused(child_target(
        &conn,
        Some("nearest"),
        Some("/task/outer/nearest/"),
        Some(3),
        Some("phase-acceptor"),
    ));
    refused(child_target(
        &conn,
        Some("nearest"),
        Some("/task/outer/nearest/"),
        Some(4),
        None,
    ));
    assert_eq!(count(&conn, "task_workflow_pins"), 0);
    admit_child(&conn).unwrap();
    let accepted: (i64, String, String, i64, String) = conn
        .query_row(
            "SELECT node.accepted_at,node.accepted_by,target.owning_phase_id,
                target.owning_phase_accepted_at,target.owning_phase_accepted_by
         FROM nodes node JOIN workflow_task_integration_targets target ON target.task_id=node.id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        accepted,
        (
            10,
            "admin".into(),
            "nearest".into(),
            4,
            "phase-acceptor".into()
        )
    );
    assert_eq!(
        count(&conn, "workflow_phase_child_integration_ownership"),
        1
    );
    assert_eq!(state(&conn), format!("{PREFIX}phase-dependency-review"));
}

#[test]
fn an_older_preview_remains_standalone_and_new_standalone_is_supported() {
    let old = current_schema();
    activate_preview(
        &old,
        changed_head::PREVIEW_10,
        "2.0.0-role-lease-preview.10",
    );
    phases(&old);
    refused(target(&old, changed_head::PREVIEW_10, REPO, REF));
    let conn = schema();
    target(&conn, DIGEST, REPO, REF).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}phase-dependency-review"));
    assert_eq!(
        count(&conn, "workflow_phase_child_integration_ownership"),
        0
    );
}

#[test]
fn an_unaccepted_nearest_phase_or_previously_accepted_child_cannot_bind() {
    let conn = schema();
    phases(&conn);
    conn.execute(
        "UPDATE workflow_phases SET accepted_at=NULL,accepted_by=NULL WHERE id='nearest'",
        [],
    )
    .unwrap();
    refused(admit_child(&conn));
    refused(child_target(
        &conn,
        Some("outer"),
        Some("/task/outer/"),
        Some(2),
        Some("outer-acceptor"),
    ));
    conn.execute(
        "UPDATE workflow_phases SET accepted_at=4,accepted_by='phase-acceptor' WHERE id='nearest'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE nodes SET accepted_at=9,accepted_by='phase-acceptor' WHERE id='work'",
        [],
    )
    .unwrap();
    refused(admit_child(&conn));
    assert_eq!(count(&conn, "task_workflow_pins"), 0);
}

#[test]
fn binding_freezes_membership_and_acceptance_without_freezing_phase_progress() {
    let conn = schema();
    phases(&conn);
    admit_child(&conn).unwrap();

    for sql in [
        "UPDATE nodes SET path='/task/outside/work/' WHERE id='work'",
        "UPDATE nodes SET accepted_by='another' WHERE id='work'",
        "INSERT OR REPLACE INTO nodes (id,path,title) VALUES ('work','/task/outside/work/','Other')",
        "DELETE FROM workflow_phase_members WHERE task_id='work' AND phase_id='outer'",
        "UPDATE workflow_phase_members SET phase_id='producer' WHERE task_id='work' AND phase_id='nearest'",
        "INSERT INTO workflow_phase_members VALUES ('producer','work')",
        "UPDATE workflow_phases SET path='/task/moved/' WHERE id='nearest'",
        "UPDATE workflow_phases SET accepted_at=5 WHERE id='nearest'",
        "UPDATE workflow_phases SET path='/task/outer/nearest/work/' WHERE id='producer'",
        "INSERT INTO workflow_phases (id,path) VALUES ('nested','/task/outer/nearest/work/')",
        "INSERT OR REPLACE INTO workflow_phases (id,path) VALUES ('nearest','/task/moved/')",
    ] {
        refused(conn.execute(sql, []));
    }

    conn.execute_batch(
        "UPDATE nodes SET title='New title' WHERE id='work';
         INSERT INTO nodes (id,path,title) VALUES ('work','/task/outer/nearest/work/','Imported metadata')
         ON CONFLICT(id) DO UPDATE SET title=excluded.title;
         UPDATE workflow_phases SET revision='next',stage='suspended' WHERE id='nearest';
         INSERT INTO workflow_phases (id,path) VALUES ('unrelated','/task/unrelated/');
         INSERT INTO nodes (id,path,title) VALUES ('sibling','/task/outer/nearest/sibling/','Sibling');
         UPDATE nodes SET accepted_at=11,accepted_by='phase-acceptor' WHERE id='sibling';",
    ).unwrap();
    assert_eq!(
        count(&conn, "workflow_phase_child_integration_ownership"),
        1
    );
    assert_eq!(count(&conn, "workflow_task_integration_targets"), 1);
}

pub(super) fn ready_child() -> Connection {
    ready_child_at("/task/outer/nearest/work/")
}

pub(super) fn ready_child_at(path: &str) -> Connection {
    let conn = schema();
    phases(&conn);
    conn.execute("UPDATE nodes SET path=?1 WHERE id='work'", [path])
        .unwrap();
    conn.execute(
        "UPDATE grants SET branch=?1 WHERE branch='/task/outer/nearest/work/'",
        [path],
    )
    .unwrap();
    admit_child(&conn).unwrap();
    initial_enroll(&conn, DIGEST);
    start_build(&conn, DIGEST);
    artifact(&conn, BASE, HEAD).unwrap();
    submit_record(&conn, DIGEST, "artifact-committed");
    dispatch_build(&conn, DIGEST);
    approve(&conn, DIGEST, false);
    approve(&conn, DIGEST, true);
    nominate(&conn, "maintainer-grant", "maintainer").unwrap();
    nominate(&conn, "integrator-grant", "integrator").unwrap();
    conn
}

fn add_inherited_prerequisite(conn: &Connection) {
    conn.execute("INSERT INTO workflow_phase_prerequisites (consumer_id,producer_id) VALUES ('outer','producer')",[]).unwrap();
}

fn prereq_ready(conn: &Connection, ready: bool) {
    let (stage, merge) = if ready {
        ("verified_integration", Some(MERGE))
    } else {
        ("building", None)
    };
    conn.execute(
        "UPDATE workflow_phases SET stage=?1,merge_commit=?2 WHERE id='producer'",
        params![stage, merge],
    )
    .unwrap();
}

#[test]
fn an_inherited_phase_blocker_fences_every_forward_proof_but_not_invalidation() {
    let conn = ready_child();
    add_inherited_prerequisite(&conn);
    assert_eq!(count(&conn, "workflow_phase_child_integration_blockers"), 1);
    assert_eq!(count(&conn, "workflow_current_integration_context"), 1);
    assert_eq!(
        count(&conn, "workflow_current_forward_integration_context"),
        0
    );
    refused(authorize(&conn, REPO, REPO, "1", "ontologist-approved"));
    prereq_ready(&conn, true);
    authorize(&conn, REPO, REPO, "1", "ontologist-approved").unwrap();
    prereq_ready(&conn, false);
    refused(integration_claim(
        &conn,
        1,
        "integrator",
        "integrator-grant",
        LEASE_AT,
        LEASE_END,
    ));
    prereq_ready(&conn, true);
    integration_claim(
        &conn,
        1,
        "integrator",
        "integrator-grant",
        LEASE_AT,
        LEASE_END,
    )
    .unwrap();
    prereq_ready(&conn, false);
    refused(single_parent_result(&conn, Report::default()));
    assert_eq!(count(&conn, "workflow_current_changed_head_context"), 1);
    changed_head::invalidate(&conn, changed_head::Observation::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}rework-enrollment"));
    assert_eq!(count(&conn, "workflow_current_rework_gate"), 1);
    assert_eq!(count(&conn, "workflow_current_integration_lease"), 0);
}

#[test]
fn a_phase_member_closes_only_when_its_outer_phase_and_direct_dependencies_are_ready() {
    let conn = ready_child();
    closeout::work_revision(&conn);
    claim_valid_integration(&conn);
    add_inherited_prerequisite(&conn);
    refused(single_parent_result(&conn, Report::default()));
    prereq_ready(&conn, true);
    single_parent_result(&conn, Report::default()).unwrap();
    prereq_ready(&conn, false);
    refused(closeout::closeout_result(
        &conn,
        closeout::Closeout::default(),
    ));
    prereq_ready(&conn, true);
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title) VALUES ('dependency','/task/dependency/','Dependency');
         INSERT INTO edges (from_id,to_id,kind) VALUES ('work','dependency','depends_on');",
    )
    .unwrap();
    refused(closeout::closeout_result(
        &conn,
        closeout::Closeout::default(),
    ));
    conn.execute(
        "INSERT INTO task_state (task_id,completed_at) VALUES ('dependency',1)",
        [],
    )
    .unwrap();
    closeout::closeout_result(&conn, closeout::Closeout::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}done"));
    assert_eq!(count(&conn, "workflow_closeout_completion_witness"), 1);
    assert_eq!(
        count(&conn, "workflow_phase_child_integration_ownership"),
        1
    );
}

#[test]
fn a_child_cannot_bind_from_incomplete_or_false_materialized_memberships() {
    let conn = schema();
    phases(&conn);
    conn.execute(
        "DELETE FROM workflow_phase_members WHERE phase_id='nearest'",
        [],
    )
    .unwrap();
    refused(child_target(
        &conn,
        Some("outer"),
        Some("/task/outer/"),
        Some(2),
        Some("outer-acceptor"),
    ));
    conn.execute_batch(
        "INSERT INTO workflow_phase_members VALUES ('nearest','work'),('producer','work');",
    )
    .unwrap();
    refused(admit_child(&conn));
    conn.execute_batch(
        "DELETE FROM workflow_phase_members WHERE phase_id IN ('producer','outer');",
    )
    .unwrap();
    refused(admit_child(&conn));
    conn.execute(
        "INSERT INTO workflow_phase_members VALUES ('outer','work')",
        [],
    )
    .unwrap();
    admit_child(&conn).unwrap();
}

#[test]
fn ignoring_nested_pin_or_node_acceptance_write_rolls_back_entire_phase_binding() {
    let conn = schema();
    phases(&conn);
    for (operation, table) in [
        ("INSERT", "task_workflow_pins"),
        ("UPDATE OF accepted_at", "nodes"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER fault BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        ))
        .unwrap();
        refused(admit_child(&conn));
        assert_eq!(count(&conn, "workflow_task_integration_targets"), 0);
        assert_eq!(count(&conn, "task_workflow_pins"), 0);
        assert_eq!(
            count(
                &conn,
                "(SELECT 1 FROM nodes WHERE id='work' AND accepted_at IS NOT NULL)"
            ),
            0
        );
        assert_eq!(count(&conn, "workflow_phase_members"), 2);
        conn.execute_batch("DROP TRIGGER fault").unwrap();
    }
    admit_child(&conn).unwrap();
}

#[test]
fn a_blocked_phase_child_does_not_expose_fresh_reviewer_authority() {
    let conn = schema();
    phases(&conn);
    admit_child(&conn).unwrap();
    initial_enroll(&conn, DIGEST);
    start_build(&conn, DIGEST);
    artifact(&conn, BASE, HEAD).unwrap();
    submit_record(&conn, DIGEST, "artifact-committed");
    dispatch_build(&conn, DIGEST);
    assert_eq!(count(&conn, "workflow_attempt_review_authority"), 1);
    add_inherited_prerequisite(&conn);
    assert_eq!(count(&conn, "workflow_attempt_review_authority"), 0);
    prereq_ready(&conn, true);
    approve(&conn, DIGEST, false);
    assert_eq!(state(&conn), format!("{PREFIX}technical-review-ready"));
}

#[test]
fn migrating_a_completed_preview_ten_keeps_its_exact_target_and_integration_receipt() {
    let conn = schema_through(35);
    activate_preview(
        &conn,
        changed_head::PREVIEW_10,
        "2.0.0-role-lease-preview.10",
    );
    integration_fixture(&conn, changed_head::PREVIEW_10);
    claim_valid_integration(&conn);
    single_parent_result(&conn, Report::default()).unwrap();
    let receipt = || {
        conn.query_row(
            "SELECT json_array(event_id,authorization_event,digest,merge_commit,recorded_at)
             FROM workflow_attempt_single_parent_integration_receipts",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
    };
    let old = receipt();
    conn.execute_batch(MIGRATIONS[35]).unwrap();
    assert_eq!(old, receipt());
    assert_eq!(
        count(
            &conn,
            "(SELECT 1 FROM workflow_task_integration_targets WHERE owning_phase_id IS NULL AND owning_phase_path IS NULL AND owning_phase_accepted_at IS NULL AND owning_phase_accepted_by IS NULL)"
        ),
        1
    );
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
    assert_eq!(
        count(&conn, "workflow_phase_child_integration_ownership"),
        0
    );
}

#[test]
fn a_text_prefix_that_is_not_a_phase_path_cannot_own_a_child() {
    let conn = schema();
    phases(&conn);
    conn.execute_batch(
        "INSERT INTO workflow_phases (id,path,accepted_at,accepted_by)
         VALUES ('partial','/task/outer/nearest/wor',5,'phase-acceptor');
         INSERT INTO workflow_phase_members VALUES ('partial','work');",
    )
    .unwrap();
    refused(child_target(
        &conn,
        Some("partial"),
        Some("/task/outer/nearest/wor"),
        Some(5),
        Some("phase-acceptor"),
    ));
    refused(admit_child(&conn));
    conn.execute(
        "DELETE FROM workflow_phase_members WHERE phase_id='partial'",
        [],
    )
    .unwrap();
    admit_child(&conn).unwrap();
}

#[test]
fn an_already_verified_phase_remains_verified_when_it_explicitly_accepts_an_unaccepted_child() {
    let conn = schema();
    phases(&conn);
    conn.execute(
        "UPDATE workflow_phases SET revision='integrated',stage='verified_integration',merge_commit=?1 WHERE id='nearest'",
        [MERGE],
    ).unwrap();
    admit_child(&conn).unwrap();
    let phase = conn.query_row(
        "SELECT json_array(revision,stage,merge_commit) FROM workflow_phases WHERE id='nearest'",
        [], |r| r.get::<_, String>(0),
    ).unwrap();
    assert_eq!(
        phase,
        json!(["integrated", "verified_integration", MERGE]).to_string()
    );
    assert_eq!(state(&conn), format!("{PREFIX}phase-dependency-review"));
}
