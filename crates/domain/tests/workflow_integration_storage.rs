use rusqlite::{Connection, ErrorCode, limits::Limit, params};
use serde_json::json;
use tixology_domain::MIGRATIONS;

const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREVIEW_3: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
const PREVIEW_4: &str = "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524";
const PREFIX: &str = "https://tixology.dev/workflows/reviewed-build#";
const REPO: &str = "9007199254740993";
const REF: &str = "refs/heads/main";
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";
const MERGE: &str = "3333333333333333333333333333333333333333";
const TIP: &str = "4444444444444444444444444444444444444444";
const TREE: &str = "5555555555555555555555555555555555555555";
const SHA: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
const AUTHORIZE_AT: i64 = 7_100_000;
const LEASE_AT: i64 = 7_500_000;
const LEASE_END: i64 = 9_500_000;
const MERGED_AT: i64 = 8_000_000;
const RECORD_AT: i64 = 9_000_000;

fn schema28() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 5)
        .unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in &MIGRATIONS[..28] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES
         ('{PREVIEW_3}', '{FAMILY}', '2.0.0-role-lease-preview.3', ''),
         ('{PREVIEW_4}', '{FAMILY}', '2.0.0-role-lease-preview.4', '');
         INSERT INTO workflow_activations VALUES
         ('{FAMILY}', 1, '{PREVIEW_4}', 'admin', 'activate', 'request', 'activation', 1);
         INSERT INTO nodes (id, path, title, version) VALUES ('work', '/task/work/', 'Work', 7);
         INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES ('issuer-root', 'operator', 'issuer', 'task', '/task/', 5, 1, 1),
                ('review-root', 'operator', 'review-admin', 'task', '/task/', 33, 1, 1),
                ('integration-root', 'operator', 'integration-admin', 'task', '/task/', 33, 1, 1);
         INSERT INTO grants
          (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth, expires_at)
         VALUES ('builder-grant', 'issuer-root', 'issuer', 'builder', 'task', '/task/work/', 4, 0, 2, NULL),
                ('ontology-grant', 'review-root', 'review-admin', 'ontologist', 'task', '/task/work/', 33, 0, 2, NULL),
                ('technical-grant', 'review-root', 'review-admin', 'technician', 'task', '/task/work/', 33, 0, 2, NULL),
                ('maintainer-grant', 'integration-root', 'integration-admin', 'maintainer', 'task', '/task/work/', 33, 0, 2, 20),
                ('integrator-grant', 'integration-root', 'integration-admin', 'integrator', 'task', '/task/work/', 32, 0, 2, 20),
                ('self-integrator-grant', 'integration-root', 'integration-admin', 'maintainer', 'task', '/task/work/', 32, 0, 2, 20);
         INSERT INTO workflow_review_authority VALUES
          ('ontology-grant', 'ontology', 'admin', 1), ('technical-grant', 'technical', 'admin', 1);"
    )).unwrap();
    conn
}

fn upgrade(conn: &Connection) {
    conn.execute_batch(MIGRATIONS.get(28).expect("schema 29 migration is absent"))
        .unwrap();
}

fn refused(result: rusqlite::Result<usize>) {
    let error = result.expect_err("invalid write succeeded");
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{error}"
    );
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn state(conn: &Connection) -> String {
    conn.query_row(
        "SELECT state FROM task_workflow_pins WHERE task_id = 'work'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn pin_update(conn: &Connection, state: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'work'",
        [format!("{PREFIX}{state}")],
    )
}

fn target(conn: &Connection, digest: &str, repo: &str, branch: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_task_integration_targets
         (task_id, digest, provider, host, repository_id, repository_owner, repository_name,
          target_ref, initial_enrollment_issuer, actor, event_id, request_digest, recorded_at)
         VALUES ('work', ?1, 'github', 'github.com', ?2, 'example', 'fixture',
                 ?3, 'issuer', 'admin', 'accept', 'accept-request', 10)",
        params![digest, repo, branch],
    )
}

fn nominate(conn: &Connection, grant: &str, kind: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_integration_authority
         (grant_id, task_id, kind, designated_by, event_id, recorded_at)
         VALUES (?1, 'work', ?2, 'admin', 'designation-' || ?1, 20)",
        params![grant, kind],
    )
}

fn lineage(grant: &str, actor: &str, issuer: &str, root: &str) -> String {
    json!([
        {"id":grant,"parent_id":root,"issuer":issuer,"recipient":actor},
        {"id":root,"parent_id":null,"issuer":"operator","recipient":issuer}
    ])
    .to_string()
}

fn admitted() -> Connection {
    let conn = schema28();
    upgrade(&conn);
    target(&conn, PREVIEW_4, REPO, REF).unwrap();
    conn
}

fn initial_enroll(conn: &Connection, digest: &str) {
    let builder = lineage("builder-grant", "builder", "issuer", "issuer-root");
    conn.execute_batch(&format!(
        "UPDATE task_workflow_pins SET state = '{PREFIX}enrollment' WHERE task_id = 'work';
         INSERT INTO workflow_transition_receipts
          (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
           request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
           evidence, evidence_digest, recorded_at)
         VALUES ('work', '{PREFIX}accept-phase-transition', '{digest}', '{PREFIX}phase-dependency-review',
                 '{PREFIX}enrollment', 'review-admin', 'intake', 'intake', 'request',
                 7, 'admin', 'review-root', '[]', '{{}}', 'evidence', 100);
         INSERT INTO workflow_enrollment_grants VALUES ('builder-grant', 'work', '{digest}', 7, '[]');
         UPDATE task_workflow_pins SET state = '{PREFIX}artifact-ready' WHERE task_id = 'work';
         INSERT INTO workflow_transition_receipts
          (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
           request_digest, work_revision, acceptance_actor, builder, authority_grant, authority_lineage,
           evidence, evidence_digest, recorded_at)
         VALUES ('work', '{PREFIX}enroll-transition', '{digest}', '{PREFIX}enrollment',
                 '{PREFIX}artifact-ready', 'builder', 'enrollment', 'enrollment', 'request', 7,
                 'admin', 'builder', 'builder-grant', '{builder}',
                 '{{\"issuer\":\"issuer\",\"intake_event_id\":\"intake\"}}', 'evidence', 200);
         INSERT INTO workflow_attempts VALUES ('work', 1, '{digest}', 7, 'enrollment', 200);"
    )).unwrap();
}

fn artifact(conn: &Connection, base: &str, head: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts VALUES ('work', 1, 'artifact', ?1, ?2, ?3, 1, 'x')",
        params![SHA, base, head],
    )
}

fn builder_claim(conn: &Connection, digest: &str) {
    conn.execute_batch(&format!(
        "INSERT INTO workflow_role_lease_claims
         (task_id, attempt, role, generation, digest, work_revision, state, holder, grant_id,
          expires_at, event_id, idempotency_key, request_digest, recorded_at)
         VALUES ('work', 1, '{PREFIX}builder', 1, '{digest}', 7, '{PREFIX}artifact-ready',
                 'builder', 'builder-grant', 4000000, 'builder-claim', 'builder-claim', 'request', 1000000);"
    )).unwrap();
}

fn submit_record(conn: &Connection, digest: &str, to_state: &str) {
    let lineage = lineage("builder-grant", "builder", "issuer", "issuer-root");
    conn.execute_batch(&format!(
        "INSERT INTO workflow_attempt_builder_evidence
         (task_id, attempt, digest, work_revision, generation, actor, grant_id, event_id,
          enrollment_event, intake_event, acceptance_actor, enrollment_issuer, authority_lineage, recorded_at)
         VALUES ('work', 1, '{digest}', 7, 1, 'builder', 'builder-grant', 'artifact',
                 'enrollment', 'intake', 'admin', 'issuer', '{lineage}', 2000000);
         INSERT INTO workflow_attempt_receipts
         (task_id, attempt, transition, digest, work_revision, from_state, to_state, role,
          generation, actor, grant_id, event_id, artifact_event, idempotency_key,
          request_digest, evidence_digest, recorded_at)
         VALUES ('work', 1, '{PREFIX}submit-transition', '{digest}', 7, '{PREFIX}artifact-ready',
                 '{PREFIX}{to_state}', '{PREFIX}builder', 1, 'builder', 'builder-grant',
                 'artifact', 'artifact', 'submit', 'request', 'evidence', 2000000);"
    )).unwrap();
}

fn submit(conn: &Connection, digest: &str) {
    builder_claim(conn, digest);
    submit_record(conn, digest, "ontology-ready");
}

fn pin_digest(conn: &Connection) -> String {
    conn.query_row(
        "SELECT digest FROM task_workflow_pins WHERE task_id = 'work'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn approve(conn: &Connection, digest: &str, technical: bool) {
    review_outcome(conn, digest, technical, false);
}

fn review_outcome(conn: &Connection, digest: &str, technical: bool, reject: bool) {
    let (role, actor, grant, from, transition, to, prior, time) = if technical {
        (
            "technical-reviewer",
            "technician",
            "technical-grant",
            "technical-review-ready",
            "approve-technical-transition",
            "integration-ready",
            " 'ontologist-approved' ",
            5_000_000,
        )
    } else {
        (
            "ontology-reviewer",
            "ontologist",
            "ontology-grant",
            "ontology-ready",
            "approve-ontology-transition",
            "technical-review-ready",
            "NULL",
            3_000_000,
        )
    };
    let (transition, to, outcome) = if reject {
        (
            if technical {
                "request-technical-changes-transition"
            } else {
                "request-ontology-changes-transition"
            },
            "rework-enrollment",
            "rejected",
        )
    } else {
        (transition, to, "approved")
    };
    let lineage = lineage(grant, actor, "review-admin", "review-root");
    let end = time + 2_000_000;
    let approved_at = time + 1_000_000;
    conn.execute_batch(&format!(
        "INSERT INTO workflow_attempt_review_claims
         (task_id, attempt, role, generation, digest, work_revision, state, actor, grant_id,
          authority_lineage, authority_expires_at, expires_at, enrollment_event, artifact_event,
          base, head, sha256, ontology_event, event_id, idempotency_key, request_digest, recorded_at)
         VALUES ('work', 1, '{PREFIX}{role}', 1, '{digest}', 7, '{PREFIX}{from}', '{actor}', '{grant}', '{lineage}', NULL,
                 {end}, 'enrollment', 'artifact', '{BASE}', '{HEAD}', '{SHA}', {prior}, '{actor}-claim', 'claim', 'request', {time});
         INSERT INTO workflow_attempt_review_receipts
         (task_id, attempt, transition, digest, work_revision, from_state, to_state, role, generation,
          actor, grant_id, authority_lineage, enrollment_event, artifact_event, base, head, sha256,
          ontology_event, event_id, idempotency_key, request_digest, verification, findings, evidence_digest, recorded_at)
         VALUES ('work', 1, '{PREFIX}{transition}', '{digest}', 7, '{PREFIX}{from}', '{PREFIX}{to}', '{PREFIX}{role}', 1,
                 '{actor}', '{grant}', '{lineage}', 'enrollment', 'artifact', '{BASE}', '{HEAD}', '{SHA}', {prior},
                 '{actor}-{outcome}', 'review', 'request', 'localGitDiff', 'findings', 'evidence', {approved_at});"
    )).unwrap();
}

fn integration_ready() -> Connection {
    let conn = admitted();
    initial_enroll(&conn, PREVIEW_4);
    artifact(&conn, BASE, HEAD).unwrap();
    submit(&conn, PREVIEW_4);
    approve(&conn, PREVIEW_4, false);
    approve(&conn, PREVIEW_4, true);
    nominate(&conn, "maintainer-grant", "maintainer").unwrap();
    nominate(&conn, "integrator-grant", "integrator").unwrap();
    conn
}

fn authorize(
    conn: &Connection,
    repo: &str,
    head_repo: &str,
    pr: &str,
    ontology_event: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_integration_authorizations
         (task_id, attempt, digest, work_revision, artifact_event, base, head, sha256, ontology_event,
          technical_event, repository_id, target_ref, base_repository_id, head_repository_id,
          pull_request_id, pull_request_number, pull_state, pull_merged, actor, grant_id,
          authority_lineage, event_id, idempotency_key, request_digest, evidence_digest, recorded_at)
         VALUES ('work', 1, ?1, 7, 'artifact', ?2, ?3, ?4, ?5,
                 'technician-approved', ?6, ?7, ?6, ?8, ?9, '17', 'open', 0, 'maintainer',
                 'maintainer-grant', ?10, 'authorization', 'authorization', 'request', 'evidence', ?11)",
        params![pin_digest(conn), BASE, HEAD, SHA, ontology_event, repo, REF, head_repo, pr,
            lineage("maintainer-grant", "maintainer", "integration-admin", "integration-root"), AUTHORIZE_AT],
    )
}

fn integration_claim(
    conn: &Connection,
    generation: i64,
    actor: &str,
    grant: &str,
    time: i64,
    end: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_integration_claims
         (task_id, attempt, role, generation, digest, work_revision, state, authorization_event,
          actor, grant_id, authority_lineage, authority_expires_at, expires_at, event_id,
          idempotency_key, request_digest, recorded_at)
         VALUES ('work', 1, ?1, ?2, ?3, 7, ?4, 'authorization', ?5, ?6, ?7, 20, ?8,
                 'integration-claim-' || ?2, 'integration-claim-' || ?2, 'request', ?9)",
        params![
            format!("{PREFIX}integrator"),
            generation,
            pin_digest(conn),
            format!("{PREFIX}integration-ready"),
            actor,
            grant,
            lineage(grant, actor, "integration-admin", "integration-root"),
            end,
            time
        ],
    )
}

fn receipt(
    conn: &Connection,
    generation: i64,
    pr: &str,
    merged: i64,
    first_parent: &str,
    pull_head: &str,
    time: i64,
) -> rusqlite::Result<usize> {
    receipt_with_identity(
        conn,
        generation,
        pr,
        merged,
        (first_parent, pull_head),
        time,
        ("integration", "integration"),
    )
}

fn receipt_with_identity(
    conn: &Connection,
    generation: i64,
    pr: &str,
    merged: i64,
    (first_parent, pull_head): (&str, &str),
    time: i64,
    (event, key): (&str, &str),
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_integration_receipts
         (task_id, attempt, transition, digest, work_revision, from_state, to_state, role, generation,
          authorization_event, actor, grant_id, authority_lineage, repository_id, target_ref,
          base_repository_id, head_repository_id, pull_request_id, pull_request_number,
          pull_state, pull_merged, pull_head, merge_commit, first_parent, second_parent, merge_parent_count,
          merge_tree, reviewed_head_tree, target_tip, target_contains_merge, report_merged_at, verification_method,
          event_id, idempotency_key, request_digest, evidence_digest, recorded_at)
         VALUES ('work', 1, ?1, ?2, 7, ?3, ?4, ?5, ?6,
                 'authorization', 'integrator', 'integrator-grant', ?7, ?8, ?9, ?8, ?8, ?10, '17',
                 'closed', 1, ?11, ?12, ?13, ?14, 2, ?15, ?15, ?16, 1, ?17, 'githubMergeCommitAttestation',
                 ?19, ?20, 'request', 'evidence', ?18)",
        params![format!("{PREFIX}integrate-transition"), pin_digest(conn), format!("{PREFIX}integration-ready"),
            format!("{PREFIX}closeout-ready"), format!("{PREFIX}integrator"), generation,
            lineage("integrator-grant", "integrator", "integration-admin", "integration-root"),
            REPO, REF, pr, pull_head, MERGE, first_parent, HEAD, TREE, TIP, merged, time, event, key],
    )
}

fn authorized() -> Connection {
    let conn = integration_ready();
    authorize(&conn, REPO, REPO, "1", "ontologist-approved").unwrap();
    conn
}

fn claimed() -> Connection {
    let conn = authorized();
    integration_claim(
        &conn,
        1,
        "integrator",
        "integrator-grant",
        LEASE_AT,
        LEASE_END,
    )
    .unwrap();
    conn
}

#[test]
fn exact_target_owns_acceptance_pin_and_admission_dirt() {
    let conn = schema28();
    upgrade(&conn);
    refused(conn.execute(
        "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES ('work', ?1, ?2)",
        params![PREVIEW_4, format!("{PREFIX}phase-dependency-review")],
    ));
    refused(target(&conn, PREVIEW_3, REPO, REF));
    refused(target(&conn, PREVIEW_4, "01", REF));
    refused(target(&conn, PREVIEW_4, REPO, "main"));
    conn.execute_batch(
        "CREATE TRIGGER fail_pin BEFORE INSERT ON task_workflow_pins BEGIN SELECT RAISE(IGNORE); END;",
    ).unwrap();
    refused(target(&conn, PREVIEW_4, REPO, REF));
    assert_eq!(count(&conn, "workflow_task_integration_targets"), 0);
    assert_eq!(count(&conn, "task_workflow_pins"), 0);
    let accepted: Option<i64> = conn
        .query_row(
            "SELECT accepted_at FROM nodes WHERE id = 'work'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(accepted, None);
    conn.execute_batch("DROP TRIGGER fail_pin").unwrap();
    target(&conn, PREVIEW_4, REPO, REF).unwrap();
    let binding: (String, i64, String, i64, String) = conn.query_row(
        "SELECT target.repository_id, node.accepted_at, node.accepted_by, node.accepted_implicitly, pin.enrollment_issuer
         FROM workflow_task_integration_targets target JOIN nodes node ON node.id = target.task_id
         JOIN task_workflow_pins pin ON pin.task_id = target.task_id AND pin.digest = target.digest",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
    ).unwrap();
    assert_eq!(
        binding,
        (REPO.into(), 10, "admin".into(), 0, "issuer".into())
    );
    assert_eq!(state(&conn), format!("{PREFIX}phase-dependency-review"));
    assert_eq!(count(&conn, "task_queue_dirty"), 1);
    refused(target(&conn, PREVIEW_4, "901", REF));
    refused(conn.execute(
        "UPDATE workflow_task_integration_targets SET target_ref = 'refs/heads/other'",
        [],
    ));
}

#[test]
fn target_admission_and_phase_membership_are_mutually_exclusive() {
    let conn = schema28();
    upgrade(&conn);
    conn.execute_batch(
        "INSERT INTO workflow_phases (id, path) VALUES ('phase', '/task/phase/');
         INSERT INTO workflow_phase_members VALUES ('phase', 'work');",
    )
    .unwrap();
    refused(target(&conn, PREVIEW_4, REPO, REF));
    conn.execute(
        "DELETE FROM workflow_phase_members WHERE task_id = 'work'",
        [],
    )
    .unwrap();
    target(&conn, PREVIEW_4, REPO, REF).unwrap();
    refused(conn.execute(
        "INSERT INTO workflow_phase_members VALUES ('phase','work')",
        [],
    ));
    conn.execute_batch(
        "INSERT INTO nodes (id, path, title) VALUES ('other','/task/elsewhere/','Other');
         INSERT INTO workflow_phase_members VALUES ('phase','other');",
    )
    .unwrap();
    refused(conn.execute(
        "UPDATE workflow_phase_members SET task_id = 'work' WHERE task_id = 'other'",
        [],
    ));
}

#[test]
fn github_artifacts_require_sha1_in_preview_four_only() {
    let conn = admitted();
    initial_enroll(&conn, PREVIEW_4);
    refused(artifact(&conn, &"1".repeat(64), &"2".repeat(64)));
    assert_eq!(artifact(&conn, BASE, HEAD).unwrap(), 1);

    let legacy = schema28();
    legacy.execute(
        "INSERT INTO workflow_activations VALUES (?1,2,?2,'admin','prior-active','request','prior-active',2)",
        params![FAMILY,PREVIEW_3],
    ).unwrap();
    legacy
        .execute(
            "UPDATE nodes SET accepted_at = 9, accepted_by = 'admin' WHERE id = 'work'",
            [],
        )
        .unwrap();
    legacy.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer) VALUES ('work',?1,?2,'issuer')",
        params![PREVIEW_3,format!("{PREFIX}phase-dependency-review")],
    ).unwrap();
    initial_enroll(&legacy, PREVIEW_3);
    upgrade(&legacy);
    assert_eq!(
        artifact(&legacy, &"1".repeat(64), &"2".repeat(64)).unwrap(),
        1
    );
}

#[test]
fn designation_and_authorization_require_distinct_exact_live_current_roles() {
    let conn = integration_ready();
    refused(nominate(&conn, "integration-root", "maintainer"));
    refused(nominate(&conn, "ontology-grant", "integrator"));
    refused(nominate(&conn, "maintainer-grant", "integrator"));
    refused(conn.execute(
        "INSERT INTO workflow_review_authority VALUES ('integrator-grant', 'ontology', 'admin', 30)", []
    ));
    refused(conn.execute(
        "UPDATE workflow_review_authority SET grant_id = 'integrator-grant' WHERE grant_id = 'ontology-grant'",
        [],
    ));
    refused(authorize(
        &conn,
        "9007199254740992",
        REPO,
        "1",
        "ontologist-approved",
    ));
    refused(authorize(
        &conn,
        REPO,
        "9007199254740992",
        "1",
        "ontologist-approved",
    ));
    refused(authorize(&conn, REPO, REPO, "1", "technician-approved"));
    authorize(&conn, REPO, REPO, "1", "ontologist-approved").unwrap();
    refused(authorize(&conn, REPO, REPO, "2", "ontologist-approved"));
    nominate(&conn, "self-integrator-grant", "integrator").unwrap();
    refused(integration_claim(
        &conn,
        1,
        "maintainer",
        "self-integrator-grant",
        LEASE_AT,
        LEASE_END,
    ));
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
}

#[test]
fn exact_provider_attestation_is_the_only_advancing_receipt() {
    let conn = claimed();
    refused(pin_update(&conn, "closeout-ready"));
    refused(receipt(&conn, 1, "2", MERGED_AT, BASE, HEAD, RECORD_AT));
    refused(receipt(&conn, 1, "1", 7_000_000, BASE, HEAD, RECORD_AT));
    refused(receipt(&conn, 1, "1", MERGED_AT, HEAD, HEAD, RECORD_AT));
    refused(receipt(&conn, 1, "1", MERGED_AT, BASE, MERGE, RECORD_AT));
    refused(receipt_with_identity(
        &conn,
        1,
        "1",
        MERGED_AT,
        (BASE, HEAD),
        RECORD_AT,
        ("other-event", "integration-claim-1"),
    ));
    refused(receipt_with_identity(
        &conn,
        1,
        "1",
        MERGED_AT,
        (BASE, HEAD),
        RECORD_AT,
        ("intake", "unique-key"),
    ));
    conn.execute_batch(
        "INSERT INTO workflow_phases (id,path,stage,revision)
         VALUES ('prior','/task/prior/','review_approved','revision'), ('next','/task/next/','building','other');
         INSERT INTO workflow_phase_prerequisites (consumer_id,producer_id) VALUES ('next','prior');
         DELETE FROM task_queue_dirty;"
    ).unwrap();
    let phases = count(&conn, "workflow_phases");
    assert_eq!(
        receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT).unwrap(),
        1
    );
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
    assert_eq!(count(&conn, "workflow_phases"), phases);
    assert_eq!(count(&conn, "task_queue_dirty"), 0);
    let phase: (String, Option<String>) = conn
        .query_row(
            "SELECT stage,merge_commit FROM workflow_phases WHERE id = 'prior'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(phase, ("review_approved".into(), None));
    assert_eq!(count(&conn, "workflow_phase_prerequisites"), 1);
    let open: i64 = conn
        .query_row("SELECT task_open FROM nodes WHERE id = 'work'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(open, 1);
    let applied: String = conn.query_row(
        "SELECT transition FROM workflow_attempt_pin_applications WHERE event_id = 'integration'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(applied, format!("{PREFIX}integrate-transition"));
    refused(pin_update(&conn, "integration-ready"));
    refused(receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT));
}

#[test]
fn replacing_expired_lease_or_revoking_authorizer_fences_new_proof() {
    let conn = claimed();
    refused(receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, LEASE_END));
    assert_eq!(
        integration_claim(
            &conn,
            2,
            "integrator",
            "integrator-grant",
            LEASE_END,
            LEASE_END + 2_000_000
        )
        .unwrap(),
        1
    );
    refused(receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT));
    conn.execute(
        "UPDATE grants SET revoked_at = 9 WHERE id = 'maintainer-grant'",
        [],
    )
    .unwrap();
    refused(receipt(&conn, 2, "1", MERGED_AT, BASE, HEAD, LEASE_END));
    assert_eq!(
        count(&conn, "workflow_attempt_integration_authorizations"),
        1
    );
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
}

#[test]
fn ignored_nested_pin_or_marker_write_rolls_back_proof() {
    let conn = claimed();
    for (table, operation) in [
        ("task_workflow_pins", "UPDATE OF state"),
        ("workflow_attempt_pin_applications", "INSERT"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER fail_integration BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT));
        assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
        assert_eq!(count(&conn, "workflow_attempt_integration_receipts"), 0);
        conn.execute_batch("DROP TRIGGER fail_integration").unwrap();
    }
    receipt(&conn, 1, "1", MERGED_AT, BASE, HEAD, RECORD_AT).unwrap();
}

#[test]
fn untouched_implicit_acceptance_can_convert_but_explicit_acceptance_cannot() {
    for implicit in [true, false] {
        let conn = schema28();
        upgrade(&conn);
        conn.execute(
            "UPDATE nodes SET accepted_at = 2, accepted_by = 'creator', accepted_implicitly = ?1 WHERE id = 'work'",
            [implicit],
        ).unwrap();
        if implicit {
            target(&conn, PREVIEW_4, REPO, REF).unwrap();
            let accepted: (i64,String,i64) = conn.query_row(
                "SELECT accepted_at, accepted_by, accepted_implicitly FROM nodes WHERE id = 'work'",
                [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
            ).unwrap();
            assert_eq!(accepted, (10, "admin".into(), 0));
        } else {
            refused(target(&conn, PREVIEW_4, REPO, REF));
            assert_eq!(count(&conn, "task_workflow_pins"), 0);
        }
    }
}

#[test]
fn preview_four_uses_the_existing_rework_binding_and_one_shot_attempt_ladder() {
    let conn = admitted();
    initial_enroll(&conn, PREVIEW_4);
    artifact(&conn, BASE, HEAD).unwrap();
    submit(&conn, PREVIEW_4);
    review_outcome(&conn, PREVIEW_4, false, true);
    assert_eq!(state(&conn), format!("{PREFIX}rework-enrollment"));
    let builder = lineage("replacement-grant", "builder", "issuer", "issuer-root");
    conn.execute_batch(&format!(
        r#"INSERT INTO grants
         (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES ('replacement-grant','issuer-root','issuer','builder','task','/task/work/',4,0,2),
                ('replacement-read','issuer-root','issuer','builder','task','/task/work/',1,0,2);
         INSERT INTO task_handoffs
         (principal, idempotency_key, request_digest, response,
          workflow_task_id, workflow_operation_key, workflow_event_id)
         VALUES ('issuer','workflow-rework:["work","provision"]','request',
                 '{{"task":null,"grants":[{{"id":"replacement-grant"}},{{"id":"replacement-read"}}]}}',
                 'work','provision','provision');
         INSERT INTO workflow_rework_grant_bindings
         (task_id,attempt,generation,rejected_attempt,rejection_event,digest,work_revision,issuer,builder,
          grant_id,scoped_grants,provision_key,provision_event,recorded_at)
         VALUES ('work',2,1,1,'ontologist-rejected','{PREVIEW_4}',7,'issuer','builder',
                 'replacement-grant','["replacement-grant","replacement-read"]',
                 'workflow-rework:["work","provision"]','provision',5000000);
         INSERT INTO workflow_rework_enrollments
         (task_id,attempt,binding_generation,rejected_attempt,rejection_event,digest,work_revision,actor,
          grant_id,enrollment_issuer,intake_event,acceptance_actor,authority_lineage,event_id,idempotency_key,
          request_digest,evidence_digest,recorded_at)
         VALUES ('work',2,1,1,'ontologist-rejected','{PREVIEW_4}',7,'builder','replacement-grant',
                 'issuer','intake','admin','{builder}','replacement-enrollment','replacement-enrollment',
                 'request','evidence',6000000);"#
    )).unwrap();
    let attempt: (i64, String) = conn.query_row(
        "SELECT attempt, grant_id FROM workflow_attempt_effective_enrollments WHERE task_id = 'work' ORDER BY attempt DESC LIMIT 1",
        [], |row| Ok((row.get(0)?,row.get(1)?)),
    ).unwrap();
    assert_eq!(attempt, (2, "replacement-grant".into()));
    assert_eq!(state(&conn), format!("{PREFIX}artifact-ready"));
    refused(pin_update(&conn, "ontology-ready"));
}

#[path = "workflow_integration_storage/single_parent.rs"]
mod single_parent;
