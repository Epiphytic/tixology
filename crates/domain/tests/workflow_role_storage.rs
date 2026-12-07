use rusqlite::{Connection, ErrorCode, params};
use tixology_domain::MIGRATIONS;

const PREVIEW_DIGEST: &str = "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd";
const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
const ENROLL: &str = "https://tixology.dev/workflows/reviewed-build#enroll-transition";
const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const SUBMIT: &str = "https://tixology.dev/workflows/reviewed-build#submit-transition";
const START: i64 = 2_000_000;
const END: i64 = 3_000_000;
const SHA256_X: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

fn schema_25() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in &MIGRATIONS[..25] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES
            ('{PREVIEW_DIGEST}', '{FAMILY}', '2.0.0-role-lease-preview.1', ''),
            ('legacy', '{FAMILY}', '1.0.0', '');
         INSERT INTO grants
            (id, issuer, recipient, tree, branch, actions, delegable, depth, expires_at)
         VALUES ('root', 'operator', 'reviewer', 'task', '/task/', 5, 1, 1, NULL);
         INSERT INTO grants
            (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth, expires_at)
         VALUES ('builder-grant', 'root', 'reviewer', 'builder', 'task', '/task/preview/', 4, 0, 2, 4),
                ('legacy-grant', 'root', 'reviewer', 'builder', 'task', '/task/legacy/', 4, 0, 2, NULL),
                ('other-grant', 'root', 'reviewer', 'other', 'task', '/task/preview/', 4, 0, 2, NULL);
         INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by) VALUES
            ('preview', '/task/preview/', 'Preview', 7, 1, 'reviewer'),
            ('legacy', '/task/legacy/', 'Legacy', 7, 1, 'reviewer');
         INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) VALUES
            ('preview', '{PREVIEW_DIGEST}', '{ARTIFACT_READY}', 'reviewer'),
            ('legacy', 'legacy', '{ARTIFACT_READY}', 'reviewer');
         INSERT INTO workflow_enrollment_grants VALUES
            ('builder-grant', 'preview', '{PREVIEW_DIGEST}', 7, '[]'),
            ('legacy-grant', 'legacy', 'legacy', 7, '[]');"
    ))
    .unwrap();
    legacy_receipt(
        &conn,
        "preview",
        ENROLL,
        (ENROLLMENT, ARTIFACT_READY),
        "enroll-preview",
        "enroll-key",
        "builder-grant",
    )
    .unwrap();
    legacy_receipt(
        &conn,
        "legacy",
        ENROLL,
        (ENROLLMENT, ARTIFACT_READY),
        "enroll-legacy",
        "enroll-key",
        "legacy-grant",
    )
    .unwrap();
    conn
}

fn upgrade(conn: &Connection) {
    let migration = MIGRATIONS.get(25).expect("schema 26 migration is absent");
    conn.execute_batch(migration).unwrap();
}

fn legacy_receipt(
    conn: &Connection,
    task: &str,
    transition: &str,
    states: (&str, &str),
    event: &str,
    key: &str,
    grant: &str,
) -> rusqlite::Result<usize> {
    let (from_state, to_state) = states;
    conn.execute(
        "INSERT INTO workflow_transition_receipts
            (task_id, transition, digest, from_state, to_state, actor, event_id,
             idempotency_key, request_digest, work_revision, acceptance_actor, builder,
             authority_grant, authority_lineage, evidence, evidence_digest, recorded_at)
         VALUES (?1, ?2, (SELECT digest FROM task_workflow_pins WHERE task_id = ?1), ?3, ?4, 'builder', ?5, ?6, 'request', 7, 'reviewer', 'builder',
                 ?7, '[]', '{}', 'evidence', 1000000)",
        params![task, transition, from_state, to_state, event, key, grant],
    )
}

fn open_attempt(
    conn: &Connection,
    task: &str,
    number: i64,
    revision: i64,
    enrollment_event: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempts
            (task_id, attempt, digest, work_revision, enrollment_event, opened_at)
         VALUES (?1, ?2, (SELECT digest FROM task_workflow_pins WHERE task_id = ?1), ?3, ?4, 1000000)",
        params![task, number, revision, enrollment_event],
    )
}

fn attempt_fixture() -> Connection {
    let conn = schema_25();
    upgrade(&conn);
    open_attempt(&conn, "preview", 1, 7, "enroll-preview").unwrap();
    conn
}

fn claim(
    conn: &Connection,
    generation: i64,
    key: &str,
    holder: &str,
    grant: &str,
    recorded_at: i64,
    expires_at: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
            (task_id, attempt, role, generation, digest, work_revision, state, holder, grant_id,
             expires_at, event_id, idempotency_key, request_digest, recorded_at)
         VALUES ('preview', 1, ?1, ?2, ?9, 7, ?3, ?4, ?5, ?6,
                 'claim-' || ?2, ?7, 'claim-fingerprint', ?8)",
        params![
            BUILDER,
            generation,
            ARTIFACT_READY,
            holder,
            grant,
            expires_at,
            key,
            recorded_at,
            PREVIEW_DIGEST
        ],
    )
}

fn claim_builder(
    conn: &Connection,
    generation: i64,
    key: &str,
    from: i64,
    until: i64,
) -> rusqlite::Result<usize> {
    claim(
        conn,
        generation,
        key,
        "builder",
        "builder-grant",
        from,
        until,
    )
}

fn stage_artifact(conn: &Connection, event: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts (task_id, attempt, event_id, sha256, base, head, bytes, patch)
         VALUES ('preview', 1, ?1, ?2, ?3, ?4, 1, 'x')",
        params![event, SHA256_X, "1".repeat(40), "2".repeat(40)],
    )
}

fn submit(
    conn: &Connection,
    generation: i64,
    actor: &str,
    grant: &str,
    artifact_event: &str,
    key: &str,
    recorded_at: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_receipts
            (task_id, attempt, transition, digest, work_revision, from_state, to_state, role,
             generation, actor, grant_id, event_id, artifact_event, idempotency_key, request_digest,
             evidence_digest, recorded_at)
         VALUES ('preview', 1, ?1, ?11, 7, ?2, ?3, ?4,
                 ?5, ?6, ?7, 'submission', ?8, ?9, 'submit-fingerprint', 'evidence', ?10)",
        params![
            SUBMIT,
            ARTIFACT_READY,
            ONTOLOGY_READY,
            BUILDER,
            generation,
            actor,
            grant,
            artifact_event,
            key,
            recorded_at,
            PREVIEW_DIGEST
        ],
    )
}

fn submit_builder(
    conn: &Connection,
    generation: i64,
    key: &str,
    time: i64,
) -> rusqlite::Result<usize> {
    submit(
        conn,
        generation,
        "builder",
        "builder-grant",
        "submission",
        key,
        time,
    )
}

fn state(conn: &Connection, task: &str) -> String {
    conn.query_row(
        "SELECT state FROM task_workflow_pins WHERE task_id = ?1",
        [task],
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
fn opens_only_first_preview_attempt_from_matching_enrollment() {
    let conn = schema_25();
    upgrade(&conn);
    refused(open_attempt(&conn, "legacy", 1, 7, "enroll-legacy"));
    refused(open_attempt(&conn, "preview", 2, 7, "enroll-preview"));
    refused(open_attempt(&conn, "preview", 1, 8, "enroll-preview"));
    refused(open_attempt(&conn, "preview", 1, 7, "enroll-legacy"));
    assert_eq!(
        open_attempt(&conn, "preview", 1, 7, "enroll-preview").unwrap(),
        1
    );
}

#[test]
fn lease_history_only_accepts_exact_next_generation_after_expiry() {
    let conn = attempt_fixture();
    refused(claim_builder(&conn, 2, "gap", START, END));
    refused(claim(
        &conn,
        1,
        "other-actor",
        "other",
        "other-grant",
        START,
        END,
    ));
    refused(claim_builder(&conn, 1, "elapsed", START, START));
    refused(claim_builder(&conn, 1, "beyond-grant", START, 4_000_001));
    assert_eq!(claim_builder(&conn, 1, "first", START, END).unwrap(), 1);
    refused(claim_builder(
        &conn,
        2,
        "too-soon",
        END - 1,
        END + 1_000_000,
    ));
    refused(claim_builder(&conn, 3, "gap-again", END, END + 1_000_000));
    assert_eq!(
        claim_builder(&conn, 2, "second", END, END + 1_000_000).unwrap(),
        1
    );

    let history: Vec<(i64, String, i64)> = conn
        .prepare("SELECT generation, idempotency_key, expires_at FROM workflow_role_lease_claims ORDER BY generation")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        history,
        vec![(1, "first".into(), END), (2, "second".into(), 4_000_000)]
    );
}

#[test]
fn lease_length_accepts_inclusive_one_and_three_hundred_seconds() {
    let conn = attempt_fixture();
    conn.execute(
        "UPDATE grants SET expires_at = NULL WHERE id = 'builder-grant'",
        [],
    )
    .unwrap();

    refused(claim_builder(&conn, 1, "short", START, END - 1));
    assert_eq!(claim_builder(&conn, 1, "minimum", START, END).unwrap(), 1);
    let maximum = END + 300_000_000;
    refused(claim_builder(&conn, 2, "long", END, maximum + 1));
    assert_eq!(claim_builder(&conn, 2, "maximum", END, maximum).unwrap(), 1);
}

#[test]
fn subsecond_lease_must_end_at_grant_expiry() {
    let conn = attempt_fixture();
    let now = 3_500_000;
    refused(claim_builder(&conn, 1, "short", now, 3_900_000));
    assert_eq!(
        claim_builder(&conn, 1, "capped", now, 4_000_000).unwrap(),
        1
    );
}

#[test]
fn receipt_cannot_use_superseded_lease_at_an_earlier_time() {
    let conn = attempt_fixture();
    claim_builder(&conn, 1, "first", START, END).unwrap();
    claim_builder(&conn, 2, "second", END, 4_000_000).unwrap();
    stage_artifact(&conn, "submission").unwrap();

    refused(submit_builder(&conn, 1, "build", START));
    assert_eq!(state(&conn, "preview"), ARTIFACT_READY);
}

#[test]
fn receipt_cannot_predate_lease_claim() {
    let conn = attempt_fixture();
    claim_builder(&conn, 1, "first", START, END).unwrap();
    stage_artifact(&conn, "submission").unwrap();

    refused(submit_builder(&conn, 1, "build", START - 1));
    assert_eq!(state(&conn, "preview"), ARTIFACT_READY);
}

#[test]
fn only_exact_receipt_advances_pin_with_linked_artifact() {
    let conn = attempt_fixture();
    claim_builder(&conn, 1, "first", START, END).unwrap();
    refused(submit_builder(&conn, 1, "build", START));
    stage_artifact(&conn, "submission").unwrap();
    refused(submit(
        &conn,
        1,
        "builder",
        "builder-grant",
        "different-event",
        "build",
        START,
    ));
    refused(submit(
        &conn,
        1,
        "other",
        "other-grant",
        "submission",
        "build",
        START,
    ));
    refused(submit(
        &conn,
        1,
        "builder",
        "other-grant",
        "submission",
        "build",
        START,
    ));
    refused(submit_builder(&conn, 2, "build", START));
    refused(submit_builder(&conn, 1, "build", END));
    refused(conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'preview'",
        [ONTOLOGY_READY],
    ));
    assert_eq!(state(&conn, "preview"), ARTIFACT_READY);
    claim_builder(&conn, 2, "second", END, END + 1_000_000).unwrap();
    refused(submit_builder(&conn, 1, "build", END));
    assert_eq!(submit_builder(&conn, 2, "build", END).unwrap(), 1);
    assert_eq!(state(&conn, "preview"), ONTOLOGY_READY);

    let linked: (i64, String, String) = conn
        .query_row(
            "SELECT receipt.generation, artifact.sha256, artifact.patch
         FROM workflow_attempt_receipts receipt JOIN workflow_attempt_artifacts artifact
           ON artifact.task_id = receipt.task_id AND artifact.attempt = receipt.attempt
          AND artifact.event_id = receipt.artifact_event",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(linked, (2, SHA256_X.into(), "x".into()));
    refused(submit_builder(&conn, 2, "repeat", END));
    refused(conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'preview'",
        [ARTIFACT_READY],
    ));
    assert_eq!(state(&conn, "preview"), ONTOLOGY_READY);
}

#[test]
fn submitted_attempt_cannot_claim_again_after_previous_lease_expires() {
    let conn = attempt_fixture();
    claim_builder(&conn, 1, "first", START, END).unwrap();
    stage_artifact(&conn, "submission").unwrap();
    submit_builder(&conn, 1, "build", START).unwrap();

    refused(claim_builder(&conn, 2, "after-submit", END, 4_000_000));
    assert_eq!(state(&conn, "preview"), ONTOLOGY_READY);
}

#[test]
fn revocation_fences_claims_and_receipts() {
    let conn = attempt_fixture();
    claim_builder(&conn, 1, "first", START, END).unwrap();
    stage_artifact(&conn, "submission").unwrap();
    conn.execute(
        "UPDATE grants SET revoked_at = 2 WHERE id = 'builder-grant'",
        [],
    )
    .unwrap();
    refused(submit_builder(&conn, 1, "build", START));
    refused(claim_builder(&conn, 2, "next", END, END + 1_000_000));
    assert_eq!(state(&conn, "preview"), ARTIFACT_READY);
}

#[test]
fn immutable_history_rejects_update_delete_and_sqlite_replace() {
    let conn = attempt_fixture();
    claim_builder(&conn, 1, "first", START, END).unwrap();
    stage_artifact(&conn, "submission").unwrap();
    submit_builder(&conn, 1, "build", START).unwrap();

    for (table, column) in [
        ("workflow_attempts", "opened_at"),
        ("workflow_role_lease_claims", "expires_at"),
        ("workflow_attempt_artifacts", "event_id"),
        ("workflow_attempt_receipts", "recorded_at"),
    ] {
        refused(conn.execute(&format!("UPDATE {table} SET {column} = {column}"), []));
        refused(conn.execute(&format!("DELETE FROM {table}"), []));
        refused(conn.execute(
            &format!("INSERT OR REPLACE INTO {table} SELECT * FROM {table}"),
            [],
        ));
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 1, "{table}");
    }
}

#[test]
fn task_actor_operation_keys_span_legacy_claim_and_attempt_receipts() {
    let conn = attempt_fixture();
    refused(claim_builder(&conn, 1, "enroll-key", START, END));
    claim_builder(&conn, 1, "first", START, END).unwrap();
    refused(claim_builder(&conn, 2, "first", END, END + 1_000_000));
    refused(legacy_receipt(
        &conn,
        "preview",
        "legacy-bypass",
        (ARTIFACT_READY, ARTIFACT_READY),
        "other-event",
        "first",
        "builder-grant",
    ));
    refused(legacy_receipt(
        &conn,
        "preview",
        "legacy-bypass",
        (ARTIFACT_READY, ARTIFACT_READY),
        "other-event",
        "different-key",
        "builder-grant",
    ));
    stage_artifact(&conn, "submission").unwrap();
    refused(submit_builder(&conn, 1, "first", START));
    refused(submit_builder(&conn, 1, "enroll-key", START));
    submit_builder(&conn, 1, "build", START).unwrap();
}

#[test]
fn schema_26_preserves_schema_25_artifacts_and_legacy_receipts() {
    let conn = schema_25();
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'legacy'",
        [ONTOLOGY_READY],
    )
    .unwrap();
    legacy_receipt(
        &conn,
        "legacy",
        SUBMIT,
        (ARTIFACT_READY, ONTOLOGY_READY),
        "legacy-build",
        "legacy-build-key",
        "legacy-grant",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_artifacts (task_id, transition, sha256, base, head, bytes, patch)
         VALUES ('legacy', ?1, ?2, ?3, ?4, 1, 'x')",
        params![SUBMIT, SHA256_X, "1".repeat(40), "2".repeat(40)],
    )
    .unwrap();

    upgrade(&conn);
    let before: (String, String, String) = conn.query_row(
        "SELECT receipt.event_id, artifact.sha256, artifact.patch
         FROM workflow_transition_receipts receipt JOIN workflow_artifacts artifact USING (task_id, transition)
         WHERE receipt.task_id = 'legacy'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).unwrap();
    assert_eq!(before, ("legacy-build".into(), SHA256_X.into(), "x".into()));
    assert_eq!(state(&conn, "legacy"), ONTOLOGY_READY);

    let next = "https://tixology.dev/workflows/reviewed-build#approve-ontology-transition";
    let next_state = "https://tixology.dev/workflows/reviewed-build#tix-ready";
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'legacy'",
        [next_state],
    )
    .unwrap();
    legacy_receipt(
        &conn,
        "legacy",
        next,
        (ONTOLOGY_READY, next_state),
        "legacy-review",
        "first",
        "legacy-grant",
    )
    .unwrap();
    assert_eq!(state(&conn, "legacy"), next_state);
    let attempts: i64 = conn
        .query_row("SELECT COUNT(*) FROM workflow_attempts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(attempts, 0);
}

#[test]
fn schema_26_fences_pin_migration_to_and_from_preview_before_attempt() {
    let conn = schema_25();
    upgrade(&conn);
    let intake = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
    conn.execute_batch(&format!(
        "INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by) VALUES
             ('legacy-intake', '/task/legacy-intake/', 'Legacy intake', 7, 1, 'reviewer'),
             ('preview-intake', '/task/preview-intake/', 'Preview intake', 7, 1, 'reviewer');
         INSERT INTO task_workflow_pins (task_id, digest, state) VALUES
             ('legacy-intake', 'legacy', '{intake}'),
             ('preview-intake', '{PREVIEW_DIGEST}', '{intake}');
         INSERT INTO workflow_activations VALUES
             ('{FAMILY}', 1, '{PREVIEW_DIGEST}', 'reviewer', 'preview-activation', 'request', 'event', 1);"
    ))
    .unwrap();
    let migrate = |task, old_digest, new_digest, activation| {
        conn.execute(
            "INSERT INTO workflow_pin_migrations
                 (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
                  activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1, 1, ?2, ?3, ?4, ?5, 7, ?6, 'reviewer', 'event', 'migrate', 'request', 1)",
            params![task, FAMILY, old_digest, new_digest, intake, activation],
        )
    };
    refused(migrate("legacy-intake", "legacy", PREVIEW_DIGEST, 1));
    conn.execute(
        "INSERT INTO workflow_activations VALUES
             (?1, 2, 'legacy', 'reviewer', 'legacy-activation', 'request', 'event', 1)",
        [FAMILY],
    )
    .unwrap();
    refused(migrate("preview-intake", PREVIEW_DIGEST, "legacy", 2));
}
