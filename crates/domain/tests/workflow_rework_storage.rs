use rusqlite::{Connection, ErrorCode, limits::Limit, params};
use serde_json::json;
use tixology_domain::MIGRATIONS;

const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREVIEW_1: &str = "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd";
const PREVIEW_2: &str = "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
const PREVIEW_3: &str = "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
const PHASE_READY: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const TECHNICAL_READY: &str =
    "https://tixology.dev/workflows/reviewed-build#technical-review-ready";
const INTEGRATION_READY: &str = "https://tixology.dev/workflows/reviewed-build#integration-ready";
const REWORK: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";
const INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const ENROLL: &str = "https://tixology.dev/workflows/reviewed-build#enroll-transition";
const REWORK_ENROLL: &str =
    "https://tixology.dev/workflows/reviewed-build#enroll-rework-transition";
const SUBMIT: &str = "https://tixology.dev/workflows/reviewed-build#submit-transition";
const ONTOLOGY_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-ontology-transition";
const TECHNICAL_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-technical-transition";
const ONTOLOGY_REJECT: &str =
    "https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition";
const TECHNICAL_REJECT: &str =
    "https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition";
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const ONTOLOGY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-reviewer";
const TECHNICAL: &str = "https://tixology.dev/workflows/reviewed-build#technical-reviewer";
const SECOND: i64 = 1_000_000;
const BASE: &str = "0000000000000000000000000000000000000000";

fn at(attempt: i64) -> i64 {
    attempt * 10 * SECOND
}

fn builder_grant(attempt: i64) -> String {
    format!("builder-{attempt}")
}

fn lineage(grant: &str, actor: &str, issuer: &str, root: &str) -> String {
    json!([
        {"id": grant, "parent_id": root, "issuer": issuer, "recipient": actor},
        {"id": root, "parent_id": null, "issuer": "operator", "recipient": issuer}
    ])
    .to_string()
}

fn schema27() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    // Exercise the same compound SELECT limit as the local Worker host.
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 5)
        .unwrap();

    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in &MIGRATIONS[..27] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES
            ('{PREVIEW_1}', '{FAMILY}', '2.0.0-role-lease-preview.1', ''),
            ('{PREVIEW_2}', '{FAMILY}', '2.0.0-role-lease-preview.2', ''),
            ('{PREVIEW_3}', '{FAMILY}', '2.0.0-role-lease-preview.3', '');
         INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES ('issuer-root', 'operator', 'issuer', 'task', '/task/', 5, 1, 1),
                ('review-root', 'operator', 'review-admin', 'task', '/task/', 33, 1, 1);
         INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES ('ontology-grant', 'review-root', 'review-admin', 'ontologist', 'task', '/task/work/', 33, 0, 2),
                ('technical-grant', 'review-root', 'review-admin', 'technician', 'task', '/task/work/', 33, 0, 2);
         INSERT INTO workflow_review_authority VALUES
            ('ontology-grant', 'ontology', 'operator', 1),
            ('technical-grant', 'technical', 'operator', 1);
         INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by)
         VALUES ('work', '/task/work/', 'Fixture', 7, 1, 'acceptor');"
    )).unwrap();
    conn
}

fn upgrade(conn: &Connection) {
    conn.execute_batch(MIGRATIONS.get(27).expect("schema 28 migration is absent"))
        .unwrap();
}

fn refused(write: rusqlite::Result<usize>) {
    let error = write.expect_err("invalid write succeeded");
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{error}"
    );
}

fn state(conn: &Connection) -> String {
    conn.query_row(
        "SELECT state FROM task_workflow_pins WHERE task_id = 'work'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn pin_update(conn: &Connection, to: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'work'",
        [to],
    )
}

fn latest(conn: &Connection) -> i64 {
    conn.query_row(
        "SELECT MAX(attempt) FROM workflow_attempts WHERE task_id = 'work'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn new_grant(conn: &Connection, grant: &str, expires_at: Option<i64>) {
    conn.execute(
        "INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth, expires_at)
         VALUES (?1, 'issuer-root', 'issuer', 'builder', 'task', '/task/work/', 4, 0, 2, ?2)",
        params![grant, expires_at],
    ).unwrap();
    conn.execute(
        "INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES (?1 || '-read', 'issuer-root', 'issuer', 'builder', 'task', '/task/work/', 1, 0, 2)",
        [grant],
    ).unwrap();
}

fn initial(conn: &Connection, digest: &str) {
    conn.execute(
        "INSERT INTO workflow_activations VALUES (?1, 1, ?2, 'operator', 'activate', 'request', 'activate', 1)",
        params![FAMILY, digest],
    ).unwrap();
    conn.execute(
        "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer)
         VALUES ('work', ?1, ?2, 'issuer')",
        params![digest, PHASE_READY],
    )
    .unwrap();
    pin_update(conn, ENROLLMENT).unwrap();
    conn.execute(
        "INSERT INTO workflow_transition_receipts
         (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
          request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
          evidence, evidence_digest, recorded_at)
         VALUES ('work', ?1, ?2, ?3, ?4, 'intake-reviewer', 'intake', 'intake-key', 'request',
                 7, 'acceptor', 'review-root', '[]', '{}', 'evidence', 100)",
        params![INTAKE, digest, PHASE_READY, ENROLLMENT],
    )
    .unwrap();
    new_grant(conn, "builder-1", None);
    conn.execute(
        "INSERT INTO workflow_enrollment_grants VALUES ('builder-1', 'work', ?1, 7, '[]')",
        [digest],
    )
    .unwrap();
    pin_update(conn, ARTIFACT_READY).unwrap();
    conn.execute(
        "INSERT INTO workflow_transition_receipts
         (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
          request_digest, work_revision, acceptance_actor, builder, authority_grant, authority_lineage,
          evidence, evidence_digest, recorded_at)
         VALUES ('work', ?1, ?2, ?3, ?4, 'builder', 'enroll-1', 'enroll-1', 'request',
                 7, 'acceptor', 'builder', 'builder-1', ?5, ?6, 'evidence', 200)",
        params![
            ENROLL, digest, ENROLLMENT, ARTIFACT_READY,
            lineage("builder-1", "builder", "issuer", "issuer-root"),
            json!({"issuer":"issuer","intake_event_id":"intake"}).to_string(),
        ],
    ).unwrap();
    conn.execute(
        "INSERT INTO workflow_attempts VALUES ('work', 1, ?1, 7, 'enroll-1', 200)",
        [digest],
    )
    .unwrap();
}

fn builder_claim(
    conn: &Connection,
    digest: &str,
    attempt: i64,
    generation: i64,
    grant: &str,
    event: &str,
) -> rusqlite::Result<usize> {
    builder_claim_at(conn, digest, attempt, generation, grant, event, at(attempt))
}

fn builder_claim_at(
    conn: &Connection,
    digest: &str,
    attempt: i64,
    generation: i64,
    grant: &str,
    event: &str,
    time: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
         (task_id, attempt, role, generation, digest, work_revision, state, holder, grant_id,
          expires_at, event_id, idempotency_key, request_digest, recorded_at)
         VALUES ('work', ?1, ?2, ?3, ?4, 7, ?5, 'builder', ?6, ?7, ?8, ?9, 'request', ?10)",
        params![
            attempt,
            BUILDER,
            generation,
            digest,
            ARTIFACT_READY,
            grant,
            time + 4 * SECOND,
            event,
            format!("claim-builder-{attempt}-{generation}"),
            time
        ],
    )
}

fn artifact(conn: &Connection, attempt: i64, head: &str, sha: &str) -> rusqlite::Result<usize> {
    artifact_with_size(conn, attempt, head, sha, 1)
}

fn artifact_with_size(
    conn: &Connection,
    attempt: i64,
    head: &str,
    sha: &str,
    size: usize,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts VALUES ('work', ?1, 'artifact-' || ?1, ?2, ?3, ?4, ?5, ?6)",
        params![attempt, sha, BASE, head, i64::try_from(size).unwrap(), "x".repeat(size)],
    )
}

fn submit(conn: &Connection, digest: &str, attempt: i64) {
    stage_builder_evidence(conn, digest, attempt);
    submit_receipt(conn, digest, attempt).unwrap();
}

fn stage_builder_evidence(conn: &Connection, digest: &str, attempt: i64) {
    let grant = builder_grant(attempt);
    if digest != PREVIEW_1 {
        conn.execute(
            "INSERT INTO workflow_attempt_builder_evidence
             (task_id, attempt, digest, work_revision, generation, actor, grant_id, event_id,
              enrollment_event, intake_event, acceptance_actor, enrollment_issuer, authority_lineage, recorded_at)
             VALUES ('work', ?1, ?2, 7, 1, 'builder', ?3, 'artifact-' || ?1,
                     'enroll-' || ?1, 'intake', 'acceptor', 'issuer', ?4, ?5)",
            params![attempt, digest, grant, lineage(&grant, "builder", "issuer", "issuer-root"), at(attempt) + SECOND],
        ).unwrap();
    }
}

fn submit_receipt(conn: &Connection, digest: &str, attempt: i64) -> rusqlite::Result<usize> {
    let grant = builder_grant(attempt);
    conn.execute(
        "INSERT INTO workflow_attempt_receipts
         (task_id, attempt, transition, digest, work_revision, from_state, to_state, role,
          generation, actor, grant_id, event_id, artifact_event, idempotency_key, request_digest,
          evidence_digest, recorded_at)
         VALUES ('work', ?1, ?2, ?3, 7, ?4, ?5, ?6, 1, 'builder', ?7,
                 'artifact-' || ?1, 'artifact-' || ?1, 'submit-' || ?1, 'request', 'evidence', ?8)",
        params![
            attempt,
            SUBMIT,
            digest,
            ARTIFACT_READY,
            ONTOLOGY_READY,
            BUILDER,
            grant,
            at(attempt) + SECOND
        ],
    )
}

fn build(conn: &Connection, digest: &str, attempt: i64) {
    build_with_size(conn, digest, attempt, 1);
}

fn build_with_size(conn: &Connection, digest: &str, attempt: i64, size: usize) {
    builder_claim(
        conn,
        digest,
        attempt,
        1,
        &builder_grant(attempt),
        &format!("builder-claim-{attempt}"),
    )
    .unwrap();
    artifact_with_size(
        conn,
        attempt,
        &format!("{attempt:040x}"),
        &format!("{attempt:064x}"),
        size,
    )
    .unwrap();
    submit(conn, digest, attempt);
}

#[derive(Clone, Copy)]
struct Review {
    role: &'static str,
    from: &'static str,
    approve: &'static str,
    reject: &'static str,
    after_approval: &'static str,
    actor: &'static str,
    grant: &'static str,
    offset: i64,
}

const ONTOLOGY_REVIEW: Review = Review {
    role: ONTOLOGY,
    from: ONTOLOGY_READY,
    approve: ONTOLOGY_APPROVE,
    reject: ONTOLOGY_REJECT,
    after_approval: TECHNICAL_READY,
    actor: "ontologist",
    grant: "ontology-grant",
    offset: 2 * SECOND,
};
const TECHNICAL_REVIEW: Review = Review {
    role: TECHNICAL,
    from: TECHNICAL_READY,
    approve: TECHNICAL_APPROVE,
    reject: TECHNICAL_REJECT,
    after_approval: INTEGRATION_READY,
    actor: "technician",
    grant: "technical-grant",
    offset: 4 * SECOND,
};

fn review_claim(
    conn: &Connection,
    digest: &str,
    attempt: i64,
    review: Review,
    ontology_event: Option<&str>,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_review_claims
         (task_id, attempt, role, generation, digest, work_revision, state, actor, grant_id,
          authority_lineage, authority_expires_at, expires_at, enrollment_event, artifact_event,
          base, head, sha256, ontology_event, event_id, idempotency_key, request_digest, recorded_at)
         SELECT task_id, attempt, ?1, 1, ?2, 7, ?3, ?4, ?5, ?6, NULL, ?7,
                'enroll-' || attempt, event_id, base, head, sha256, ?8,
                ?4 || '-claim-' || attempt, ?4 || '-claim-' || attempt, 'request', ?9
         FROM workflow_attempt_artifacts WHERE task_id = 'work' AND attempt = ?10",
        params![review.role, digest, review.from, review.actor, review.grant,
            lineage(review.grant, review.actor, "review-admin", "review-root"),
            at(attempt) + review.offset + 2 * SECOND, ontology_event, at(attempt) + review.offset, attempt],
    )
}

fn review_outcome(
    conn: &Connection,
    attempt: i64,
    review: Review,
    reject: bool,
    event: &str,
) -> rusqlite::Result<usize> {
    let transition = if reject {
        review.reject
    } else {
        review.approve
    };
    let destination = if reject {
        REWORK
    } else {
        review.after_approval
    };
    conn.execute(
        "INSERT INTO workflow_attempt_review_receipts
         (task_id, attempt, transition, digest, work_revision, from_state, to_state, role,
          generation, actor, grant_id, authority_lineage, enrollment_event, artifact_event, base,
          head, sha256, ontology_event, event_id, idempotency_key, request_digest, verification,
          findings, evidence_digest, recorded_at)
         SELECT task_id, attempt, ?1, digest, work_revision, state, ?2, role, generation,
                actor, grant_id, authority_lineage, enrollment_event, artifact_event, base,
                head, sha256, ontology_event, ?3, ?3, 'request', 'localGitDiff',
                'review findings', 'evidence', ?4
         FROM workflow_attempt_review_claims
         WHERE task_id = 'work' AND attempt = ?5 AND role = ?6 AND generation = 1",
        params![
            transition,
            destination,
            event,
            at(attempt) + review.offset + SECOND,
            attempt,
            review.role
        ],
    )
}

fn provision(
    conn: &Connection,
    attempt: i64,
    generation: i64,
    grant: &str,
    key: &str,
    event: &str,
    now: i64,
) -> rusqlite::Result<usize> {
    let tx = conn.unchecked_transaction()?;
    let storage_key = format!("workflow-rework:{}", json!(["work", key]));
    let scopes = json!([grant, format!("{grant}-read")]);
    let response = json!({"task":null,"grants":[{"id":grant},{"id":format!("{grant}-read")} ]});
    tx.execute(
        "INSERT INTO task_handoffs
         (principal, idempotency_key, request_digest, response,
          workflow_task_id, workflow_operation_key, workflow_event_id)
         VALUES ('issuer', ?1, 'request', ?2, 'work', ?3, ?4)",
        params![storage_key, response.to_string(), key, event],
    )?;
    let rejected = attempt - 1;
    let inserted = tx.execute(
        "INSERT INTO workflow_rework_grant_bindings
         (task_id, attempt, generation, rejected_attempt, rejection_event, digest,
          work_revision, issuer, builder, grant_id, scoped_grants, provision_key, provision_event, recorded_at)
         VALUES ('work', ?1, ?2, ?3, 'rejection-' || ?3, ?4,
                 7, 'issuer', 'builder', ?5, ?6, ?7, ?8, ?9)",
        params![attempt, generation, rejected, PREVIEW_3, grant, scopes.to_string(), storage_key, event, now],
    )?;
    tx.commit()?;
    Ok(inserted)
}

fn enroll(
    conn: &Connection,
    attempt: i64,
    generation: i64,
    grant: &str,
    key: &str,
    event: &str,
    now: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_rework_enrollments
         (task_id, attempt, binding_generation, rejected_attempt, rejection_event, digest,
          work_revision, actor, grant_id, enrollment_issuer, intake_event, acceptance_actor,
          authority_lineage, event_id, idempotency_key, request_digest, evidence_digest, recorded_at)
         VALUES ('work', ?1, ?2, ?3, 'rejection-' || ?3, ?4,
                 7, 'builder', ?5, 'issuer', 'intake', 'acceptor', ?6, ?7, ?8, 'request', 'evidence', ?9)",
        params![attempt, generation, attempt - 1, PREVIEW_3, grant,
            lineage(grant, "builder", "issuer", "issuer-root"), event, key, now],
    )
}

fn fresh(conn: &Connection, attempt: i64) {
    let grant = builder_grant(attempt);
    new_grant(conn, &grant, None);
    provision(
        conn,
        attempt,
        1,
        &grant,
        &format!("provision-{attempt}"),
        &format!("provision-{attempt}"),
        at(attempt) - SECOND,
    )
    .unwrap();
}

fn complete_enrollment(conn: &Connection, attempt: i64) {
    let event = format!("enroll-{attempt}");
    enroll(
        conn,
        attempt,
        1,
        &builder_grant(attempt),
        &event,
        &event,
        at(attempt) - 1,
    )
    .unwrap();
}

fn submitted() -> Connection {
    let conn = schema27();
    upgrade(&conn);
    initial(&conn, PREVIEW_3);
    build(&conn, PREVIEW_3, 1);
    conn
}

fn rejected() -> Connection {
    let conn = submitted();
    review_claim(&conn, PREVIEW_3, 1, ONTOLOGY_REVIEW, None).unwrap();
    review_outcome(&conn, 1, ONTOLOGY_REVIEW, true, "rejection-1").unwrap();
    conn
}

#[test]
fn preview28_upgrade_preserves_historical_builder_and_review_receipts() {
    for digest in [PREVIEW_1, PREVIEW_2] {
        let conn = schema27();
        initial(&conn, digest);
        build(&conn, digest, 1);
        if digest == PREVIEW_2 {
            review_claim(&conn, digest, 1, ONTOLOGY_REVIEW, None).unwrap();
            review_outcome(&conn, 1, ONTOLOGY_REVIEW, false, "ontology-1").unwrap();
        }
        upgrade(&conn);
        assert_eq!(latest(&conn), 1);
        assert_eq!(
            state(&conn),
            if digest == PREVIEW_2 {
                TECHNICAL_READY
            } else {
                ONTOLOGY_READY
            }
        );
        if digest == PREVIEW_2 {
            review_claim(&conn, digest, 1, TECHNICAL_REVIEW, Some("ontology-1")).unwrap();
            refused(review_outcome(
                &conn,
                1,
                TECHNICAL_REVIEW,
                true,
                "rejection-1",
            ));
            review_outcome(&conn, 1, TECHNICAL_REVIEW, false, "technical-1").unwrap();
        } else {
            refused(review_claim(&conn, digest, 1, ONTOLOGY_REVIEW, None));
        }
    }
}

#[test]
fn one_lease_offers_two_outcomes_without_duplicating_authority() {
    let conn = submitted();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM workflow_attempt_review_authority WHERE task_id = 'work' AND attempt = 1",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(count, 1);
    review_claim(&conn, PREVIEW_3, 1, ONTOLOGY_REVIEW, None).unwrap();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM workflow_current_review_lease WHERE task_id = 'work' AND attempt = 1",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(count, 1);
    refused(pin_update(&conn, REWORK));
    review_outcome(&conn, 1, ONTOLOGY_REVIEW, true, "rejection-1").unwrap();
    assert_eq!(state(&conn), REWORK);
    refused(review_outcome(
        &conn,
        1,
        ONTOLOGY_REVIEW,
        false,
        "ontology-1",
    ));
    assert_eq!(latest(&conn), 1);
}

#[test]
fn staged_new_grant_does_not_open_attempt_and_old_lease_cannot_advance_next_pin() {
    let conn = rejected();
    fresh(&conn, 2);
    assert_eq!(latest(&conn), 1);
    assert_eq!(state(&conn), REWORK);
    refused(pin_update(&conn, ARTIFACT_READY));
    complete_enrollment(&conn, 2);
    assert_eq!(latest(&conn), 2);
    assert_eq!(state(&conn), ARTIFACT_READY);
    let applications: Vec<(i64, String)> = conn.prepare(
        "SELECT attempt, transition FROM workflow_attempt_pin_applications ORDER BY attempt, recorded_at",
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap()
        .collect::<Result<_, _>>().unwrap();
    assert_eq!(
        applications,
        vec![
            (1, SUBMIT.into()),
            (1, ONTOLOGY_REJECT.into()),
            (2, REWORK_ENROLL.into())
        ]
    );
    refused(pin_update(&conn, ONTOLOGY_READY));
    refused(builder_claim(
        &conn,
        PREVIEW_3,
        1,
        2,
        "builder-1",
        "old-builder-action",
    ));
    refused(builder_claim(
        &conn,
        PREVIEW_3,
        2,
        1,
        "builder-1",
        "wrong-attempt-grant",
    ));
    refused(builder_claim(
        &conn,
        PREVIEW_3,
        2,
        1,
        "builder-2",
        "builder-claim-1",
    ));
    assert_eq!(
        builder_claim(&conn, PREVIEW_3, 2, 1, "builder-2", "builder-claim-2").unwrap(),
        1
    );
}

#[test]
fn enrollment_statement_rolls_back_all_nested_steps_at_each_boundary() {
    let conn = rejected();
    fresh(&conn, 2);
    for table in ["workflow_attempts", "workflow_attempt_pin_applications"] {
        for fault in ["RAISE(ABORT, 'fixture failure')", "RAISE(IGNORE)"] {
            conn.execute_batch(&format!(
                "CREATE TRIGGER fail_rework BEFORE INSERT ON {table}
                 WHEN NEW.attempt = 2 BEGIN SELECT {fault}; END;"
            ))
            .unwrap();
            refused(enroll(
                &conn,
                2,
                1,
                "builder-2",
                "enroll-2",
                "enroll-2",
                at(2) - 1,
            ));
            assert_eq!(latest(&conn), 1);
            assert_eq!(state(&conn), REWORK);
            let staged: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM workflow_rework_enrollments",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(staged, 0);
            conn.execute_batch("DROP TRIGGER fail_rework").unwrap();
        }
    }
    complete_enrollment(&conn, 2);
}

#[test]
fn reissue_requires_latest_generation_and_an_expired_or_revoked_leaf() {
    for explicitly_revoked in [false, true] {
        let conn = rejected();
        new_grant(&conn, "old-grant", Some(18));
        new_grant(&conn, "builder-2", None);
        assert_eq!(
            provision(
                &conn,
                2,
                1,
                "old-grant",
                "first",
                "provision-first",
                17 * SECOND
            )
            .unwrap(),
            1
        );
        refused(provision(
            &conn,
            2,
            1,
            "builder-2",
            "stale",
            "provision-stale",
            17 * SECOND,
        ));
        refused(provision(
            &conn,
            2,
            2,
            "builder-2",
            "early",
            "provision-early",
            17 * SECOND,
        ));
        let replaced_at = if explicitly_revoked {
            conn.execute(
                "UPDATE grants SET revoked_at = 17 WHERE id = 'old-grant'",
                [],
            )
            .unwrap();
            17 * SECOND
        } else {
            18 * SECOND
        };
        assert_eq!(
            provision(
                &conn,
                2,
                2,
                "builder-2",
                "second",
                "provision-second",
                replaced_at
            )
            .unwrap(),
            1
        );
        refused(enroll(
            &conn,
            2,
            1,
            "old-grant",
            "enroll-old",
            "enroll-old",
            at(2) - 1,
        ));
        assert_eq!(
            enroll(&conn, 2, 2, "builder-2", "enroll-2", "enroll-2", at(2) - 1).unwrap(),
            1
        );
        let historical: String = conn.query_row(
            "SELECT response FROM task_handoffs WHERE principal = 'issuer' AND workflow_operation_key = 'first'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&historical).unwrap()["grants"][0]["id"],
            "old-grant"
        );
        new_grant(&conn, "too-late", None);
        refused(provision(
            &conn,
            2,
            3,
            "too-late",
            "too-late",
            "provision-too-late",
            at(2),
        ));
    }
}

#[test]
fn replacement_requires_distinct_historical_head_and_patch_and_fresh_reviews() {
    let conn = submitted();
    review_claim(&conn, PREVIEW_3, 1, ONTOLOGY_REVIEW, None).unwrap();
    review_outcome(&conn, 1, ONTOLOGY_REVIEW, false, "ontology-1").unwrap();
    review_claim(&conn, PREVIEW_3, 1, TECHNICAL_REVIEW, Some("ontology-1")).unwrap();
    review_outcome(&conn, 1, TECHNICAL_REVIEW, true, "rejection-1").unwrap();
    fresh(&conn, 2);
    complete_enrollment(&conn, 2);
    builder_claim(&conn, PREVIEW_3, 2, 1, "builder-2", "builder-claim-2").unwrap();
    refused(artifact(
        &conn,
        2,
        &format!("{:040x}", 1),
        &format!("{:064x}", 2),
    ));
    refused(artifact(
        &conn,
        2,
        &format!("{:040x}", 2),
        &format!("{:064x}", 1),
    ));
    artifact(&conn, 2, &format!("{:040x}", 2), &format!("{:064x}", 2)).unwrap();
    submit(&conn, PREVIEW_3, 2);
    refused(review_outcome(
        &conn,
        1,
        ONTOLOGY_REVIEW,
        true,
        "stale-review",
    ));
    review_claim(&conn, PREVIEW_3, 2, ONTOLOGY_REVIEW, None).unwrap();
    review_outcome(&conn, 2, ONTOLOGY_REVIEW, false, "ontology-2").unwrap();
    refused(review_claim(
        &conn,
        PREVIEW_3,
        2,
        TECHNICAL_REVIEW,
        Some("ontology-1"),
    ));
    review_claim(&conn, PREVIEW_3, 2, TECHNICAL_REVIEW, Some("ontology-2")).unwrap();
    review_outcome(&conn, 2, TECHNICAL_REVIEW, false, "technical-2").unwrap();
    assert_eq!(state(&conn), INTEGRATION_READY);
}

#[test]
fn eighth_attempt_allows_approval_at_the_exact_cumulative_patch_limit() {
    let conn = schema27();
    upgrade(&conn);
    initial(&conn, PREVIEW_3);
    build_with_size(&conn, PREVIEW_3, 1, 32768);
    for attempt in 1..=8 {
        review_claim(&conn, PREVIEW_3, attempt, ONTOLOGY_REVIEW, None).unwrap();
        if attempt < 8 {
            review_outcome(
                &conn,
                attempt,
                ONTOLOGY_REVIEW,
                true,
                &format!("rejection-{attempt}"),
            )
            .unwrap();
            fresh(&conn, attempt + 1);
            complete_enrollment(&conn, attempt + 1);
            build_with_size(&conn, PREVIEW_3, attempt + 1, 32768);
        } else {
            refused(review_outcome(
                &conn,
                attempt,
                ONTOLOGY_REVIEW,
                true,
                "rejection-8",
            ));
            assert_eq!(state(&conn), ONTOLOGY_READY);
            review_outcome(&conn, attempt, ONTOLOGY_REVIEW, false, "ontology-8").unwrap();
            assert_eq!(state(&conn), TECHNICAL_READY);
        }
    }
    assert_eq!(latest(&conn), 8);
    let bytes: i64 = conn
        .query_row(
            "SELECT SUM(bytes) FROM workflow_attempt_artifacts WHERE task_id = 'work'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(bytes, 262144);
}

#[test]
fn rework_enrollment_shares_builder_operation_keys_in_both_directions() {
    let conn = rejected();
    fresh(&conn, 2);
    refused(enroll(
        &conn,
        2,
        1,
        "builder-2",
        "enroll-1",
        "enroll-2",
        at(2) - 1,
    ));
    assert_eq!(latest(&conn), 1);
    enroll(
        &conn,
        2,
        1,
        "builder-2",
        "claim-builder-2-1",
        "enroll-2",
        at(2) - 1,
    )
    .unwrap();
    refused(builder_claim(
        &conn,
        PREVIEW_3,
        2,
        1,
        "builder-2",
        "builder-claim-2",
    ));
    assert_eq!(state(&conn), ARTIFACT_READY);
}

#[test]
fn pending_or_changed_work_revision_cannot_provision_or_enroll_rework() {
    let conn = rejected();
    new_grant(&conn, "builder-2", None);
    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content)
         VALUES ('work', 7, 'builder', 1, 'original'), ('work', 8, 'builder', 2, 'changed');
         INSERT INTO task_work_state VALUES ('work', 7, 8);",
    )
    .unwrap();
    let provision_step = || {
        provision(
            &conn,
            2,
            1,
            "builder-2",
            "provision-2",
            "provision-2",
            at(2) - SECOND,
        )
    };
    refused(provision_step());
    conn.execute(
        "UPDATE task_work_state SET effective_revision = 8, pending_revision = NULL",
        [],
    )
    .unwrap();
    refused(provision_step());
    conn.execute("UPDATE task_work_state SET effective_revision = 7", [])
        .unwrap();
    provision_step().unwrap();
    let enroll_step = || enroll(&conn, 2, 1, "builder-2", "enroll-2", "enroll-2", at(2) - 1);
    conn.execute("UPDATE task_work_state SET pending_revision = 8", [])
        .unwrap();
    refused(enroll_step());
    conn.execute(
        "UPDATE task_work_state SET effective_revision = 8, pending_revision = NULL",
        [],
    )
    .unwrap();
    refused(enroll_step());
    assert_eq!(latest(&conn), 1);
    assert_eq!(state(&conn), REWORK);
    conn.execute("UPDATE task_work_state SET effective_revision = 7", [])
        .unwrap();
    enroll_step().unwrap();
    assert_eq!(latest(&conn), 2);
}

#[test]
fn submit_and_rejection_rollback_when_pin_application_cannot_record_marker() {
    let conn = schema27();
    upgrade(&conn);
    initial(&conn, PREVIEW_3);
    builder_claim(&conn, PREVIEW_3, 1, 1, "builder-1", "builder-claim-1").unwrap();
    artifact(&conn, 1, &format!("{:040x}", 1), &format!("{:064x}", 1)).unwrap();
    stage_builder_evidence(&conn, PREVIEW_3, 1);
    conn.execute_batch(
        "CREATE TRIGGER fail_marker BEFORE INSERT ON workflow_attempt_pin_applications
         BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
    )
    .unwrap();
    refused(submit_receipt(&conn, PREVIEW_3, 1));
    assert_eq!(state(&conn), ARTIFACT_READY);
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workflow_attempt_receipts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);

    conn.execute_batch("DROP TRIGGER fail_marker").unwrap();
    submit_receipt(&conn, PREVIEW_3, 1).unwrap();
    review_claim(&conn, PREVIEW_3, 1, ONTOLOGY_REVIEW, None).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_marker BEFORE INSERT ON workflow_attempt_pin_applications
         BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
    )
    .unwrap();
    refused(review_outcome(
        &conn,
        1,
        ONTOLOGY_REVIEW,
        true,
        "rejection-1",
    ));
    assert_eq!(state(&conn), ONTOLOGY_READY);
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workflow_attempt_review_receipts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    conn.execute_batch("DROP TRIGGER fail_marker").unwrap();
    review_outcome(&conn, 1, ONTOLOGY_REVIEW, true, "rejection-1").unwrap();
    assert_eq!(state(&conn), REWORK);
}

#[test]
fn normalized_provision_scope_and_historical_response_are_immutable() {
    let conn = rejected();
    fresh(&conn, 2);
    conn.execute(
        "INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response)
         VALUES ('issuer', 'untyped', 'untyped-request', '{}')",
        [],
    )
    .unwrap();
    for sql in [
        "UPDATE task_handoffs SET response = '{}' WHERE workflow_operation_key = 'provision-2'",
        "UPDATE task_handoffs SET request_digest = 'new' WHERE workflow_operation_key = 'provision-2'",
        "DELETE FROM task_handoffs WHERE workflow_operation_key = 'provision-2'",
        "INSERT OR REPLACE INTO task_handoffs (principal, idempotency_key, request_digest, response)
         SELECT principal, idempotency_key, 'new', '{}' FROM task_handoffs WHERE workflow_operation_key = 'provision-2'",
        "UPDATE OR REPLACE task_handoffs SET idempotency_key = (
             SELECT idempotency_key FROM task_handoffs WHERE workflow_operation_key = 'provision-2'
         ) WHERE principal = 'issuer' AND idempotency_key = 'untyped'",
    ] {
        refused(conn.execute(sql, []));
    }
    let response: String = conn
        .query_row(
            "SELECT response FROM task_handoffs WHERE workflow_operation_key = 'provision-2'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&response).unwrap()["grants"][0]["id"],
        "builder-2"
    );
}

#[test]
fn replacement_builder_lease_cannot_predate_attempt_opening() {
    let conn = rejected();
    fresh(&conn, 2);
    complete_enrollment(&conn, 2);
    let opened = at(2) - 1;
    refused(builder_claim_at(
        &conn,
        PREVIEW_3,
        2,
        1,
        "builder-2",
        "backdated",
        opened - 1,
    ));
    assert_eq!(
        builder_claim_at(&conn, PREVIEW_3, 2, 1, "builder-2", "current", opened).unwrap(),
        1
    );
}
