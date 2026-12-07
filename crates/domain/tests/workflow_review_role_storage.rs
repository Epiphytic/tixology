use rusqlite::{Connection, ErrorCode, named_params, params};
use tixology_domain::MIGRATIONS;

const FAMILY: &str = "https://tixology.dev/workflows/predetermined-tree";
const PREVIEW_1: &str = "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd";
const PREVIEW_2: &str = "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
const PHASE_READY: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const TECHNICAL_READY: &str =
    "https://tixology.dev/workflows/reviewed-build#technical-review-ready";
const INTEGRATION_READY: &str = "https://tixology.dev/workflows/reviewed-build#integration-ready";
const INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const ENROLL: &str = "https://tixology.dev/workflows/reviewed-build#enroll-transition";
const SUBMIT: &str = "https://tixology.dev/workflows/reviewed-build#submit-transition";
const ONTOLOGY_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-ontology-transition";
const TECHNICAL_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-technical-transition";
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const ONTOLOGY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-reviewer";
const TECHNICAL: &str = "https://tixology.dev/workflows/reviewed-build#technical-reviewer";
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";
const SHA_X: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
const NOW: i64 = 3_000_000;
const LEASE_END: i64 = 4_000_000;

fn lineage(grant: &str, actor: &str) -> String {
    let (issuer, root) = if grant == "builder-grant" {
        ("sponsor", "builder-root")
    } else {
        ("review-admin", "review-root")
    };
    format!(
        r#"[{{"id":"{grant}","parent_id":"{root}","issuer":"{issuer}","recipient":"{actor}"}},{{"id":"{root}","parent_id":null,"issuer":"operator","recipient":"{issuer}"}}]"#
    )
}

fn schema26() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for migration in &MIGRATIONS[..26] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES
            ('{PREVIEW_1}', '{FAMILY}', '2.0.0-role-lease-preview.1', ''),
            ('{PREVIEW_2}', '{FAMILY}', '2.0.0-role-lease-preview.2', ''),
            ('project-digest', '{FAMILY}', '2.0.0-role-lease-preview.2+project.test', '');
         INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
         VALUES ('builder-root', 'operator', 'sponsor', 'task', '/task/', 4, 1, 1),
                ('review-root', 'operator', 'review-admin', 'task', '/task/', 33, 1, 1);
         INSERT INTO grants
            (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth, expires_at)
         VALUES ('builder-grant', 'builder-root', 'sponsor', 'builder', 'task', '/task/review/', 4, 0, 2, NULL),
                ('ontology-grant', 'review-root', 'review-admin', 'ontologist', 'task', '/task/review/', 33, 0, 2, 10),
                ('technical-grant', 'review-root', 'review-admin', 'technician', 'task', '/task/review/', 33, 0, 2, 10),
                ('unlisted-grant', 'review-root', 'review-admin', 'ontologist', 'task', '/task/review/', 33, 0, 2, 10);
         INSERT INTO workflow_review_authority VALUES
            ('ontology-grant', 'ontology', 'operator', 1),
            ('technical-grant', 'technical', 'operator', 1);
         INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by)
         VALUES ('review', '/task/review/', 'Review fixture', 7, 1, 'acceptor');"
    )).unwrap();
    conn
}

fn upgrade(conn: &Connection) {
    conn.execute_batch(MIGRATIONS.get(26).expect("schema 27 migration is absent"))
        .unwrap();
}

fn activate(conn: &Connection, digest: &str, generation: i64) {
    conn.execute(
        "INSERT INTO workflow_activations VALUES
         (?1, ?2, ?3, 'operator', 'activate-' || ?2, 'activation-request', 'activation-event-' || ?2, 1)",
        params![FAMILY, generation, digest],
    ).unwrap();
}

fn pin(conn: &Connection, digest: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer)
         VALUES ('review', ?1, ?2, 'sponsor')",
        params![digest, PHASE_READY],
    )
}

fn advance_pin(conn: &Connection, state: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'review'",
        [state],
    )
}

fn pin_state(conn: &Connection) -> String {
    conn.query_row(
        "SELECT state FROM task_workflow_pins WHERE task_id = 'review'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn refused(write: rusqlite::Result<usize>) {
    let error = write.expect_err("invalid write succeeded");
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{error}"
    );
}

fn enroll(conn: &Connection, digest: &str) {
    enroll_with_issuer(conn, digest, "sponsor");
}

fn enroll_with_issuer(conn: &Connection, digest: &str, issuer: &str) {
    advance_pin(conn, ENROLLMENT).unwrap();
    conn.execute(
        "INSERT INTO workflow_transition_receipts
         (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
          request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
          evidence, evidence_digest, recorded_at)
         VALUES ('review', ?1, ?2, ?3, ?4, 'ontologist', 'intake', 'intake-key', 'intake-request',
                 7, 'acceptor', 'ontology-grant', '[]', '{}', 'intake-evidence', 100)",
        params![INTAKE, digest, PHASE_READY, ENROLLMENT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_enrollment_grants VALUES ('builder-grant', 'review', ?1, 7, '[]')",
        [digest],
    )
    .unwrap();
    advance_pin(conn, ARTIFACT_READY).unwrap();
    conn.execute(
        "INSERT INTO workflow_transition_receipts
         (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
          request_digest, work_revision, acceptance_actor, builder, authority_grant,
          authority_lineage, evidence, evidence_digest, recorded_at)
         VALUES ('review', ?1, ?2, ?3, ?4, 'builder', 'enrollment', 'enroll-key', 'enroll-request',
                 7, 'acceptor', 'builder', 'builder-grant', ?5,
                 ?6, 'enroll-evidence', 200)",
        params![
            ENROLL,
            digest,
            ENROLLMENT,
            ARTIFACT_READY,
            lineage("builder-grant", "builder"),
            serde_json::json!({"issuer": issuer, "intake_event_id": "intake"}).to_string(),
        ],
    )
    .unwrap();
}

fn open_attempt(conn: &Connection, digest: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempts VALUES ('review', 1, ?1, 7, 'enrollment', 200)",
        [digest],
    )
}

fn stage_builder(conn: &Connection, digest: &str) {
    open_attempt(conn, digest).unwrap();
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
         (task_id, attempt, role, generation, digest, work_revision, state, holder, grant_id,
          expires_at, event_id, idempotency_key, request_digest, recorded_at)
         VALUES ('review', 1, ?1, 1, ?2, 7, ?3, 'builder', 'builder-grant',
                 3000000, 'builder-claim', 'builder-claim-key', 'builder-claim-request', 2000000)",
        params![BUILDER, digest, ARTIFACT_READY],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts VALUES ('review', 1, 'artifact', ?1, ?2, ?3, 1, 'x')",
        params![SHA_X, BASE, HEAD],
    ).unwrap();
}

fn builder_evidence(
    conn: &Connection,
    intake: &str,
    acceptance_actor: &str,
) -> rusqlite::Result<usize> {
    builder_evidence_from(conn, intake, acceptance_actor, "sponsor")
}

fn builder_evidence_from(
    conn: &Connection,
    intake: &str,
    acceptance_actor: &str,
    issuer: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_builder_evidence
         (task_id, attempt, digest, work_revision, generation, actor, grant_id, event_id,
          enrollment_event, intake_event, acceptance_actor, enrollment_issuer, authority_lineage, recorded_at)
         VALUES ('review', 1, ?1, 7, 1, 'builder', 'builder-grant', 'artifact',
                 'enrollment', ?2, ?3, ?4, ?5, 2500000)",
        params![PREVIEW_2, intake, acceptance_actor, issuer, lineage("builder-grant", "builder")],
    )
}

fn submit_builder(conn: &Connection, digest: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_receipts
         (task_id, attempt, transition, digest, work_revision, from_state, to_state, role, generation,
          actor, grant_id, event_id, artifact_event, idempotency_key, request_digest, evidence_digest, recorded_at)
         VALUES ('review', 1, ?1, ?2, 7, ?3, ?4, ?5, 1,
                 'builder', 'builder-grant', 'artifact', 'artifact', 'submit-key', 'submit-request',
                 'submit-evidence', 2500000)",
        params![SUBMIT, digest, ARTIFACT_READY, ONTOLOGY_READY, BUILDER],
    )
}

fn staged_fixture() -> Connection {
    let conn = schema26();
    upgrade(&conn);
    activate(&conn, PREVIEW_2, 1);
    pin(&conn, PREVIEW_2).unwrap();
    enroll(&conn, PREVIEW_2);
    stage_builder(&conn, PREVIEW_2);
    conn
}

fn review_fixture() -> Connection {
    let conn = staged_fixture();
    builder_evidence(&conn, "intake", "acceptor").unwrap();
    submit_builder(&conn, PREVIEW_2).unwrap();
    conn
}

#[derive(Clone, Copy)]
struct Review<'a> {
    attempt: i64,
    digest: &'a str,
    revision: i64,
    role: &'a str,
    generation: i64,
    from: &'a str,
    to: &'a str,
    transition: &'a str,
    actor: &'a str,
    grant: &'a str,
    grant_expiry: Option<i64>,
    artifact: &'a str,
    enrollment: &'a str,
    base: &'a str,
    head: &'a str,
    sha256: &'a str,
    ontology_event: Option<&'a str>,
    event: &'a str,
    key: &'a str,
    time: i64,
    expires_at: i64,
}

fn ontology() -> Review<'static> {
    Review {
        attempt: 1,
        digest: PREVIEW_2,
        revision: 7,
        role: ONTOLOGY,
        generation: 1,
        from: ONTOLOGY_READY,
        to: TECHNICAL_READY,
        transition: ONTOLOGY_APPROVE,
        actor: "ontologist",
        grant: "ontology-grant",
        grant_expiry: Some(10),
        artifact: "artifact",
        enrollment: "enrollment",
        base: BASE,
        head: HEAD,
        sha256: SHA_X,
        ontology_event: None,
        event: "ontology-claim",
        key: "ontology-claim-key",
        time: NOW,
        expires_at: LEASE_END,
    }
}

fn technical() -> Review<'static> {
    Review {
        role: TECHNICAL,
        from: TECHNICAL_READY,
        to: INTEGRATION_READY,
        transition: TECHNICAL_APPROVE,
        actor: "technician",
        grant: "technical-grant",
        ontology_event: Some("ontology-approved"),
        event: "technical-claim",
        key: "technical-claim-key",
        time: LEASE_END,
        expires_at: LEASE_END + 1_000_000,
        ..ontology()
    }
}

impl Review<'_> {
    fn claim(self, conn: &Connection) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO workflow_attempt_review_claims
             (task_id, attempt, role, generation, digest, work_revision, state, actor, grant_id,
              authority_lineage, authority_expires_at, expires_at, enrollment_event, artifact_event,
              base, head, sha256, ontology_event, event_id, idempotency_key, request_digest, recorded_at)
             VALUES ('review', :attempt, :role, :generation, :digest, :revision, :state, :actor, :grant,
                     :lineage, :grant_expiry, :expires, :enrollment, :artifact, :base, :head, :sha256,
                     :ontology, :event, :key, 'claim-request', :time)",
            named_params! {
                ":attempt": self.attempt, ":role": self.role, ":generation": self.generation,
                ":digest": self.digest, ":revision": self.revision, ":state": self.from,
                ":actor": self.actor, ":grant": self.grant, ":lineage": lineage(self.grant, self.actor),
                ":grant_expiry": self.grant_expiry, ":expires": self.expires_at, ":enrollment": self.enrollment,
                ":artifact": self.artifact, ":base": self.base, ":head": self.head, ":sha256": self.sha256,
                ":ontology": self.ontology_event, ":event": self.event, ":key": self.key, ":time": self.time
            },
        )
    }

    fn approve(self, conn: &Connection) -> rusqlite::Result<usize> {
        self.approve_with_lineage(conn, &lineage(self.grant, self.actor))
    }

    fn approve_with_lineage(
        self,
        conn: &Connection,
        authority_lineage: &str,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO workflow_attempt_review_receipts
             (task_id, attempt, transition, digest, work_revision, from_state, to_state, role, generation,
              actor, grant_id, authority_lineage, enrollment_event, artifact_event, base, head, sha256,
              ontology_event, event_id, idempotency_key, request_digest, verification, findings,
              evidence_digest, recorded_at)
             VALUES ('review', :attempt, :transition, :digest, :revision, :from, :to, :role, :generation,
                     :actor, :grant, :lineage, :enrollment, :artifact, :base, :head, :sha256, :ontology,
                     :event, :key, 'approval-request', 'localGitDiff', 'artifact verified',
                     'approval-evidence', :time)",
            named_params! {
                ":attempt": self.attempt, ":transition": self.transition, ":digest": self.digest,
                ":revision": self.revision, ":from": self.from, ":to": self.to, ":role": self.role,
                ":generation": self.generation, ":actor": self.actor, ":grant": self.grant,
                ":lineage": authority_lineage, ":enrollment": self.enrollment, ":artifact": self.artifact,
                ":base": self.base, ":head": self.head, ":sha256": self.sha256, ":ontology": self.ontology_event,
                ":event": self.event, ":key": self.key, ":time": self.time
            },
        )
    }
}

fn approve_ontology(conn: &Connection) {
    ontology().claim(conn).unwrap();
    Review {
        event: "ontology-approved",
        key: "ontology-approved-key",
        ..ontology()
    }
    .approve(conn)
    .unwrap();
}

#[test]
fn upgrade_retains_preview_one_builder_proof_without_admitting_reviews() {
    let conn = schema26();
    pin(&conn, PREVIEW_1).unwrap();
    enroll(&conn, PREVIEW_1);
    stage_builder(&conn, PREVIEW_1);
    submit_builder(&conn, PREVIEW_1).unwrap();

    upgrade(&conn);
    refused(
        Review {
            digest: PREVIEW_1,
            ..ontology()
        }
        .claim(&conn),
    );
    refused(advance_pin(&conn, TECHNICAL_READY));
    let prior: (String, String) = conn
        .query_row(
            "SELECT receipt.event_id, artifact.patch
         FROM workflow_attempt_receipts receipt JOIN workflow_attempt_artifacts artifact
           ON artifact.task_id = receipt.task_id AND artifact.attempt = receipt.attempt
          AND artifact.event_id = receipt.artifact_event",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(prior, ("artifact".into(), "x".into()));
    assert_eq!(pin_state(&conn), ONTOLOGY_READY);
}

#[test]
fn fresh_preview_two_pin_needs_exact_activation_head_but_existing_pin_still_enrolls() {
    let conn = schema26();
    upgrade(&conn);
    refused(pin(&conn, PREVIEW_2));
    activate(&conn, PREVIEW_2, 1);
    activate(&conn, PREVIEW_1, 2);
    refused(pin(&conn, PREVIEW_2));
    activate(&conn, PREVIEW_2, 3);
    pin(&conn, PREVIEW_2).unwrap();
    activate(&conn, PREVIEW_1, 4);
    enroll(&conn, PREVIEW_2);
    refused(open_attempt(&conn, PREVIEW_1));
    assert_eq!(open_attempt(&conn, PREVIEW_2).unwrap(), 1);
}

#[test]
fn preview_project_variant_does_not_open_an_attempt_even_with_matching_enrollment() {
    let conn = schema26();
    upgrade(&conn);
    activate(&conn, "project-digest", 1);
    pin(&conn, "project-digest").unwrap();
    enroll(&conn, "project-digest");
    refused(open_attempt(&conn, "project-digest"));
}

#[test]
fn preview_two_builder_requires_exact_immutable_submission_snapshot() {
    let conn = staged_fixture();
    refused(advance_pin(&conn, ONTOLOGY_READY));
    refused(submit_builder(&conn, PREVIEW_2));
    refused(builder_evidence(&conn, "different-intake", "acceptor"));
    refused(builder_evidence(&conn, "intake", "other-acceptor"));
    builder_evidence(&conn, "intake", "acceptor").unwrap();
    submit_builder(&conn, PREVIEW_2).unwrap();
    conn.execute(
        "UPDATE grants SET revoked_at = 3 WHERE id = 'builder-grant'",
        [],
    )
    .unwrap();
    let saved: String = conn.query_row(
        "SELECT authority_lineage FROM workflow_attempt_builder_evidence WHERE task_id = 'review'",
        [],
        |row| row.get(0),
    ).unwrap();
    assert_eq!(saved, lineage("builder-grant", "builder"));
    assert_eq!(ontology().claim(&conn).unwrap(), 1);
}

#[test]
fn review_lease_claim_binds_current_designation_attempt_revision_and_artifact() {
    let conn = review_fixture();
    for invalid in [
        Review {
            attempt: 2,
            ..ontology()
        },
        Review {
            revision: 8,
            ..ontology()
        },
        Review {
            digest: PREVIEW_1,
            ..ontology()
        },
        Review {
            generation: 2,
            ..ontology()
        },
        Review {
            actor: "different-holder",
            ..ontology()
        },
        Review {
            grant: "unlisted-grant",
            ..ontology()
        },
        Review {
            enrollment: "different-enrollment",
            ..ontology()
        },
        Review {
            artifact: "different-artifact",
            ..ontology()
        },
        Review {
            head: BASE,
            ..ontology()
        },
        Review {
            role: TECHNICAL,
            ..ontology()
        },
        Review {
            key: "intake-key",
            ..ontology()
        },
    ] {
        refused(invalid.claim(&conn));
    }
    ontology().claim(&conn).unwrap();
    refused(
        Review {
            generation: 2,
            key: "new-key",
            ..ontology()
        }
        .claim(&conn),
    );

    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content)
         VALUES ('review', 7, 'builder', 1, 'old'), ('review', 8, 'builder', 2, 'pending');
         INSERT INTO task_work_state VALUES ('review', 7, 8);",
    )
    .unwrap();
    refused(
        Review {
            generation: 2,
            time: LEASE_END,
            expires_at: LEASE_END + 1_000_000,
            key: "pending",
            ..ontology()
        }
        .claim(&conn),
    );
}

#[test]
fn review_receipt_cannot_predate_or_outlive_its_current_lease() {
    let conn = review_fixture();
    ontology().claim(&conn).unwrap();
    let approval = Review {
        key: "ontology-approved-key",
        event: "ontology-approved",
        ..ontology()
    };
    refused(
        Review {
            time: NOW - 1,
            ..approval
        }
        .approve(&conn),
    );
    refused(
        Review {
            time: LEASE_END,
            ..approval
        }
        .approve(&conn),
    );
    Review {
        generation: 2,
        time: LEASE_END,
        expires_at: LEASE_END + 1_000_000,
        event: "ontology-next-claim",
        key: "ontology-next-key",
        ..ontology()
    }
    .claim(&conn)
    .unwrap();
    refused(approval.approve(&conn));
    assert_eq!(pin_state(&conn), ONTOLOGY_READY);
    Review {
        generation: 2,
        time: LEASE_END,
        ..approval
    }
    .approve(&conn)
    .unwrap();
    assert_eq!(pin_state(&conn), TECHNICAL_READY);
}

#[test]
fn review_receipt_refuses_revoked_designated_grant_while_lease_is_live() {
    let conn = review_fixture();
    ontology().claim(&conn).unwrap();
    conn.execute(
        "UPDATE grants SET revoked_at = 3 WHERE id = 'ontology-grant'",
        [],
    )
    .unwrap();
    refused(
        Review {
            key: "approval",
            event: "approved",
            ..ontology()
        }
        .approve(&conn),
    );
    assert_eq!(pin_state(&conn), ONTOLOGY_READY);
}

#[test]
fn pending_revision_fences_a_new_claim_and_an_existing_review_lease() {
    let conn = review_fixture();
    ontology().claim(&conn).unwrap();
    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content)
         VALUES ('review', 7, 'fixture', 1, '{}'), ('review', 8, 'fixture', 2, '{}');
         INSERT INTO task_work_state VALUES ('review', 7, 8);",
    )
    .unwrap();
    refused(
        Review {
            event: "blocked-review",
            key: "blocked-review-key",
            ..ontology()
        }
        .approve(&conn),
    );
    refused(
        Review {
            event: "blocked-new-lease",
            key: "blocked-new-lease-key",
            generation: 2,
            time: LEASE_END,
            expires_at: LEASE_END + 1_000_000,
            ..ontology()
        }
        .claim(&conn),
    );
    assert_eq!(pin_state(&conn), ONTOLOGY_READY);
}

#[test]
fn technical_claim_cannot_predate_its_exact_ontology_approval() {
    let conn = review_fixture();
    approve_ontology(&conn);
    refused(
        Review {
            time: NOW - 1,
            expires_at: LEASE_END,
            ..technical()
        }
        .claim(&conn),
    );
    technical().claim(&conn).unwrap();
}

#[test]
fn only_receipts_for_exact_artifact_and_prior_event_advance_the_two_review_edges() {
    let conn = review_fixture();
    refused(advance_pin(&conn, TECHNICAL_READY));
    refused(technical().claim(&conn));
    approve_ontology(&conn);
    refused(advance_pin(&conn, INTEGRATION_READY));
    refused(
        Review {
            ontology_event: Some("artifact"),
            ..technical()
        }
        .claim(&conn),
    );
    technical().claim(&conn).unwrap();
    let approval = Review {
        event: "technical-approved",
        key: "technical-approved-key",
        ..technical()
    };
    for invalid in [
        Review {
            ontology_event: Some("different-ontology"),
            ..approval
        },
        Review {
            artifact: "different-artifact",
            ..approval
        },
        Review {
            sha256: "different-digest",
            ..approval
        },
        Review {
            base: HEAD,
            ..approval
        },
        Review {
            key: "technical-claim-key",
            ..approval
        },
        Review {
            transition: ONTOLOGY_APPROVE,
            ..approval
        },
    ] {
        refused(invalid.approve(&conn));
    }
    assert_eq!(pin_state(&conn), TECHNICAL_READY);
    assert_eq!(approval.approve(&conn).unwrap(), 1);
    assert_eq!(pin_state(&conn), INTEGRATION_READY);
    refused(advance_pin(&conn, ONTOLOGY_READY));
    let evidence: (String, String, String) = conn
        .query_row(
            "SELECT ontology_event, artifact_event, sha256 FROM workflow_attempt_review_receipts
         WHERE transition = ?1",
            [TECHNICAL_APPROVE],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        evidence,
        ("ontology-approved".into(), "artifact".into(), SHA_X.into())
    );
}

#[test]
fn reviewer_history_rejects_update_delete_and_replace_after_the_handoff() {
    let conn = review_fixture();
    approve_ontology(&conn);
    for table in [
        "workflow_attempt_builder_evidence",
        "workflow_attempt_review_claims",
        "workflow_attempt_review_receipts",
    ] {
        refused(conn.execute(&format!("UPDATE {table} SET recorded_at = recorded_at"), []));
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
fn preview_two_pin_migration_is_refused_in_both_directions_before_attempt() {
    let conn = schema26();
    upgrade(&conn);
    conn.execute_batch(&format!(
        "INSERT INTO workflow_packages VALUES ('stable', '{FAMILY}', '1.0.0', '');
         INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by)
         VALUES ('stable', '/task/stable/', 'Stable', 7, 1, 'acceptor');
         INSERT INTO task_workflow_pins (task_id, digest, state)
         VALUES ('stable', 'stable', '{PHASE_READY}');"
    ))
    .unwrap();
    activate(&conn, PREVIEW_2, 1);
    pin(&conn, PREVIEW_2).unwrap();

    let migrate = |task, old_digest, new_digest, activation| {
        conn.execute(
            "INSERT INTO workflow_pin_migrations
             (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
              activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1, 1, ?2, ?3, ?4, ?5, 7, ?6, 'operator', 'migration', 'migration-key', 'request', 1)",
            params![task, FAMILY, old_digest, new_digest, PHASE_READY, activation],
        )
    };
    refused(migrate("stable", "stable", PREVIEW_2, 1));
    activate(&conn, "stable", 2);
    refused(migrate("review", PREVIEW_2, "stable", 2));
}

#[test]
fn reviewer_lease_accepts_subsecond_cap_at_effective_grant_expiry() {
    let conn = review_fixture();
    let claim = Review {
        time: 3_500_000,
        grant_expiry: Some(4),
        ..ontology()
    };
    refused(
        Review {
            expires_at: 3_900_000,
            ..claim
        }
        .claim(&conn),
    );
    refused(
        Review {
            expires_at: 4_000_001,
            ..claim
        }
        .claim(&conn),
    );
    refused(
        Review {
            grant_expiry: Some(11),
            ..ontology()
        }
        .claim(&conn),
    );
    assert_eq!(claim.claim(&conn).unwrap(), 1);
}

#[test]
fn reviewer_approval_cannot_use_a_different_authority_lineage_from_its_lease() {
    let conn = review_fixture();
    ontology().claim(&conn).unwrap();
    let approval = Review {
        event: "ontology-approved",
        key: "ontology-approved-key",
        ..ontology()
    };
    let changed = lineage(approval.grant, approval.actor).replace("review-root", "different-root");
    refused(approval.approve_with_lineage(&conn, &changed));
    assert_eq!(approval.approve(&conn).unwrap(), 1);
}

#[test]
fn builder_snapshot_issuer_must_match_both_enrollment_and_pin() {
    let conn = schema26();
    upgrade(&conn);
    activate(&conn, PREVIEW_2, 1);
    pin(&conn, PREVIEW_2).unwrap();
    enroll_with_issuer(&conn, PREVIEW_2, "different-issuer");
    stage_builder(&conn, PREVIEW_2);
    refused(builder_evidence_from(
        &conn,
        "intake",
        "acceptor",
        "different-issuer",
    ));
    assert_eq!(pin_state(&conn), ARTIFACT_READY);
}
