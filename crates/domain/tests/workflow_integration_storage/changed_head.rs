use super::*;

pub(super) const PREVIEW_10: &str =
    "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c";
const VERSION: &str = "2.0.0-role-lease-preview.10";
const TRANSITION: &str = "invalidate-integration-head-transition";
const TABLE: &str = "workflow_attempt_changed_head_receipts";
const CHANGED: &str = "ffffffffffffffffffffffffffffffffffffffff";
const REPLACEMENT_SHA: &str = "a1fce4363854ff888cff4b8e7875d600c2682390412a8cf79b37d0b11148b0fa";

fn ready(digest: &str) -> Connection {
    ready_at(current_schema(), digest)
}

fn ready_at(conn: Connection, digest: &str) -> Connection {
    let version = if digest == PREVIEW_10 {
        VERSION
    } else {
        "2.0.0-role-lease-preview.9"
    };
    activate_preview(&conn, digest, version);
    integration_fixture(&conn, digest);
    claim_valid_integration(&conn);
    conn
}

pub(super) struct Observation<'a> {
    attempt: i64,
    expected_head: &'a str,
    authorization: &'a str,
    revision: i64,
    repository: &'a str,
    target: &'a str,
    base_repo: &'a str,
    head_repo: &'a str,
    pr: &'a str,
    number: &'a str,
    observed_base: &'a str,
    observed_head: &'a str,
    pull_state: &'a str,
    merged: i64,
    draft: i64,
    actor: &'a str,
    grant: &'a str,
    event: &'a str,
    key: &'a str,
    clock: i64,
}

impl Default for Observation<'_> {
    fn default() -> Self {
        Self {
            attempt: 1,
            expected_head: HEAD,
            authorization: "authorization",
            revision: 7,
            repository: REPO,
            target: REF,
            base_repo: REPO,
            head_repo: REPO,
            pr: "1",
            number: "17",
            observed_base: BASE,
            observed_head: CHANGED,
            pull_state: "open",
            merged: 0,
            draft: 0,
            actor: "maintainer",
            grant: "maintainer-grant",
            event: "changed-head",
            key: "changed-head-key",
            clock: LEASE_END - 1,
        }
    }
}

pub(super) fn invalidate(conn: &Connection, input: Observation<'_>) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_changed_head_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,
          authorization_event,repository_id,target_ref,base_repository_id,head_repository_id,
          pull_request_id,pull_request_number,pull_state,pull_merged,pull_draft,expected_base,
          expected_head,observed_base,observed_head,actor,grant_id,authority_lineage,event_id,
          idempotency_key,request_digest,evidence_digest,recorded_at)
         VALUES ('work',?27,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,
                 ?17,?18,?19,?20,?21,?22,?23,?24,?25,'request','evidence',?26)",
        params![
            format!("{PREFIX}{TRANSITION}"),
            pin_digest(conn),
            input.revision,
            format!("{PREFIX}integration-ready"),
            format!("{PREFIX}rework-enrollment"),
            format!("{PREFIX}maintainer"),
            input.authorization,
            input.repository,
            input.target,
            input.base_repo,
            input.head_repo,
            input.pr,
            input.number,
            input.pull_state,
            input.merged,
            input.draft,
            BASE,
            input.expected_head,
            input.observed_base,
            input.observed_head,
            input.actor,
            input.grant,
            lineage(
                input.grant,
                input.actor,
                "integration-admin",
                "integration-root"
            ),
            input.event,
            input.key,
            input.clock,
            input.attempt
        ],
    )
}

#[test]
fn preview_ten_requires_a_target_on_admission() {
    let conn = current_schema();
    activate_preview(&conn, PREVIEW_10, VERSION);
    refused(conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer)
         VALUES ('work',?1,?2,'issuer')",
        params![PREVIEW_10, format!("{PREFIX}phase-dependency-review")],
    ));
}

#[test]
fn preview_nine_cannot_invalidate_its_existing_integration_authorization() {
    let conn = ready(closeout::PREVIEW_9);
    refused(invalidate(&conn, Observation::default()));
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
    single_parent_result(&conn, Report::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
}

#[test]
fn applied_invalidation_atomically_fences_the_authorized_lease_and_result() {
    let conn = ready(PREVIEW_10);
    assert_eq!(count(&conn, "workflow_current_integration_lease"), 1);
    refused(pin_update(&conn, "rework-enrollment"));
    invalidate(&conn, Observation::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}rework-enrollment"));
    assert_eq!(count(&conn, "workflow_current_integration_lease"), 0);
    assert_eq!(count(&conn, "workflow_attempt_integration_claims"), 1);
    assert_eq!(
        count(&conn, "workflow_attempt_integration_authorizations"),
        1
    );
    assert_eq!(count(&conn, TABLE), 1);
    assert_eq!(
        count(
            &conn,
            "(SELECT 1 FROM workflow_attempt_pin_applications WHERE event_id = 'changed-head')"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "(SELECT 1 FROM workflow_current_rework_gate WHERE cause = 'changed_head' AND prior_attempt = 1 AND cause_event = 'changed-head')"
        ),
        1
    );
    refused(single_parent_result(&conn, Report::default()));
    refused(invalidate(
        &conn,
        Observation {
            key: "another",
            ..Observation::default()
        },
    ));
    refused(conn.execute(
        "UPDATE workflow_attempt_changed_head_receipts SET observed_head = expected_head",
        [],
    ));
    refused(conn.execute("DELETE FROM workflow_attempt_changed_head_receipts", []));
}

#[test]
fn an_applied_merge_result_prevents_fresh_invalidation() {
    let conn = ready(PREVIEW_10);
    single_parent_result(&conn, Report::default()).unwrap();
    refused(invalidate(&conn, Observation::default()));
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
    assert_eq!(count(&conn, TABLE), 0);
}

#[test]
fn changed_head_is_exact_live_same_scope_open_pull_request_evidence() {
    let conn = ready(PREVIEW_10);
    for input in [
        Observation {
            pull_state: "closed",
            ..Observation::default()
        },
        Observation {
            merged: 1,
            ..Observation::default()
        },
        Observation {
            draft: 1,
            ..Observation::default()
        },
        Observation {
            pr: "18",
            ..Observation::default()
        },
        Observation {
            number: "18",
            ..Observation::default()
        },
        Observation {
            target: "refs/heads/other",
            ..Observation::default()
        },
        Observation {
            repository: "17",
            ..Observation::default()
        },
        Observation {
            base_repo: "17",
            ..Observation::default()
        },
        Observation {
            head_repo: "17",
            ..Observation::default()
        },
        Observation {
            observed_head: HEAD,
            ..Observation::default()
        },
        Observation {
            observed_base: HEAD,
            ..Observation::default()
        },
        Observation {
            revision: 8,
            ..Observation::default()
        },
        Observation {
            authorization: "dispatch",
            ..Observation::default()
        },
        Observation {
            actor: "integrator",
            grant: "integrator-grant",
            ..Observation::default()
        },
        Observation {
            event: "authorization",
            ..Observation::default()
        },
        Observation {
            key: "authorization",
            ..Observation::default()
        },
        Observation {
            clock: AUTHORIZE_AT - 1,
            ..Observation::default()
        },
        Observation {
            clock: 20_000_000,
            ..Observation::default()
        },
    ] {
        refused(invalidate(&conn, input));
    }
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
    assert_eq!(count(&conn, TABLE), 0);
}

fn provision(conn: &Connection, generation: i64, expires_at: i64) {
    let leaf = format!("replacement-{generation}");
    let read = format!("replacement-read-{generation}");
    let raw_key = format!("provision-{generation}");
    let stored_key = format!(r#"workflow-rework:["work","{raw_key}"]"#);
    let response = json!({"task":null,"grants":[{"id":leaf},{"id":read}]}).to_string();
    conn.execute(
        "INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth,expires_at)
         VALUES (?1,'issuer-root','issuer','builder','task','/task/work/',4,0,2,?3),
                (?2,'issuer-root','issuer','builder','task','/task/work/',1,0,2,?3)",
        params![leaf,read,expires_at],
    ).unwrap();
    conn.execute(
        "INSERT INTO task_handoffs
         (principal,idempotency_key,request_digest,response,workflow_task_id,workflow_operation_key,workflow_event_id)
         VALUES ('issuer',?1,'request',?2,'work',?3,?3)",
        params![stored_key,response,raw_key],
    ).unwrap();
}

fn bind(conn: &Connection, generation: i64, clock: i64) -> rusqlite::Result<usize> {
    let leaf = format!("replacement-{generation}");
    let read = format!("replacement-read-{generation}");
    let raw_key = format!("provision-{generation}");
    conn.execute(
        "INSERT INTO workflow_changed_head_rework_grant_bindings
         (task_id,attempt,generation,invalidated_attempt,invalidation_event,digest,work_revision,issuer,builder,
          grant_id,scoped_grants,provision_key,provision_event,recorded_at)
         VALUES ('work',2,?1,1,'changed-head',?2,7,'issuer','builder',
                 ?3,json_array(?3,?4),'workflow-rework:' || json_array('work',?5),?5,?6)",
        params![generation, pin_digest(conn), leaf, read, raw_key, clock],
    )
}

fn enroll(conn: &Connection, generation: i64, clock: i64) -> rusqlite::Result<usize> {
    let leaf = format!("replacement-{generation}");
    conn.execute(
        "INSERT INTO workflow_changed_head_rework_enrollments
         (task_id,attempt,binding_generation,invalidated_attempt,invalidation_event,digest,work_revision,
          actor,grant_id,enrollment_issuer,intake_event,acceptance_actor,authority_lineage,event_id,
          idempotency_key,request_digest,evidence_digest,recorded_at)
         VALUES ('work',2,?1,1,'changed-head',?2,7,'builder',?3,'issuer','intake','admin',?4,
                 'replacement-enrollment','replacement-enrollment','request','evidence',?5)",
        params![generation, pin_digest(conn), leaf, lineage(&leaf,"builder","issuer","issuer-root"), clock],
    )
}

#[test]
fn replacement_enrollment_preserves_the_original_cause_and_fences_stale_generations() {
    let conn = ready(PREVIEW_10);
    invalidate(&conn, Observation::default()).unwrap();
    provision(&conn, 1, 13);
    provision(&conn, 2, 20);
    refused(bind(&conn, 2, 10_000_000));
    bind(&conn, 1, 10_000_000).unwrap();
    refused(bind(&conn, 2, 12_999_999));
    refused(enroll(&conn, 1, 13_000_000));
    bind(&conn, 2, 13_000_000).unwrap();
    refused(enroll(&conn, 1, 13_000_001));
    for (table, operation) in [
        ("workflow_attempts", "INSERT"),
        ("task_workflow_pins", "UPDATE OF state"),
        ("workflow_attempt_pin_applications", "INSERT"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER fail_enroll BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(enroll(&conn, 2, 13_000_002));
        assert_eq!(state(&conn), format!("{PREFIX}rework-enrollment"));
        assert_eq!(count(&conn, "workflow_attempts"), 1);
        conn.execute_batch("DROP TRIGGER fail_enroll").unwrap();
    }
    enroll(&conn, 2, 13_000_002).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}artifact-ready"));
    assert_eq!(count(&conn, "workflow_current_rework_gate"), 0);
    let effective: (String, String) = conn.query_row(
        "SELECT enrollment_event, grant_id FROM workflow_attempt_effective_enrollments WHERE attempt=2",
        [], |r| Ok((r.get(0)?,r.get(1)?)),
    ).unwrap();
    assert_eq!(
        effective,
        ("replacement-enrollment".into(), "replacement-2".into())
    );
    let canonical: (String, String) = conn
        .query_row(
            "SELECT cause,cause_event FROM workflow_rework_enrollment_history WHERE attempt=2",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(canonical, ("changed_head".into(), "changed-head".into()));
    assert_eq!(count(&conn, "workflow_rework_enrollments"), 0);
    assert_eq!(count(&conn, "workflow_rework_grant_bindings"), 0);
    assert_eq!(count(&conn, "workflow_attempt_review_receipts"), 2);
    refused(enroll(&conn, 2, 13_000_003));
}

#[test]
fn invalidation_apply_rolls_back_when_a_nested_write_is_ignored() {
    let conn = ready(PREVIEW_10);
    for (table, operation) in [
        ("task_workflow_pins", "UPDATE OF state"),
        ("workflow_attempt_pin_applications", "INSERT"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER fail_invalidation BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(invalidate(&conn, Observation::default()));
        assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
        assert_eq!(count(&conn, TABLE), 0);
        assert_eq!(count(&conn, "workflow_current_integration_lease"), 1);
        conn.execute_batch("DROP TRIGGER fail_invalidation")
            .unwrap();
    }
    invalidate(&conn, Observation::default()).unwrap();
}

#[test]
fn lease_boundary_does_not_change_independent_maintainer_invalidation_authority() {
    for clock in [LEASE_END - 1, LEASE_END, LEASE_END + 1] {
        let conn = ready(PREVIEW_10);
        invalidate(
            &conn,
            Observation {
                clock,
                ..Observation::default()
            },
        )
        .unwrap();
        assert_eq!(count(&conn, "workflow_current_integration_lease"), 0);
        assert_eq!(count(&conn, "workflow_attempt_integration_claims"), 1);
    }
}

fn claim_replacement(conn: &Connection, event: &str, key: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_role_lease_claims
         (task_id,attempt,role,generation,digest,work_revision,state,holder,grant_id,expires_at,
          event_id,idempotency_key,request_digest,recorded_at)
         SELECT task_id,2,role,1,digest,work_revision,state,holder,'replacement-1',14000000,?1,?2,
                request_digest,12000000
         FROM workflow_role_lease_claims WHERE attempt=1",
        params![event, key],
    )
}

fn start_replacement(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO workflow_attempt_build_starts
         (task_id,attempt,role,generation,digest,work_revision,state,enrollment_event,lease_event,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at,transition)
         SELECT task_id,2,role,generation,digest,work_revision,state,'replacement-enrollment',
                'replacement-claim',actor,'replacement-1',
                json_set(authority_lineage,'$[0].id','replacement-1'),
                'replacement-start','replacement-start',request_digest,12200000,transition
         FROM workflow_attempt_build_starts WHERE attempt=1;",
    )
    .unwrap();
}

fn resubmit_replacement(conn: &Connection, head: &str, sha: &str) {
    conn.execute(
        "INSERT INTO workflow_attempt_artifacts VALUES ('work',2,'replacement-artifact',?1,?2,?3,1,?4)",
        params![sha, BASE, head, if sha == SHA { "x" } else { "y" }],
    ).unwrap();
    conn.execute_batch(
        "INSERT INTO workflow_attempt_builder_evidence
         (task_id,attempt,digest,work_revision,generation,actor,grant_id,event_id,enrollment_event,
          intake_event,acceptance_actor,enrollment_issuer,authority_lineage,recorded_at)
         SELECT task_id,2,digest,work_revision,generation,actor,'replacement-1',
                'replacement-artifact','replacement-enrollment',intake_event,acceptance_actor,
                enrollment_issuer,json_set(authority_lineage,'$[0].id','replacement-1'),12500000
         FROM workflow_attempt_builder_evidence WHERE attempt=1;
         INSERT INTO workflow_attempt_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,generation,actor,
          grant_id,event_id,artifact_event,idempotency_key,request_digest,evidence_digest,recorded_at)
         SELECT task_id,2,transition,digest,work_revision,from_state,to_state,role,generation,actor,
                'replacement-1','replacement-artifact','replacement-artifact','replacement-submit',
                request_digest,evidence_digest,12500000
         FROM workflow_attempt_receipts WHERE attempt=1;
         INSERT INTO workflow_attempt_dispatch_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,destination_role,
          actor,grant_id,authority_lineage,enrollment_event,artifact_event,build_start_event,generation,
          base,head,sha256,event_id,idempotency_key,request_digest,recorded_at)
         SELECT task_id,2,transition,digest,work_revision,from_state,to_state,role,destination_role,
                actor,grant_id,authority_lineage,'replacement-enrollment','replacement-artifact',
                'replacement-start',generation,base,
                (SELECT head FROM workflow_attempt_artifacts WHERE attempt=2),
                (SELECT sha256 FROM workflow_attempt_artifacts WHERE attempt=2),'replacement-dispatch',
                'replacement-dispatch',request_digest,13000000
         FROM workflow_attempt_dispatch_receipts WHERE attempt=1;",
    ).unwrap();
}

fn review_replacement(conn: &Connection, actor: &str, ontology_event: Option<&str>) {
    let (claimed, approved) = if ontology_event.is_some() {
        (15_000_000, 15_500_000)
    } else {
        (13_500_000, 14_000_000)
    };
    conn.execute(
        "INSERT INTO workflow_attempt_review_claims
         (task_id,attempt,role,generation,digest,work_revision,state,actor,grant_id,authority_lineage,
          authority_expires_at,expires_at,enrollment_event,artifact_event,base,head,sha256,ontology_event,
          event_id,idempotency_key,request_digest,recorded_at)
         SELECT task_id,2,role,generation,digest,work_revision,state,actor,grant_id,authority_lineage,
                authority_expires_at,?3+2000000,'replacement-enrollment','replacement-artifact',
                base,(SELECT head FROM workflow_attempt_artifacts WHERE attempt=2),
                (SELECT sha256 FROM workflow_attempt_artifacts WHERE attempt=2),?2,'replacement-' || event_id,'replacement-' || idempotency_key,
                request_digest,?3
         FROM workflow_attempt_review_claims WHERE attempt=1 AND actor=?1",
        params![actor,ontology_event,claimed],
    ).unwrap();
    conn.execute(
        "INSERT INTO workflow_attempt_review_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,generation,actor,
          grant_id,authority_lineage,enrollment_event,artifact_event,base,head,sha256,ontology_event,
          event_id,idempotency_key,request_digest,verification,findings,evidence_digest,recorded_at)
         SELECT task_id,2,replace(transition,'request-technical-changes','approve-technical'),digest,
                work_revision,from_state,
                replace(to_state,'rework-enrollment','integration-ready'),role,generation,actor,
                grant_id,authority_lineage,'replacement-enrollment','replacement-artifact',base,
                (SELECT head FROM workflow_attempt_artifacts WHERE attempt=2),
                (SELECT sha256 FROM workflow_attempt_artifacts WHERE attempt=2),?2,
                'replacement-' || replace(event_id,'-rejected','-approved'),
                'replacement-' || idempotency_key,request_digest,
                verification,findings,evidence_digest,?3
         FROM workflow_attempt_review_receipts WHERE attempt=1 AND actor=?1",
        params![actor,ontology_event,approved],
    ).unwrap();
}

#[test]
fn a_returned_git_head_requires_fresh_artifact_dispatch_and_both_approvals() {
    let conn = ready(PREVIEW_10);
    invalidate(&conn, Observation::default()).unwrap();
    provision(&conn, 1, 30);
    bind(&conn, 1, 10_000_000).unwrap();
    enroll(&conn, 1, 11_000_000).unwrap();
    refused(claim_replacement(
        &conn,
        "changed-head",
        "replacement-claim",
    ));
    refused(claim_replacement(
        &conn,
        "replacement-claim",
        "replacement-enrollment",
    ));
    claim_replacement(&conn, "replacement-claim", "replacement-claim").unwrap();
    start_replacement(&conn);
    refused(conn.execute(
        "INSERT INTO workflow_attempt_artifacts
         SELECT task_id,2,'changed-head',sha256,base,head,bytes,patch
         FROM workflow_attempt_artifacts WHERE attempt=1",
        [],
    ));
    for (base, head, sha, patch) in [
        (BASE, HEAD, REPLACEMENT_SHA, "y"),
        (BASE, CHANGED, SHA, "x"),
        (MERGE, HEAD, SHA, "x"),
    ] {
        refused(conn.execute(
            "INSERT INTO workflow_attempt_artifacts VALUES ('work',2,'replacement-artifact',?1,?2,?3,1,?4)",
            params![sha,base,head,patch],
        ));
    }
    resubmit_replacement(&conn, HEAD, SHA);
    assert_eq!(state(&conn), format!("{PREFIX}ontology-ready"));
    assert_eq!(
        count(
            &conn,
            "(SELECT 1 FROM workflow_attempt_artifacts WHERE head = (SELECT head FROM workflow_attempt_artifacts WHERE attempt = 1))"
        ),
        2
    );
    assert_eq!(count(&conn, "workflow_current_integration_context"), 0);
    review_replacement(&conn, "ontologist", None);
    assert_eq!(state(&conn), format!("{PREFIX}technical-review-ready"));
    assert_eq!(count(&conn, "workflow_current_integration_context"), 0);
    review_replacement(&conn, "technician", Some("replacement-ontologist-approved"));
    assert_eq!(state(&conn), format!("{PREFIX}integration-ready"));
    let scope: (i64, String, String, String) = conn.query_row(
        "SELECT attempt,artifact_event,ontology_event,technical_event FROM workflow_current_integration_context",
        [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
    ).unwrap();
    assert_eq!(
        scope,
        (
            2,
            "replacement-artifact".into(),
            "replacement-ontologist-approved".into(),
            "replacement-technician-approved".into()
        )
    );
    assert_eq!(count(&conn, "workflow_current_changed_head_context"), 0);
    assert_eq!(count(&conn, "workflow_current_integrator_authority"), 0);
    refused(single_parent_result(&conn, Report::default()));
}

#[test]
fn schema_35_upgrade_preserves_preview_nine_integration_history_without_invalidation() {
    let conn = ready_at(schema_through(34), closeout::PREVIEW_9);
    single_parent_result(&conn, Report::default()).unwrap();
    let before: String = conn
        .query_row(
            "SELECT json_array(event_id,authorization_event,digest,merge_commit,recorded_at)
         FROM workflow_attempt_single_parent_integration_receipts",
            [],
            |r| r.get(0),
        )
        .unwrap();
    conn.execute_batch(MIGRATIONS[34]).unwrap();
    let after: String = conn
        .query_row(
            "SELECT json_array(event_id,authorization_event,digest,merge_commit,recorded_at)
         FROM workflow_attempt_single_parent_integration_receipts",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
    refused(invalidate(&conn, Observation::default()));
}

#[test]
fn preview_ten_inherits_atomic_closeout_after_a_verified_integration() {
    let conn = ready(PREVIEW_10);
    closeout::work_revision(&conn);
    single_parent_result(&conn, Report::default()).unwrap();
    closeout::closeout_result(&conn, closeout::Closeout::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}done"));
    assert_eq!(count(&conn, "workflow_closeout_completion_witness"), 1);
}

#[test]
fn changed_head_recovery_cannot_reuse_an_artifact_that_reviewers_rejected() {
    const REPLACEMENT_SHA: &str =
        "a1fce4363854ff888cff4b8e7875d600c2682390412a8cf79b37d0b11148b0fa";
    let conn = current_schema();
    activate_preview(&conn, PREVIEW_10, VERSION);
    target(&conn, PREVIEW_10, REPO, REF).unwrap();
    initial_enroll(&conn, PREVIEW_10);
    start_build(&conn, PREVIEW_10);
    artifact(&conn, BASE, HEAD).unwrap();
    submit_record(&conn, PREVIEW_10, "artifact-committed");
    dispatch_build(&conn, PREVIEW_10);
    approve(&conn, PREVIEW_10, false);
    review_outcome(&conn, PREVIEW_10, true, true);
    provision(&conn, 1, 30);
    conn.execute(
        "INSERT INTO workflow_rework_grant_bindings VALUES
         ('work',2,1,1,'technician-rejected',?1,7,'issuer','builder','replacement-1',
          json_array('replacement-1','replacement-read-1'),'workflow-rework:' || json_array('work','provision-1'),
          'provision-1',10000000)",
        [PREVIEW_10],
    ).unwrap();
    conn.execute(
        "INSERT INTO workflow_rework_enrollments VALUES
         ('work',2,1,1,'technician-rejected',?1,7,'builder','replacement-1','issuer','intake','admin',?2,
          'replacement-enrollment','replacement-enrollment','request','evidence',11000000)",
        params![PREVIEW_10,lineage("replacement-1","builder","issuer","issuer-root")],
    ).unwrap();
    claim_replacement(&conn, "replacement-claim", "replacement-claim").unwrap();
    start_replacement(&conn);
    resubmit_replacement(&conn, CHANGED, REPLACEMENT_SHA);
    review_replacement(&conn, "ontologist", None);
    review_replacement(&conn, "technician", Some("replacement-ontologist-approved"));
    nominate(&conn, "maintainer-grant", "maintainer").unwrap();
    conn.execute(
        "INSERT INTO workflow_attempt_integration_authorizations
         (task_id,attempt,digest,work_revision,artifact_event,base,head,sha256,ontology_event,technical_event,
          repository_id,target_ref,base_repository_id,head_repository_id,pull_request_id,pull_request_number,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,evidence_digest,recorded_at)
         SELECT task_id,attempt,digest,work_revision,artifact_event,base,head,sha256,ontology_event,technical_event,
                repository_id,target_ref,repository_id,repository_id,'1','17','maintainer','maintainer-grant',
                ?1,'authorization','authorization','request','evidence',16000000
         FROM workflow_current_integration_context",
        [lineage("maintainer-grant","maintainer","integration-admin","integration-root")],
    ).unwrap();
    invalidate(
        &conn,
        Observation {
            attempt: 2,
            expected_head: CHANGED,
            observed_head: MERGE,
            clock: 17_000_000,
            ..Observation::default()
        },
    )
    .unwrap();
    provision(&conn, 2, 30);
    conn.execute(
        "INSERT INTO workflow_changed_head_rework_grant_bindings VALUES
         ('work',3,1,2,'changed-head',?1,7,'issuer','builder','replacement-2',
          json_array('replacement-2','replacement-read-2'),'workflow-rework:' || json_array('work','provision-2'),
          'provision-2',17000001)",
        [PREVIEW_10],
    ).unwrap();
    conn.execute(
        "INSERT INTO workflow_changed_head_rework_enrollments VALUES
         ('work',3,1,2,'changed-head',?1,7,'builder','replacement-2','issuer','intake','admin',?2,
          'attempt-3-enrollment','attempt-3-enrollment','request','evidence',18000000)",
        params![
            PREVIEW_10,
            lineage("replacement-2", "builder", "issuer", "issuer-root")
        ],
    )
    .unwrap();
    conn.execute_batch(
        "INSERT INTO workflow_role_lease_claims
         SELECT task_id,3,role,generation,digest,work_revision,state,holder,'replacement-2',
                21000000,'attempt-3-claim','attempt-3-claim',request_digest,19000000
         FROM workflow_role_lease_claims WHERE attempt=2;
         INSERT INTO workflow_attempt_build_starts
         (task_id,attempt,role,generation,digest,work_revision,state,enrollment_event,lease_event,
          actor,grant_id,authority_lineage,event_id,idempotency_key,request_digest,recorded_at,transition)
         SELECT task_id,3,role,generation,digest,work_revision,state,'attempt-3-enrollment','attempt-3-claim',
                actor,'replacement-2',json_set(authority_lineage,'$[0].id','replacement-2'),
                'attempt-3-start','attempt-3-start',request_digest,19000001,transition
         FROM workflow_attempt_build_starts WHERE attempt=2;",
    ).unwrap();
    let stage = |prior| {
        conn.execute(
            "INSERT INTO workflow_attempt_artifacts
             SELECT task_id,3,'attempt-3-artifact',sha256,base,head,bytes,patch
             FROM workflow_attempt_artifacts WHERE attempt=?1",
            [prior],
        )
    };
    refused(stage(1));
    stage(2).unwrap();
}
