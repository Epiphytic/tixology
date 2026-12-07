use super::*;

pub(super) const PREVIEW_9: &str =
    "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311";
const CLOSEOUT_TABLE: &str = "workflow_attempt_closeout_receipts";
const CLOCK: i64 = 11_123_456;

pub(super) fn work_revision(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO task_work_revisions (task_id,revision,author,recorded_at,content)
         VALUES ('work',7,'issuer',50,'exact retained work'), ('work',8,'issuer',51,'pending work');
         INSERT INTO task_work_state VALUES ('work',7,NULL);",
    )
    .unwrap();
}

fn integration_claimed(digest: &str) -> Connection {
    let conn = current_schema();
    let version = if digest == PREVIEW_9 {
        "2.0.0-role-lease-preview.9"
    } else {
        "2.0.0-role-lease-preview.8"
    };
    activate_preview(&conn, digest, version);
    integration_fixture(&conn, digest);
    work_revision(&conn);
    claim_valid_integration(&conn);
    conn
}

fn ready_for_closeout(digest: &str) -> Connection {
    let conn = integration_claimed(digest);
    single_parent_result(&conn, Report::default()).unwrap();
    conn
}

pub(super) struct Closeout<'a> {
    revision: i64,
    integration_event: &'a str,
    merge_commit: &'a str,
    repository: &'a str,
    target: &'a str,
    actor: &'a str,
    grant: &'a str,
    event: &'a str,
    key: &'a str,
    clock: i64,
}

impl Default for Closeout<'_> {
    fn default() -> Self {
        Self {
            revision: 7,
            integration_event: "single-parent-result",
            merge_commit: MERGE,
            repository: REPO,
            target: REF,
            actor: "integrator",
            grant: "integrator-grant",
            event: "closeout",
            key: "closeout-key",
            clock: CLOCK,
        }
    }
}

pub(super) fn closeout_result(conn: &Connection, input: Closeout<'_>) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO workflow_attempt_closeout_receipts
         (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,integration_event,
          merge_commit,repository_id,target_ref,actor,grant_id,authority_lineage,event_id,idempotency_key,
          request_digest,evidence_digest,recorded_at)
         VALUES ('work',1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,'request','evidence',?16)",
        params![
            format!("{PREFIX}closeout-transition"), pin_digest(conn), input.revision,
            format!("{PREFIX}closeout-ready"),format!("{PREFIX}done"),format!("{PREFIX}integrator"),
            input.integration_event,input.merge_commit,input.repository,input.target,input.actor,input.grant,
            lineage(input.grant,input.actor,"integration-admin","integration-root"),input.event,input.key,input.clock
        ],
    )
}

fn ordinary_completion(conn: &Connection) -> (i64, Option<i64>) {
    conn.query_row(
        "SELECT node.task_open,t.completed_at FROM nodes node LEFT JOIN task_state t ON t.task_id = node.id
         WHERE node.id = 'work'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
}

fn install_dependents_and_mapping(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title,accepted_at,accepted_by) VALUES
          ('consumer','/task/consumer/','Consumer',1,'admin'),
          ('unrelated','/task/unrelated/','Unrelated',1,'admin');
         INSERT INTO edges (from_id,to_id,kind) VALUES ('consumer','work','depends_on');
         INSERT INTO import_tasks
          (destination,source,external_id,task_id,source_time,local_time,baseline)
         VALUES ('/task/','source','work-import','work',72,73,'{}');
         DELETE FROM task_queue_dirty;
         DELETE FROM task_watch_dirty;",
    )
    .unwrap();
}

fn dependent_ready(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT node.task_open = 1 AND node.accepted_by IS NOT NULL AND NOT EXISTS (
             SELECT 1 FROM edges edge LEFT JOIN task_state dependency ON dependency.task_id = edge.to_id
             WHERE edge.from_id = node.id AND edge.kind = 'depends_on' AND dependency.completed_at IS NULL
         ) FROM nodes node WHERE node.id = 'consumer'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn designate_closer(conn: &Connection, actor: &str, grant: &str) {
    conn.execute(
        "INSERT INTO grants
         (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth,expires_at)
         VALUES (?1,'integration-root','integration-admin',?2,'task','/task/work/',32,0,2,20)",
        params![grant, actor],
    )
    .unwrap();
    nominate(conn, grant, "integrator").unwrap();
}

#[test]
fn preview_nine_cannot_be_pinned_without_its_immutable_target() {
    let conn = current_schema();
    activate_preview(&conn, PREVIEW_9, "2.0.0-role-lease-preview.9");
    refused(conn.execute(
        "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer) VALUES ('work',?1,?2,'issuer')",
        params![PREVIEW_9, format!("{PREFIX}phase-dependency-review")],
    ));
    target(&conn, PREVIEW_9, REPO, REF).unwrap();
}

#[test]
fn exact_workflow_closeout_emits_ordinary_completion_and_releases_one_direct_consumer() {
    let conn = ready_for_closeout(PREVIEW_9);
    install_dependents_and_mapping(&conn);
    assert!(!dependent_ready(&conn));
    assert_eq!(ordinary_completion(&conn), (1, None));
    closeout_result(&conn, Closeout::default()).unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}done"));
    assert_eq!(ordinary_completion(&conn), (0, Some(CLOCK / 1_000_000)));
    assert!(dependent_ready(&conn));
    let dirt: Vec<String> = conn
        .prepare("SELECT task_id FROM task_queue_dirty ORDER BY task_id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(dirt, vec!["consumer"]);
    let producer: String = conn
        .query_row(
            "SELECT previous_status FROM task_watch_dirty WHERE task_id = 'work'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(producer, "open");
    let mapping: (i64, i64) = conn
        .query_row(
            "SELECT local_time,native_completed FROM import_tasks WHERE task_id = 'work'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(mapping, (CLOCK, 1));
    assert_eq!(count(&conn, "task_leases"), 0);
    assert_eq!(count(&conn, "task_claim_acquisitions"), 0);
    assert_eq!(count(&conn, "task_revision_completions"), 0);
    let exact: (String, i64) = conn.query_row(
        "SELECT pin_application.event_id,completion.work_revision
         FROM workflow_attempt_pin_applications pin_application JOIN workflow_attempt_closeout_receipts completion
           ON completion.task_id = pin_application.task_id AND completion.attempt = pin_application.attempt
          AND completion.event_id = pin_application.event_id",
        [], |row| Ok((row.get(0)?,row.get(1)?)),
    ).unwrap();
    assert_eq!(exact, ("closeout".into(), 7));
    refused(closeout_result(&conn, Closeout::default()));
    refused(closeout_result(
        &conn,
        Closeout {
            event: "second",
            key: "second",
            ..Closeout::default()
        },
    ));
    assert_eq!(count(&conn, "task_queue_dirty"), 1);
}

#[test]
fn ordinary_completion_and_reopen_writes_require_the_terminal_receipt() {
    let conn = ready_for_closeout(PREVIEW_9);
    refused(pin_update(&conn, "done"));
    refused(conn.execute("UPDATE nodes SET task_open = 0 WHERE id = 'work'", []));
    refused(conn.execute(
        "INSERT INTO task_state (task_id,completed_at) VALUES ('work',11)",
        [],
    ));
    conn.execute("INSERT INTO task_state (task_id) VALUES ('work')", [])
        .unwrap();
    refused(conn.execute(
        "UPDATE task_state SET completed_at = 11 WHERE task_id = 'work'",
        [],
    ));
    closeout_result(&conn, Closeout::default()).unwrap();
    refused(pin_update(&conn, "closeout-ready"));
    refused(conn.execute("UPDATE nodes SET task_open = 1 WHERE id = 'work'", []));
    refused(conn.execute(
        "UPDATE task_state SET completed_at = NULL WHERE task_id = 'work'",
        [],
    ));
    refused(conn.execute(
        "UPDATE task_state SET completed_at = 12 WHERE task_id = 'work'",
        [],
    ));
    refused(conn.execute("DELETE FROM task_state WHERE task_id = 'work'", []));
    refused(conn.execute(
        "INSERT OR REPLACE INTO task_state (task_id) VALUES ('work')",
        [],
    ));
    refused(conn.execute(
        "INSERT OR REPLACE INTO nodes (id,path,title) VALUES ('work','/task/work/','Reopened')",
        [],
    ));
    assert_eq!(ordinary_completion(&conn), (0, Some(CLOCK / 1_000_000)));
}

#[test]
fn stale_closeout_or_unapplied_integration_cannot_complete_the_task() {
    let conn = integration_claimed(PREVIEW_9);
    refused(closeout_result(&conn, Closeout::default()));
    single_parent_result(&conn, Report::default()).unwrap();
    for input in [
        Closeout {
            integration_event: "dispatch",
            ..Closeout::default()
        },
        Closeout {
            merge_commit: HEAD,
            ..Closeout::default()
        },
        Closeout {
            repository: "9007199254740992",
            ..Closeout::default()
        },
        Closeout {
            target: "refs/heads/other",
            ..Closeout::default()
        },
        Closeout {
            revision: 8,
            ..Closeout::default()
        },
        Closeout {
            clock: RECORD_AT - 1,
            ..Closeout::default()
        },
        Closeout {
            clock: 20_000_000,
            ..Closeout::default()
        },
        Closeout {
            key: "integration-claim-1",
            ..Closeout::default()
        },
        Closeout {
            event: "dispatch",
            ..Closeout::default()
        },
    ] {
        refused(closeout_result(&conn, input));
        assert_eq!(ordinary_completion(&conn), (1, None));
    }
    conn.execute("UPDATE task_work_state SET pending_revision = 8", [])
        .unwrap();
    refused(closeout_result(&conn, Closeout::default()));
    conn.execute("UPDATE task_work_state SET pending_revision = NULL", [])
        .unwrap();
    conn.execute("UPDATE task_work_state SET effective_revision = 8", [])
        .unwrap();
    refused(closeout_result(&conn, Closeout::default()));
    conn.execute("UPDATE task_work_state SET effective_revision = 7", [])
        .unwrap();
    closeout_result(&conn, Closeout::default()).unwrap();
}

#[test]
fn a_new_unfinished_prerequisite_blocks_closeout_after_integration() {
    let conn = ready_for_closeout(PREVIEW_9);
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title) VALUES ('dependency','/task/dependency/','Dependency');
         INSERT INTO edges (from_id,to_id,kind) VALUES ('work','dependency','depends_on');",
    )
    .unwrap();
    refused(closeout_result(&conn, Closeout::default()));
    assert_eq!(ordinary_completion(&conn), (1, None));
    conn.execute("DELETE FROM edges WHERE from_id = 'work'", [])
        .unwrap();
    closeout_result(&conn, Closeout::default()).unwrap();
}

#[test]
fn preview_nine_admission_refuses_a_prior_ordinary_completion() {
    let conn = current_schema();
    activate_preview(&conn, PREVIEW_9, "2.0.0-role-lease-preview.9");
    conn.execute(
        "INSERT INTO task_state (task_id,completed_at) VALUES ('work',1)",
        [],
    )
    .unwrap();
    refused(target(&conn, PREVIEW_9, REPO, REF));
    assert_eq!(count(&conn, "task_workflow_pins"), 0);
    assert_eq!(count(&conn, "workflow_task_integration_targets"), 0);
}

#[test]
fn independent_standby_can_close_after_original_lease_and_authorities_end() {
    let conn = ready_for_closeout(PREVIEW_9);
    designate_closer(&conn, "dispatcher", "dispatcher-close");
    refused(closeout_result(
        &conn,
        Closeout {
            actor: "dispatcher",
            grant: "dispatcher-close",
            ..Closeout::default()
        },
    ));
    designate_closer(&conn, "standby", "standby-close");
    conn.execute(
        "UPDATE grants SET revoked_at = 10 WHERE id IN ('integrator-grant','maintainer-grant')",
        [],
    )
    .unwrap();
    refused(closeout_result(&conn, Closeout::default()));
    closeout_result(
        &conn,
        Closeout {
            actor: "standby",
            grant: "standby-close",
            ..Closeout::default()
        },
    )
    .unwrap();
    assert_eq!(state(&conn), format!("{PREFIX}done"));
}

#[test]
fn ignored_nested_writes_roll_back_closeout_and_never_release_consumer() {
    let conn = ready_for_closeout(PREVIEW_9);
    install_dependents_and_mapping(&conn);
    for (table, operation) in [
        ("task_workflow_pins", "UPDATE OF state"),
        ("workflow_attempt_pin_applications", "INSERT"),
        ("task_state", "INSERT"),
        ("nodes", "UPDATE OF task_open"),
        ("import_tasks", "UPDATE OF native_completed"),
    ] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER fail_closeout BEFORE {operation} ON {table} BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        refused(closeout_result(&conn, Closeout::default()));
        assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
        assert_eq!(ordinary_completion(&conn), (1, None));
        assert_eq!(count(&conn, CLOSEOUT_TABLE), 0);
        assert_eq!(count(&conn, "task_queue_dirty"), 0);
        assert_eq!(count(&conn, "task_watch_dirty"), 0);
        let mapping: (i64, i64) = conn
            .query_row(
                "SELECT local_time,native_completed FROM import_tasks WHERE task_id = 'work'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(mapping, (73, 0));
        assert!(!dependent_ready(&conn));
        conn.execute_batch("DROP TRIGGER fail_closeout").unwrap();
    }
    closeout_result(&conn, Closeout::default()).unwrap();
    assert!(dependent_ready(&conn));
}

#[test]
fn ordinary_completion_upsert_preserves_existing_assignment() {
    let conn = ready_for_closeout(PREVIEW_9);
    conn.execute(
        "INSERT INTO task_state (task_id,assignee,assigned_by) VALUES ('work','builder','assigner')",
        [],
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_update BEFORE UPDATE OF completed_at ON task_state BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    refused(closeout_result(&conn, Closeout::default()));
    assert_eq!(ordinary_completion(&conn), (1, None));
    conn.execute_batch("DROP TRIGGER fail_update").unwrap();
    closeout_result(&conn, Closeout::default()).unwrap();
    let pair: (String, String) = conn
        .query_row(
            "SELECT assignee,assigned_by FROM task_state WHERE task_id = 'work'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(pair, ("builder".into(), "assigner".into()));
}

#[test]
fn existing_preview_eight_integration_upgrades_without_enabling_closeout() {
    let conn = schema_through(33);
    activate_preview(&conn, PREVIEW_8, "2.0.0-role-lease-preview.8");
    integration_fixture(&conn, PREVIEW_8);
    work_revision(&conn);
    claim_valid_integration(&conn);
    single_parent_result(&conn, Report::default()).unwrap();
    conn.execute_batch(MIGRATIONS.get(33).expect("schema 34 migration is absent"))
        .unwrap();
    refused(closeout_result(&conn, Closeout::default()));
    assert_eq!(state(&conn), format!("{PREFIX}closeout-ready"));
    assert_eq!(ordinary_completion(&conn), (1, None));
    assert_eq!(
        count(&conn, "workflow_attempt_single_parent_integration_receipts"),
        1
    );
}
