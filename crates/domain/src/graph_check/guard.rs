use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::{
    Db, Failure, Operation, Request,
    graph_solvability::{Outcome, classify},
};

use super::snapshot::{WRITE_LIMITS, load, task_goal};

/// Apply one complete graph edit in the caller's write transaction. On any
/// error, roll back that transaction, including receipts and replay records.
/// The transaction must isolate this read/write/read sequence from other
/// writers. Do not call this on a connection that commits each statement.
pub fn guard_graph_mutation<T>(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    apply: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    let operation = Operation::new(db, req, project, now_micros);
    check(&operation, false, None, None, apply, |result, _| Ok(result))
}

pub(crate) fn guard_request<T>(
    operation: &Operation<'_>,
    parts: &[&str],
    apply: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    check(
        operation,
        verified_completion(operation.req, parts),
        superseded_task(operation.req, parts),
        retired_phase(operation.req, parts),
        apply,
        |result, _| Ok(result),
    )
}

pub(crate) fn guard_verified_integration<T>(
    operation: &Operation<'_>,
    apply: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    check(operation, true, None, None, apply, |result, _| Ok(result))
}

/// Validate policies against the same final classification used by the graph guard.
pub(crate) fn guard_planned_graph<T, R>(
    operation: &Operation<'_>,
    apply: impl FnOnce() -> Result<T, Failure>,
    admit: impl FnOnce(T, &dyn Fn(&str) -> bool) -> Result<R, Failure>,
) -> Result<R, Failure> {
    check(operation, false, None, None, apply, admit)
}

fn check<T, R>(
    operation: &Operation<'_>,
    completes_successfully: bool,
    superseded_task: Option<&str>,
    retired_phase: Option<&str>,
    apply: impl FnOnce() -> Result<T, Failure>,
    admit: impl FnOnce(T, &dyn Fn(&str) -> bool) -> Result<R, Failure>,
) -> Result<R, Failure> {
    let before = infeasible(operation)?;
    let no_active_coverage = match (before.is_none(), superseded_task) {
        // Closing the covering task removes its rows from the active view.
        (true, Some(id)) => !has_active_coverage(operation, id)?,
        _ => false,
    };
    let result = apply()?;
    // A successful completion only adds completion evidence. The exact
    // operation still enforces its lease, authority, revision, and proof.
    // Allow it even while the project remains over a snapshot bound.
    if before.is_none() && completes_successfully {
        return admit(result, &|_| false);
    }
    if before.is_none()
        && let Some(id) = superseded_task
        && superseded_resolution_safe(operation, id, no_active_coverage)?
    {
        return admit(result, &|_| false);
    }
    if before.is_none()
        && let Some(id) = retired_phase
        && phase_retirement_safe(operation, id)?
    {
        return admit(result, &|_| false);
    }
    if let (Some(before), Some(after)) = (before, write_projection(operation)?) {
        let outcomes = classify(&after.graph);
        if outcomes
            .iter()
            .all(|(goal, outcome)| *outcome != Outcome::Infeasible || before.contains(*goal))
        {
            return admit(result, &|id| {
                matches!(
                    outcomes.get(task_goal(id).as_str()),
                    Some(Outcome::Feasible | Outcome::Conditional)
                )
            });
        }
    }
    // A scoped writer may not be able to read every dependent. Do not
    // include hidden identifiers, paths, verdicts or work counts.
    Err(Failure::new(
        409,
        "cannot establish graph solvability for this change",
    ))
}

fn has_active_coverage(operation: &Operation<'_>, id: &str) -> Result<bool, Failure> {
    Ok(!operation
        .query(
            "SELECT 1 FROM workflow_task_coverage_active coverage
             JOIN nodes covered ON covered.id = coverage.covered_task_id
             LEFT JOIN task_state covered_state ON covered_state.task_id = covered.id
             WHERE coverage.covering_task_id = ?1
               AND covered.path >= '/task/' AND covered.path < '/task0'
               AND covered.task_open = 1 AND covered_state.completed_at IS NULL
             LIMIT 1",
            &[json!(id)],
        )?
        .is_empty())
}

fn superseded_resolution_safe(
    operation: &Operation<'_>,
    id: &str,
    no_active_coverage: bool,
) -> Result<bool, Failure> {
    if !no_active_coverage {
        return Ok(false);
    }
    Ok(!operation
        .query(
            "SELECT 1 FROM task_resolution_current resolution
             JOIN nodes target ON target.id = resolution.target_id
             JOIN task_state target_state ON target_state.task_id = target.id
             WHERE resolution.task_id = ?1 AND resolution.outcome = 'superseded'
               AND resolution.target_id IS NOT NULL
               AND target.path >= '/task/' AND target.path < '/task0'
               AND target.task_open = 0 AND target_state.completed_at IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM task_resolution_current target_resolution
                   WHERE target_resolution.task_id = target.id
                     AND target_resolution.outcome <> 'fixed'
                   LIMIT 1
               )
               AND NOT EXISTS (
                   SELECT 1 FROM edges
                   JOIN nodes consumer ON consumer.id = edges.from_id
                   LEFT JOIN task_state consumer_state ON consumer_state.task_id = consumer.id
                   WHERE edges.kind = 'depends_on' AND edges.to_id = ?1
                     AND consumer.path >= '/task/' AND consumer.path < '/task0'
                     AND consumer.task_open = 1 AND consumer_state.completed_at IS NULL
                   LIMIT 1
               )
               AND NOT EXISTS (
                   SELECT 1 FROM workflow_phase_members member
                   JOIN workflow_phases phase ON phase.id = member.phase_id
                   JOIN nodes task ON task.id = member.task_id
                   WHERE member.task_id = ?1 AND task.accepted_at IS NOT NULL
                     AND phase.path >= '/task/' AND phase.path < '/task0'
                     AND phase.stage IS NOT 'verified_integration'
                     AND NOT EXISTS (
                         SELECT 1 FROM workflow_phase_retirements retired WHERE retired.phase_id = phase.id
                     )
                   LIMIT 1
               )
             LIMIT 1",
            &[json!(id)],
        )?
        .is_empty())
}

fn phase_retirement_safe(operation: &Operation<'_>, id: &str) -> Result<bool, Failure> {
    let recorded = !operation
        .query(
            "SELECT 1 FROM workflow_phase_retirements retired
         JOIN workflow_phases phase ON phase.id = retired.phase_id
         WHERE retired.phase_id = ?1 AND phase.stage IS NOT 'verified_integration'",
            &[json!(id)],
        )?
        .is_empty();
    Ok(recorded && operation.phase_retirement_blocker(id)?.is_none())
}

pub(crate) fn task_admissible(operation: &Operation<'_>, id: &str) -> Result<bool, Failure> {
    let Some(projection) = write_projection(operation)? else {
        return Ok(false);
    };
    Ok(matches!(
        classify(&projection.graph).get(task_goal(id).as_str()),
        Some(Outcome::Feasible | Outcome::Conditional)
    ))
}

fn write_projection(
    operation: &Operation<'_>,
) -> Result<Option<super::snapshot::Projection>, Failure> {
    let Some(snapshot) = load(operation, &[], WRITE_LIMITS)? else {
        return Ok(None);
    };
    Ok(snapshot.project(&snapshot.edges, operation.req.now, WRITE_LIMITS))
}

fn infeasible(operation: &Operation<'_>) -> Result<Option<BTreeSet<String>>, Failure> {
    let Some(projection) = write_projection(operation)? else {
        return Ok(None);
    };
    Ok(Some(
        classify(&projection.graph)
            .into_iter()
            .filter(|(_, outcome)| *outcome == Outcome::Infeasible)
            .map(|(goal, _)| goal.to_owned())
            .collect(),
    ))
}

fn superseded_task<'a>(request: &Request, parts: &[&'a str]) -> Option<&'a str> {
    match (request.method.as_str(), parts) {
        ("POST", ["tasks", id, "resolve"])
            if serde_json::from_slice::<Value>(&request.body)
                .is_ok_and(|body| body["outcome"] == "superseded") =>
        {
            Some(id)
        }
        _ => None,
    }
}

fn retired_phase<'a>(request: &Request, parts: &[&'a str]) -> Option<&'a str> {
    match (request.method.as_str(), parts) {
        ("POST", ["phases", id, "retire"]) => Some(id),
        _ => None,
    }
}

fn verified_completion(request: &Request, parts: &[&str]) -> bool {
    match (request.method.as_str(), parts) {
        (
            "POST",
            ["tasks", _, "complete"]
            | ["tasks", _, "detached-review", "closeout"]
            | ["tasks", _, "workflow", "attempts", _, "closeout"],
        ) => true,
        ("POST", ["tasks", _, "resolve"]) => serde_json::from_slice::<Value>(&request.body)
            .is_ok_and(|body| body["outcome"] == "fixed"),
        ("POST", ["tasks", _, "turn"]) => completes_turn(request),
        _ => false,
    }
}

fn completes_turn(request: &Request) -> bool {
    serde_json::from_slice::<Value>(&request.body).is_ok_and(|body| body["state"] == "completed")
}

pub(crate) fn route(request: &Request, parts: &[&str]) -> bool {
    if request.is_read_only() {
        return false;
    }
    match (request.method.as_str(), parts) {
        ("POST", ["nodes"] | ["edges"] | ["imports"]) => {
            // Keep metadata-only operations off the graph path.
            let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                return false;
            };
            match parts {
                ["nodes"] => body["path"]
                    .as_str()
                    .is_some_and(|path| path.starts_with("/task/")),
                ["edges"] => body["kind"] == "depends_on",
                ["imports"] => body["format"] == "beads",
                _ => unreachable!(),
            }
        }
        ("POST", ["tasks", _, "turn"]) => completes_turn(request),
        ("PUT" | "PATCH", ["nodes", _]) => serde_json::from_slice::<Value>(&request.body)
            .is_ok_and(|body| body.get("document").is_some()),
        (
            "POST",
            ["phases"]
            | [
                "phases",
                _,
                "accept" | "progress" | "prerequisites" | "coverage" | "retire",
            ]
            | ["phases", _, "prerequisites", _, "override"]
            | ["proposals", _, "approve" | "advance"]
            | ["proposals", _, "staged", "approve"]
            | ["tasks", "add" | "handoff" | "provision"]
            | [
                "tasks",
                _,
                "accept" | "ack" | "withdraw" | "resolve" | "coverage",
            ]
            | ["tasks", _, "detached-review", "closeout"]
            | ["tasks", _, "workflow", "events" | "migrate" | "budget"]
            | ["tasks", _, "workflow", "attempts", _, "closeout"],
        ) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::{MIGRATIONS, authority::rdf_validation_tests::Sqlite, dispatch_project};
    use rusqlite::Connection;

    use super::*;

    fn request(db: &Sqlite, event: &str, route: &str, body: Value) -> Result<Value, Failure> {
        request_as(db, "a", "POST", event, route, body)
    }

    fn request_as(
        db: &Sqlite,
        actor: &str,
        method: &str,
        event: &str,
        route: &str,
        body: Value,
    ) -> Result<Value, Failure> {
        db.0.execute_batch("BEGIN IMMEDIATE").unwrap();
        let req = Request {
            method: method.into(),
            route: route.into(),
            body: if method == "GET" {
                Vec::new()
            } else {
                serde_json::to_vec(&body).unwrap()
            },
            principal: actor.repeat(64),
            event_id: event.into(),
            valid_until: 1000,
            now: 100,
            operator: "a".repeat(64),
        };
        let result = dispatch_project(db, &req, "graph-fixture", 100_000_000);
        db.0.execute_batch(if result.is_ok() { "COMMIT" } else { "ROLLBACK" })
            .unwrap();
        result.map(|reply| reply.body)
    }

    enum Overflow {
        None,
        Tasks,
        Phases,
    }

    fn fixture(overflow: Overflow) -> Sqlite {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.pragma_update(None, "foreign_keys", true).unwrap();
        for migration in MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        request(
            &db,
            "bootstrap",
            "/bootstrap",
            json!({"recipient":"a".repeat(64)}),
        )
        .unwrap();
        db.0.execute_batch(
            "INSERT INTO nodes(id,path,title,task_open,accepted_at) VALUES
                 ('source','/task/source/','Source',1,1),
                 ('target','/task/target/','Target',0,1),
                 ('dependent','/task/dependent/','Dependent',0,1);
             INSERT INTO task_state(task_id,completed_at) VALUES ('target',1), ('dependent',1);",
        )
        .unwrap();
        db.0.execute_batch(match overflow {
            Overflow::None => "",
            Overflow::Tasks => {
                "WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<4096)
                 INSERT INTO nodes(id,path,title,task_open)
                 SELECT 'extra-' || i, '/task/extra-' || i || '/', 'Extra', 1 FROM seq;"
            }
            Overflow::Phases => {
                "WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<513)
                 INSERT INTO workflow_phases(id,path,stage)
                 SELECT 'phase-' || i, '/task/phase-' || i || '/', 'building' FROM seq;"
            }
        })
        .unwrap();
        db
    }

    fn resolve(db: &Sqlite, event: &str, id: &str, outcome: &str) -> Result<Value, Failure> {
        request(
            db,
            event,
            &format!("/tasks/{id}/resolve"),
            json!({
                "expected_version":1,
                "outcome":outcome,
                "target":(outcome == "superseded").then_some("target"),
                "reason":"Fixture resolution",
                "evidence":["fixture"]
            }),
        )
    }

    fn source_state(db: &Sqlite) -> (i64, i64) {
        db.0.query_row(
            "SELECT task_open, (SELECT count(*) FROM task_resolution_events WHERE task_id = 'source')
             FROM nodes WHERE id = 'source'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    }

    fn assert_rejected(db: &Sqlite, outcome: &str) {
        let failure = resolve(db, "resolve-source", "source", outcome).unwrap_err();
        assert_eq!(failure.status, 409);
        assert_eq!(
            failure.body["error"],
            "cannot establish graph solvability for this change"
        );
        assert_eq!(source_state(db), (1, 0));
    }

    const COMPLETED_DEPENDENT: &str =
        "INSERT INTO edges(from_id,to_id,kind) VALUES ('dependent','source','depends_on');";
    const OPEN_DEPENDENT: &str = "
        DELETE FROM task_state WHERE task_id = 'dependent';
        UPDATE nodes SET task_open = 1 WHERE id = 'dependent';
        INSERT INTO edges(from_id,to_id,kind) VALUES ('dependent','source','depends_on');";
    const UNVERIFIED_MEMBER: &str = "
        INSERT INTO workflow_phases(id,path,stage) VALUES ('phase','/task/source/','building');
        INSERT INTO workflow_phase_members(phase_id,task_id) VALUES ('phase','source');";

    #[test]
    fn supersession_over_task_limit_accepts_completed_targets() {
        for (fixed, dependent) in [(false, false), (true, false), (false, true)] {
            let db = fixture(Overflow::Tasks);
            if fixed {
                resolve(&db, "fix-target", "target", "fixed").unwrap();
            }
            if dependent {
                db.0.execute_batch(COMPLETED_DEPENDENT).unwrap();
            }
            let result = resolve(&db, "resolve-source", "source", "superseded").unwrap();
            assert_eq!(
                resolve(&db, "replay-source", "source", "superseded").unwrap(),
                result
            );
            assert_eq!(source_state(&db), (0, 1));
        }
    }

    #[test]
    fn supersession_over_task_limit_rejects_unsafe_changes() {
        for setup in [
            OPEN_DEPENDENT,
            UNVERIFIED_MEMBER,
            "DELETE FROM task_state WHERE task_id = 'target';
             UPDATE nodes SET task_open = 1 WHERE id = 'target';",
            "INSERT INTO task_resolution_events VALUES
             ('target',1,'obsolete-target','fixture','obsolete',NULL,'Old outcome','[]',1,'fixture',1);
             DELETE FROM task_state WHERE task_id = 'target';",
            "DROP VIEW workflow_task_coverage_active;
             CREATE VIEW workflow_task_coverage_active AS
                 SELECT 'extra-1' AS covered_task_id, id AS covering_task_id
                 FROM nodes WHERE id = 'source' AND task_open = 1;",
        ] {
            let db = fixture(Overflow::Tasks);
            db.0.execute_batch(setup).unwrap();
            assert_rejected(&db, "superseded");
        }
    }

    #[test]
    fn supersession_over_task_limit_accepts_membership_that_cannot_block_integration() {
        for setup in [
            "UPDATE nodes SET accepted_at = NULL WHERE id = 'source';",
            "UPDATE workflow_phases SET stage = 'verified_integration', merge_commit = 'fixture'
             WHERE id = 'phase';",
        ] {
            let db = fixture(Overflow::Tasks);
            db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
            db.0.execute_batch(setup).unwrap();
            resolve(&db, "resolve-source", "source", "superseded").unwrap();
            assert_eq!(source_state(&db), (0, 1));
        }
    }

    #[test]
    fn supersession_over_phase_limit_checks_dependents_and_allows_replay() {
        let db = fixture(Overflow::Phases);
        db.0.execute_batch(OPEN_DEPENDENT).unwrap();
        assert_rejected(&db, "superseded");
        db.0.execute_batch("DELETE FROM edges WHERE from_id = 'dependent'")
            .unwrap();
        let result = resolve(&db, "resolve-source", "source", "superseded").unwrap();
        assert_eq!(
            resolve(&db, "replay-source", "source", "superseded").unwrap(),
            result
        );
        assert_eq!(source_state(&db), (0, 1));
    }

    #[test]
    fn obsolete_resolution_over_task_limit_is_rejected() {
        assert_rejected(&fixture(Overflow::Tasks), "obsolete");
    }
    fn retire(db: &Sqlite, event: &str, id: &str) -> Result<Value, Failure> {
        request(
            db,
            event,
            &format!("/phases/{id}/retire"),
            json!({"reason":" Replaced ", "evidence":[" receipt "]}),
        )
    }

    #[test]
    fn retirement_releases_accepted_members_within_and_above_write_limits() {
        for overflow in [Overflow::None, Overflow::Tasks, Overflow::Phases] {
            let db = fixture(overflow);
            db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
            assert_rejected(&db, "superseded");
            let retired = retire(&db, "retire", "phase").unwrap();
            assert_eq!(
                retired,
                json!({
                    "id":"phase", "path":"/task/source/", "retired":true,
                    "retirement":{"phase_id":"phase", "superseded_by_phase_id":null,
                        "actor":"a".repeat(64), "reason":"Replaced", "evidence":["receipt"],
                        "event_id":"retire", "recorded_at":100_000_000}
                })
            );
            let replay = retire(&db, "retire", "phase").unwrap_err();
            assert_eq!(replay.status, 409);
            assert_eq!(replay.body["error"], "mutation event already consumed");
            assert_eq!(retire(&db, "again", "phase").unwrap_err().status, 409);
            let count: i64 = db.0.query_row(
                "SELECT count(*) FROM workflow_phase_audit WHERE phase_id='phase' AND action='retired'",
                [], |row| row.get(0)).unwrap();
            assert_eq!(count, 1);
            resolve(&db, "resolve-after-retire", "source", "superseded").unwrap();
            assert_eq!(source_state(&db), (0, 1));
        }
    }

    #[test]
    fn retirement_rows_are_immutable_and_cannot_reference_themselves() {
        let db = fixture(Overflow::None);
        db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
        retire(&db, "retire", "phase").unwrap();
        for sql in [
            "UPDATE workflow_phase_retirements SET reason='edited'",
            "DELETE FROM workflow_phase_retirements",
        ] {
            let error = db.0.execute_batch(sql).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("workflow phase retirements are immutable")
            );
        }
        db.0.execute_batch("INSERT INTO workflow_phases(id,path) VALUES ('other','/task/other/');")
            .unwrap();
        let error = db.0.execute_batch(
            "INSERT INTO workflow_phase_retirements VALUES ('other','other','actor','reason','[]','self',1)"
        ).unwrap_err();
        assert!(error.to_string().contains("CHECK constraint failed"));
    }

    #[test]
    fn retirement_checks_live_consumers_and_leases() {
        let db = fixture(Overflow::Tasks);
        db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
        db.0.execute_batch(
            "INSERT INTO workflow_phases(id,path,stage) VALUES ('consumer','/task/consumer/','building');
             INSERT INTO workflow_phase_prerequisites(consumer_id,producer_id) VALUES ('consumer','phase');"
        ).unwrap();
        let failure = retire(&db, "blocked", "phase").unwrap_err();
        assert_eq!(failure.status, 409, "{:?}", failure.body);
        retire(&db, "consumer-retired", "consumer").unwrap();
        db.0.execute_batch(
            "INSERT INTO task_leases(task_id,owner,token,expires_at) VALUES ('source','owner','token',101)"
        ).unwrap();
        assert_eq!(retire(&db, "leased", "phase").unwrap_err().status, 409);
        db.0.execute_batch("UPDATE task_leases SET expires_at=100")
            .unwrap();
        retire(&db, "expired", "phase").unwrap();
    }

    #[test]
    fn retirement_clears_blocked_edges_and_rejects_staged_role_leases() {
        let db = fixture(Overflow::None);
        db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
        db.0.execute_batch(
            "INSERT INTO workflow_phases(id,path,stage)
             VALUES ('producer','/task/producer/','building'),
                    ('live','/task/source/nested/','building');
             INSERT INTO workflow_phase_prerequisites(consumer_id,producer_id)
             VALUES ('phase','producer');
             INSERT INTO nodes(id,path,title,document,version,task_open,accepted_at)
             VALUES ('nested','/task/source/nested/','nested','{}',1,1,1);
             INSERT OR IGNORE INTO workflow_phase_members(phase_id,task_id)
             VALUES ('phase','nested'), ('live','nested');",
        )
        .unwrap();
        // Before retirement, the blocked edge prevents claiming `nested`.
        assert_eq!(
            request(
                &db,
                "claim-blocked",
                "/tasks/nested/claim",
                json!({"lease_seconds": 120})
            )
            .unwrap_err()
            .status,
            409
        );
        // Retire consumer and producer; `workflow_blocked_phase_edges` must drop the edge
        // so `nested` (also in live nested phase) becomes claimable.
        retire(&db, "retire-consumer", "phase").unwrap();
        retire(&db, "retire-producer", "producer").unwrap();
        let claimed = request(
            &db,
            "claim-after",
            "/tasks/nested/claim",
            json!({"lease_seconds": 120}),
        );
        assert!(
            claimed.is_ok(),
            "open member in retired outer phase and live nested phase must be claimable: {:?}",
            claimed.err()
        );
        // Clear ordinary lease so only a staged working-role lease remains.
        db.0.execute_batch("DELETE FROM task_leases;").unwrap();
        // Verify a live staged working-role lease also blocks retirement.
        let triggers: Vec<String> =
            db.0.prepare(
                "SELECT name FROM sqlite_master
                 WHERE type='trigger' AND tbl_name='workflow_working_role_leases'",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for name in triggers {
            db.0.execute_batch(&format!("DROP TRIGGER \"{name}\";"))
                .unwrap();
        }
        db.0.execute_batch(
            "PRAGMA foreign_keys = OFF;
             PRAGMA ignore_check_constraints = ON;
             INSERT INTO workflow_working_role_leases(task_id,role,generation,digest,work_revision,holder,grant_id,event_id,recorded_at,expires_at)
             VALUES ('nested','https://tixology.dev/workflows/reviewed-build#builder',1,'digest',1,'holder','grant','evt-staged',100000000,100000001);
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
        let staged_count: i64 =
            db.0.query_row(
                "SELECT count(*) FROM workflow_schedule_phase_leases
                 WHERE phase_id='live' AND expires_at > 100000000",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(staged_count, 1);
        let blocked = retire(&db, "retire-live-staged", "live").unwrap_err();
        assert_eq!(blocked.status, 409, "{:?}", blocked.body);
        assert_eq!(
            blocked.body["error"],
            "phase has a member with an active lease"
        );
    }

    #[test]
    fn retirement_validates_authority_and_replacement() {
        let db = fixture(Overflow::None);
        db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
        db.0.execute_batch(
            "INSERT INTO workflow_phases(id,path) VALUES ('replacement','/task/replacement/');",
        )
        .unwrap();
        let route = "/phases/phase/retire";
        for (body, status) in [
            (json!({"reason":" ", "evidence":["proof"]}), 400),
            (json!({"reason":"reason", "evidence":[" "]}), 400),
            (json!({"reason":"reason", "evidence":[]}), 400),
            (
                json!({"reason":"x".repeat(4097), "evidence":["proof"]}),
                400,
            ),
            (json!({"reason":"reason", "evidence":vec!["proof";17]}), 400),
            (
                json!({"reason":"reason", "evidence":["x".repeat(4097)]}),
                400,
            ),
            (
                json!({"reason":"reason", "evidence":["proof"],"superseded_by_phase_id":"phase"}),
                400,
            ),
            (
                json!({"reason":"reason", "evidence":["proof"],"superseded_by_phase_id":"missing"}),
                404,
            ),
            (
                json!({"reason":"reason", "evidence":["proof"],"extra":true}),
                400,
            ),
        ] {
            assert_eq!(
                request(&db, "invalid", route, body).unwrap_err().status,
                status
            );
        }
        request(
            &db,
            "reader",
            "/grants",
            json!({
                "id":"phase-reader","parent_id":"root-task","recipient":"b".repeat(64),
                "branch":"/task/source/","actions":["read"],
            }),
        )
        .unwrap();
        let body =
            json!({"reason":"reason", "evidence":["proof"],"superseded_by_phase_id":"replacement"});
        assert_eq!(
            request_as(&db, "b", "POST", "unauthorized", route, body.clone())
                .unwrap_err()
                .status,
            403
        );
        request(
            &db,
            "approver",
            "/grants",
            json!({
                "id":"phase-approver","parent_id":"root-task","recipient":"c".repeat(64),
                "branch":"/task/source/","actions":["read","approve"],
            }),
        )
        .unwrap();
        request(
            &db,
            "designate",
            "/phases/authority",
            json!({"grant":"phase-approver"}),
        )
        .unwrap();
        assert_eq!(
            request_as(&db, "c", "POST", "hidden-replacement", route, body.clone())
                .unwrap_err()
                .status,
            404
        );
        let reply = request(&db, "valid", route, body).unwrap();
        assert_eq!(reply["retirement"]["superseded_by_phase_id"], "replacement");
    }

    #[test]
    fn retirement_checks_detached_review_states() {
        let db = fixture(Overflow::None);
        db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
        db.0.execute_batch(
            "INSERT INTO task_claim_acquisitions(generation,task_id,owner,acquired_at,forced)
             VALUES ('generation','source','owner',1,0);
             INSERT INTO task_detached_review(task_id,path,operation_id,owner,claim_id,generation,revision,evidence,state)
             VALUES ('source','/task/source/','op','owner','claim','generation',1,'[]','awaiting_review');"
        ).unwrap();
        for state in ["awaiting_review", "reviewing", "held", "accepted"] {
            db.0.execute("UPDATE task_detached_review SET state=?1", [state])
                .unwrap();
            assert_eq!(
                retire(&db, "active-review", "phase").unwrap_err().status,
                409
            );
        }
        db.0.execute_batch(
            "INSERT INTO workflow_phases(id,path,stage) VALUES ('other','/task/other/','building');
             INSERT INTO workflow_phase_members(phase_id,task_id) VALUES ('other','source');",
        )
        .unwrap();
        for (state, phase) in [("completed", "phase"), ("requeued", "other")] {
            db.0.execute("UPDATE task_detached_review SET state=?1", [state])
                .unwrap();
            retire(&db, state, phase).unwrap();
        }
    }

    #[test]
    fn retirement_blocks_phase_mutations_and_removes_incident_edges() {
        let db = fixture(Overflow::None);
        db.0.execute_batch(UNVERIFIED_MEMBER).unwrap();
        db.0.execute_batch(
            "INSERT INTO workflow_phases(id,path,stage,merge_commit)
             VALUES ('integrated','/task/integrated/','verified_integration','merge'),
                    ('other','/task/other/','building',NULL);
             INSERT INTO workflow_phase_prerequisites(consumer_id,producer_id)
             VALUES ('integrated','phase'), ('phase','other');",
        )
        .unwrap();
        assert_eq!(
            retire(&db, "verified", "integrated").unwrap_err().status,
            409
        );
        let retired = retire(&db, "retire", "phase").unwrap();
        for (route, body) in [
            ("/phases/phase/accept", json!({"tasks":[]})),
            (
                "/phases/phase/progress",
                json!({"revision":"a".repeat(40),"stage":"building","evidence":"fixture"}),
            ),
            ("/phases/phase/prerequisites", json!({"phase":"other"})),
            ("/phases/other/prerequisites", json!({"phase":"phase"})),
            (
                "/phases/phase/prerequisites/other/override",
                json!({"revision":"a".repeat(40),"reason":"fixture"}),
            ),
            (
                "/phases/other/prerequisites/phase/override",
                json!({"revision":"a".repeat(40),"reason":"fixture"}),
            ),
        ] {
            let failure = request(&db, "mutate", route, body).unwrap_err();
            assert_eq!(failure.status, 409);
            assert_eq!(failure.body["error"], "phase is retired");
        }
        for route in ["/phases/phase", "/phases/phase/status"] {
            let reply = request_as(&db, "a", "GET", "", route, Value::Null).unwrap();
            assert_eq!(reply["retirement"], retired["retirement"]);
        }
        request(
            &db,
            "nested-reader",
            "/grants",
            json!({
                "id":"nested-reader","parent_id":"root-task","recipient":"b".repeat(64),
                "branch":"/task/source/nested/","actions":["read"],
            }),
        )
        .unwrap();
        let partial = request_as(&db, "b", "GET", "", "/phases/phase/status", Value::Null).unwrap();
        assert_eq!(partial["visibility"], "incomplete");
        assert!(partial.get("retired").is_none());
        assert!(partial.get("retirement").is_none());
        let req = Request {
            method: "POST".into(),
            route: "/fixture".into(),
            body: Vec::new(),
            principal: "a".repeat(64),
            operator: "a".repeat(64),
            event_id: "proof".into(),
            now: 100,
            valid_until: 1000,
        };
        let revision = "a".repeat(40);
        let failure = crate::phase_acceptance::record_verified_phase_integration(
            &db,
            &req,
            100_000_000,
            crate::phase_acceptance::VerifiedPhaseIntegration {
                phase_id: "phase",
                revision: &revision,
                merge_commit: &revision,
            },
        )
        .unwrap_err();
        assert_eq!(failure.status, 409);
        assert_eq!(failure.body["error"], "phase is retired");
        resolve(&db, "resolved", "source", "superseded").unwrap();
        let operation = Operation::new(&db, &req, "graph-fixture", 100_000_000);
        let limits = super::super::snapshot::DIAGNOSTIC_LIMITS;
        let snapshot = load(&operation, &[], limits).unwrap().unwrap();
        assert!(snapshot.edges.is_empty());
        assert!(!snapshot.has_endpoint(super::super::Kind::DependsOn, "source"));
        let projection = snapshot.project(&snapshot.edges, req.now, limits).unwrap();
        assert!(
            !projection
                .graph
                .goals
                .iter()
                .any(|goal| goal == "phase/phase/verified")
        );
        assert!(
            !projection
                .graph
                .initial
                .iter()
                .any(|fact| fact == "phase/phase/verified")
        );
    }
}
