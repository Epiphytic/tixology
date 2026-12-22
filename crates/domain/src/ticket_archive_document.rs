use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Db, Failure, Operation, PoolEvidence, Request, authority::READ, forest::not_found};

const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ColdTicketDocument {
    pub task_id: String,
    pub node_version: i64,
    pub completed_at: i64,
    pub object_key: String,
    pub key_version: u32,
    pub original_digest: String,
}

#[derive(Debug, Eq, PartialEq)]
pub enum TicketDocument {
    Original(String),
    Cold(ColdTicketDocument),
}

fn query(db: &dyn Db, sql: &str, values: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, values).map_err(|_| Failure::internal())
}

fn changed() -> Failure {
    Failure::new(409, "archive document state changed")
}

pub fn ticket_document_digest(document: &str) -> String {
    crate::workflow_registry::hex_digest(&Sha256::digest(document.as_bytes()).into())
}

fn project(db: &dyn Db, original: &str) -> Result<String, Failure> {
    if original.len() > MAX_DOCUMENT_BYTES || serde_json::from_str::<Value>(original).is_err() {
        return Err(Failure::bad_request("unsupported archive document"));
    }
    query(
        db,
        "SELECT json_remove(?1, '$._archive_payload') AS document
         WHERE json_type(?1) = 'object'
            AND json_type(?1, '$._archive_payload') = 'text'
            AND length(CAST(json_extract(?1, '$._archive_payload') AS BLOB)) > 0
            AND (SELECT count(*) = count(DISTINCT key) FROM json_each(?1))",
        &[json!(original)],
    )?
    .pop()
    .and_then(|row| row["document"].as_str().map(str::to_owned))
    .ok_or_else(|| Failure::bad_request("unsupported archive document"))
}

fn source(db: &dyn Db, id: &str) -> Result<Value, Failure> {
    query(
        db,
        "SELECT n.id, n.path, n.version, n.document, n.task_open, s.completed_at
         FROM nodes n LEFT JOIN task_state s ON s.task_id = n.id WHERE n.id = ?1",
        &[json!(id)],
    )?
    .pop()
    .ok_or_else(not_found)
}

fn pointer(db: &dyn Db, id: &str) -> Result<Option<ColdTicketDocument>, Failure> {
    query(
        db,
        "SELECT task_id, node_version, completed_at, object_key, key_version, original_digest
         FROM ticket_archive_documents WHERE task_id = ?1",
        &[json!(id)],
    )?
    .pop()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .transpose()
}

fn current(row: &Value, cold: &ColdTicketDocument) -> bool {
    row["path"]
        .as_str()
        .is_some_and(|path| path.starts_with("/task/"))
        && row["task_open"] == 0
        && row["version"] == cold.node_version
        && cold.completed_at > 0
        && row["completed_at"] == cold.completed_at
}

fn hot_text(row: &Value) -> Result<&str, Failure> {
    row["document"].as_str().ok_or_else(Failure::internal)
}

fn checked_original(
    db: &dyn Db,
    row: &Value,
    cold: &ColdTicketDocument,
    original: &str,
) -> Result<(), Failure> {
    if !current(row, cold)
        || original.len() > MAX_DOCUMENT_BYTES
        || ticket_document_digest(original) != cold.original_digest
        || project(db, original)? != hot_text(row)?
    {
        return Err(changed());
    }
    Ok(())
}

/// The host supplies an authenticated request and current authority evidence.
/// Call again with the same reference after authenticated object retrieval
/// using a fresh request context. A changed reference or permission fails closed.
pub fn read_ticket_document(
    db: &dyn Db,
    request: &Request,
    project_id: &str,
    evidence: Option<&PoolEvidence>,
    id: &str,
    recovered: Option<(&ColdTicketDocument, &str)>,
) -> Result<TicketDocument, Failure> {
    let mut operation = Operation::new(
        db,
        request,
        project_id,
        request.now.saturating_mul(1_000_000),
    );
    operation.evidence = evidence;
    if request.now > request.valid_until
        || request.principal.starts_with("pool:")
        || operation.key_revoked(&request.principal)?
    {
        return Err(Failure::forbidden());
    }
    let row = source(db, id)?;
    let path = row["path"].as_str().ok_or_else(Failure::internal)?;
    if !operation.permitted(crate::forest::tree(path), path, READ)? {
        return Err(not_found());
    }
    match (pointer(db, id)?, recovered) {
        (None, None) => Ok(TicketDocument::Original(hot_text(&row)?.into())),
        (Some(cold), None) if current(&row, &cold) => Ok(TicketDocument::Cold(cold)),
        (Some(cold), Some((expected, original))) if current(&row, &cold) && &cold == expected => {
            checked_original(db, &row, &cold, original)?;
            Ok(TicketDocument::Original(original.into()))
        }
        _ => Err(changed()),
    }
}

/// Requires a serialized caller-owned SQLite transaction and an authenticated
/// R2 readback. The caller also revalidates the policy, retention, and access
/// before invoking this storage primitive. The runtime scheduler does not yet
/// invoke it.
pub(crate) fn compact_ticket_document(
    db: &dyn Db,
    cold: &ColdTicketDocument,
) -> Result<(), Failure> {
    let row = source(db, &cold.task_id)?;
    let original = hot_text(&row)?;
    if !current(&row, cold)
        || original.len() > MAX_DOCUMENT_BYTES
        || ticket_document_digest(original) != cold.original_digest
        || pointer(db, &cold.task_id)?.is_some()
    {
        return Err(changed());
    }
    // Claimed tickets can still contain the entire document in immutable
    // work revision history. Preserve replay and skip these candidates.
    if !query(
        db,
        "SELECT 1 AS retained FROM task_work_revisions WHERE task_id = ?1 LIMIT 1",
        &[json!(cold.task_id)],
    )?
    .is_empty()
    {
        return Err(changed());
    }
    let projection = project(db, original)?;
    query(
        db,
        "INSERT INTO ticket_archive_swap
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        &[
            json!(cold.task_id),
            json!(cold.node_version),
            json!(cold.completed_at),
            json!(cold.object_key),
            json!(cold.key_version),
            json!(cold.original_digest),
            json!(original),
            json!(projection),
        ],
    )?;
    Ok(())
}

/// Requires a serialized caller-owned SQLite transaction and authenticated
/// recovery bytes. The caller performs operator authorization.
pub fn restore_ticket_document(
    db: &dyn Db,
    cold: &ColdTicketDocument,
    original: &str,
) -> Result<(), Failure> {
    let row = source(db, &cold.task_id)?;
    match pointer(db, &cold.task_id)? {
        Some(reference) if reference == *cold => {}
        None if current(&row, cold)
            && original.len() <= MAX_DOCUMENT_BYTES
            && hot_text(&row)? == original
            && ticket_document_digest(original) == cold.original_digest =>
        {
            return Ok(());
        }
        _ => return Err(changed()),
    }
    checked_original(db, &row, cold, original)?;
    query(
        db,
        "INSERT INTO ticket_archive_restore
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        &[
            json!(cold.task_id),
            json!(cold.node_version),
            json!(cold.completed_at),
            json!(cold.object_key),
            json!(cold.key_version),
            json!(cold.original_digest),
            json!(original),
            json!(hot_text(&row)?),
        ],
    )?;
    Ok(())
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
pub fn qualify_projection(
    db: &dyn Db,
    original: &str,
    cold: &ColdTicketDocument,
) -> Result<ProjectionFixture, Failure> {
    const TASK: &str = "projection-example";
    const OPERATOR: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let request = Request {
        method: "POST".into(),
        route: "/bootstrap".into(),
        body: json!({"recipient":OPERATOR}).to_string().into_bytes(),
        principal: OPERATOR.into(),
        event_id: "1".repeat(64),
        now: 300,
        valid_until: 330,
        operator: OPERATOR.into(),
    };
    if query(db, "SELECT id FROM grants WHERE id = 'root-task'", &[])?.is_empty() {
        crate::dispatch(db, &request)?;
    }
    query(
        db,
        "INSERT INTO nodes(id,path,title,document,version,task_open)
        VALUES (?1,'/task/projection-example/','Archive fixture',?2,3,0),
               ('projection-reference','/spec/projection-reference/','Reference','null',1,1)",
        &[json!(TASK), json!(original)],
    )?;
    query(
        db,
        "INSERT INTO task_state(task_id,completed_at) VALUES (?1,200)",
        &[json!(TASK)],
    )?;
    query(
        db,
        "INSERT INTO edges(from_id,to_id,kind) VALUES (?1,'projection-reference','references')",
        &[json!(TASK)],
    )?;

    let before = observable(db, TASK)?;
    check(before.iter().all(|rows| !rows.is_empty()))?;
    let mut stale = cold.clone();
    stale.node_version -= 1;
    check(compact_ticket_document(db, &stale).is_err())?;
    compact_ticket_document(db, cold)?;
    let compacted = source(db, TASK)?;
    let projection = hot_text(&compacted)?;
    let hot_bytes = projection.len();
    check(hot_bytes < original.len() / 4 && !projection.contains("cold-opaque-"))?;
    check(observable(db, TASK)? == before)?;
    check(
        read_ticket_document(db, &request, "fixture", None, TASK, None)?
            == TicketDocument::Cold(cold.clone()),
    )?;
    Ok(ProjectionFixture {
        request,
        before,
        report: json!({"original_bytes":original.len(), "hot_bytes":hot_bytes}),
    })
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
pub struct ProjectionFixture {
    request: Request,
    before: Vec<Vec<Value>>,
    pub report: Value,
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
pub fn projection_fixture_document() -> String {
    json!({
        "summary":"Archive witness searchable", "description":"Search prose",
        "aliases":["witness"], "error_signature":"projection failure",
        "execution_requirements":{"os":"macos"}, "_archive_payload":"cold-opaque-".repeat(512)
    })
    .to_string()
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
fn observable(db: &dyn Db, id: &str) -> Result<Vec<Vec<Value>>, Failure> {
    [
            "SELECT id,path,title,version,task_open,document -> 'execution_requirements' AS requirements FROM nodes WHERE id = ?1",
            "SELECT d.id,d.path,d.title,d.body,d.aliases,d.scope FROM knowledge_search_fts
             JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
             WHERE d.id = ?1 AND knowledge_search_fts MATCH 'witness'",
            "SELECT kind,value,path,task_open FROM ticket_duplicate_signals WHERE ticket_id = ?1 ORDER BY kind,value",
            "SELECT from_id,to_id,kind FROM edges WHERE from_id = ?1",
            "SELECT id,recipient,actions,revoked_at FROM grants WHERE ?1 IS NOT NULL ORDER BY id",
            "SELECT revision FROM agent_context_revision WHERE ?1 IS NOT NULL",
        ].iter().map(|sql| query(db, sql, &[json!(id)])).collect()
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
fn check(test: bool) -> Result<(), Failure> {
    if test {
        Ok(())
    } else {
        Err(Failure::internal())
    }
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
pub fn qualify_recovery(
    db: &dyn Db,
    fixture: ProjectionFixture,
    cold: &ColdTicketDocument,
    original: &str,
) -> Result<Value, Failure> {
    let id = &cold.task_id;
    let read =
        |req: &Request, recovered| read_ticket_document(db, req, "fixture", None, id, recovered);
    check(read(&fixture.request, None)? == TicketDocument::Cold(cold.clone()))?;
    check(read(&fixture.request, Some((cold, "{}"))).is_err())?;
    check(
        read(&fixture.request, Some((cold, original)))?
            == TicketDocument::Original(original.into()),
    )?;
    let mut outsider = fixture.request;
    outsider.principal = "f".repeat(64);
    check(read(&outsider, Some((cold, original))).is_err())?;
    check(
        query(
            db,
            "UPDATE nodes SET task_open = 1 WHERE id = ?1",
            &[json!(id)],
        )
        .is_err(),
    )?;
    check(restore_ticket_document(db, cold, "{}").is_err())?;
    restore_ticket_document(db, cold, original)?;
    restore_ticket_document(db, cold, original)?;
    check(hot_text(&source(db, id)?)? == original)?;
    check(pointer(db, id)?.is_none() && observable(db, id)? == fixture.before)?;
    Ok(fixture.report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;
    use rusqlite::Connection;

    #[test]
    fn projection_round_trip_uses_real_migrations_and_rolls_back() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for migration in crate::MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        let id = "projection-example";
        let original = projection_fixture_document();
        let cold = ColdTicketDocument {
            task_id: id.into(),
            node_version: 3,
            completed_at: 200,
            key_version: 1,
            object_key: format!("v1/{}", "a".repeat(64)),
            original_digest: ticket_document_digest(&original),
        };
        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let fixture = qualify_projection(&db, &original, &cold).unwrap();
        let report = fixture.report.clone();
        eprintln!("{report}");
        db.0.execute_batch("ROLLBACK;").unwrap();
        assert!(source(&db, id).is_err());
        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let fixture = qualify_projection(&db, &original, &cold).unwrap();
        db.0.execute_batch("COMMIT; BEGIN IMMEDIATE;").unwrap();
        assert_eq!(
            qualify_recovery(&db, fixture, &cold, &original).unwrap(),
            report
        );
        db.0.execute_batch("COMMIT;").unwrap();

        db.0.execute_batch(
            "CREATE TRIGGER fail_fixture BEFORE INSERT ON ticket_archive_documents
             BEGIN SELECT RAISE(ABORT, 'interrupted archive'); END;",
        )
        .unwrap();
        assert!(compact_ticket_document(&db, &cold).is_err());
        db.0.execute_batch("DROP TRIGGER fail_fixture;").unwrap();
        assert_eq!(source(&db, id).unwrap()["document"], original);
        assert_eq!(pointer(&db, id).unwrap(), None);

        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let stale_swap = query(
            &db,
            "INSERT INTO ticket_archive_swap VALUES (?1, 2, 200, ?2, 1, ?3, ?4, ?5)",
            &[
                json!(id),
                json!(cold.object_key),
                json!(cold.original_digest),
                json!(original),
                json!(project(&db, &original).unwrap()),
            ],
        );
        assert!(stale_swap.is_err());
        assert_eq!(source(&db, id).unwrap()["document"], original);
        assert_eq!(pointer(&db, id).unwrap(), None);
        let before_swap = db.0.total_changes();
        compact_ticket_document(&db, &cold).unwrap();
        let swap_changes = db.0.total_changes() - before_swap;
        assert!(
            db.0.execute("DELETE FROM nodes WHERE id = ?1", [id])
                .is_err()
        );
        let wrong_projection = query(
            &db,
            "INSERT INTO ticket_archive_restore VALUES (?1, 3, 200, ?2, 1, ?3, ?4, '{}')",
            &[
                json!(id),
                json!(cold.object_key),
                json!(cold.original_digest),
                json!(original),
            ],
        );
        assert!(wrong_projection.is_err());
        assert_eq!(pointer(&db, id).unwrap(), Some(cold.clone()));
        assert!(
            query(&db, "SELECT task_id FROM ticket_archive_restoring", &[])
                .unwrap()
                .is_empty()
        );
        assert!(db.0.execute("INSERT OR REPLACE INTO ticket_archive_documents SELECT * FROM ticket_archive_documents", []).is_err());
        assert!(
            db.0.execute("DELETE FROM ticket_archive_documents", [])
                .is_err()
        );
        assert!(
            db.0.execute("UPDATE ticket_archive_documents SET key_version = 2", [])
                .is_err()
        );
        db.0.execute_batch("CREATE TRIGGER fail_restore BEFORE UPDATE OF generation ON ticket_archive_policy BEGIN SELECT RAISE(ABORT, 'failed restore'); END; INSERT INTO ticket_archive_policy (singleton,generation,settings,configured_by,configured_grants,paused) VALUES (1,1,'{}','fixture','[]',1);").unwrap();
        assert!(restore_ticket_document(&db, &cold, &original).is_err());
        assert_eq!(pointer(&db, id).unwrap(), Some(cold.clone()));
        assert_ne!(source(&db, id).unwrap()["document"], original);
        db.0.execute_batch("DROP TRIGGER fail_restore;").unwrap();
        let before_restore = db.0.total_changes();
        restore_ticket_document(&db, &cold, &original).unwrap();
        let restore_changes = db.0.total_changes() - before_restore;
        db.0.execute_batch("COMMIT;").unwrap();
        assert!(swap_changes > 2 && restore_changes > 2);
        eprintln!(
            "native SQLite swap_row_changes={swap_changes} restore_row_changes={restore_changes}"
        );

        db.0.execute(
            "INSERT INTO task_work_revisions(task_id,revision,author,recorded_at,content)
             VALUES (?1,3,'fixture',200,?2)",
            [id, &original],
        )
        .unwrap();
        assert!(compact_ticket_document(&db, &cold).is_err());
        assert_eq!(source(&db, id).unwrap()["document"], original);
    }
}
