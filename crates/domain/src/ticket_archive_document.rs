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

fn project_legacy(db: &dyn Db, original: &str) -> Result<String, Failure> {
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

// Keep an author-provided summary exactly as written. Use at most 160 bytes,
// including the ellipsis, for a generated Unicode-safe excerpt.
fn description_excerpt(description: &str) -> String {
    const MAX: usize = 160;
    let text = description.trim();
    if text.len() <= MAX {
        return text.into();
    }
    let end = text.floor_char_boundary(MAX - '…'.len_utf8());
    format!("{}…", text[..end].trim_end())
}

pub(super) fn project(db: &dyn Db, original: &str) -> Result<(i64, String), Failure> {
    let invalid = || Failure::bad_request("unsupported archive document");
    if original.len() > MAX_DOCUMENT_BYTES {
        return Err(invalid());
    }
    let document: Value = serde_json::from_str(original).map_err(|_| invalid())?;
    if document.get("_archive_payload").is_some() {
        return project_legacy(db, original).map(|hot| (1, hot));
    }
    let description = document["description"]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(invalid)?;
    let schema = &document["ticket_schema_version"];
    if !schema.is_null() && schema.as_u64() != Some(1) {
        return Err(invalid());
    }
    let excerpt = match document.get("summary") {
        Some(Value::String(summary)) if !summary.trim().is_empty() => None,
        None | Some(Value::Null | Value::String(_)) => Some(description_excerpt(description)),
        _ => return Err(invalid()),
    };
    let hot = query(
        db,
        "SELECT CASE WHEN ?2 IS NULL THEN json_remove(?1, '$.description')
                    ELSE json_set(json_remove(?1, '$.description'), '$.summary', ?2)
                END AS document
         WHERE NOT EXISTS (
             SELECT 1 FROM json_tree(?1) WHERE typeof(key) = 'text'
             GROUP BY parent, key HAVING count(*) > 1
         )",
        &[json!(original), json!(excerpt)],
    )?
    .pop()
    .and_then(|row| row["document"].as_str().map(str::to_owned))
    .ok_or_else(invalid)?;
    // Measure the field's own reduction. Whitespace stripped from unrelated
    // JSON should not supply the benefit needed to archive this description.
    if description
        .len()
        .saturating_sub(excerpt.as_ref().map_or(0, String::len))
        < 512
        || original.len().saturating_sub(hot.len()) < 512
    {
        return Err(Failure::bad_request(
            "archive description saves fewer than 512 bytes",
        ));
    }
    Ok((2, hot))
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

fn unavailable() -> Failure {
    Failure::new(503, "ticket archive unavailable")
}

pub(crate) fn require_hot_detail(db: &dyn Db, id: &str) -> Result<(), Failure> {
    if pointer(db, id)?.is_some() {
        return Err(unavailable());
    }
    Ok(())
}

fn archive_detail_id(request: &Request) -> Option<&str> {
    if request.method != "GET" {
        return None;
    }
    let path = request
        .route
        .strip_suffix("?access=foreground")
        .unwrap_or(&request.route);
    path.strip_prefix("/nodes/")
        .filter(|id| !id.is_empty() && !id.contains(['/', '?']))
}

/// Inspect an ordinary detail read under the project's current authority.
/// Do not fetch storage or mutate coverage in this phase.
pub fn archive_detail_pointer(
    db: &dyn Db,
    request: &Request,
    project: &str,
    evidence: Option<&PoolEvidence>,
    credential_expires_at: Option<i64>,
) -> Result<Option<ColdTicketDocument>, Failure> {
    let Some(id) = archive_detail_id(request) else {
        return Ok(None);
    };
    if request.now > request.valid_until
        || credential_expires_at.is_some_and(|expiry| request.now >= expiry)
    {
        return Err(Failure::new(401, "authentication event expired"));
    }
    crate::validate_id(id)?;
    if request.body.len() > crate::project_body_limit(&request.method, &request.route) {
        return Err(Failure::new(413, "request body too large"));
    }
    let Some(reference) = pointer(db, id)? else {
        return Ok(None);
    };
    match read_ticket_document(db, request, project, evidence, id, None)? {
        TicketDocument::Cold(current) if current == reference => Ok(Some(reference)),
        _ => Err(changed()),
    }
}

/// Complete a previously authorized read in a fresh serialized transaction.
/// The host supplies only bytes returned by authenticated object recovery.
#[allow(clippy::too_many_arguments)]
pub fn finish_archive_detail(
    db: &dyn Db,
    request: &Request,
    project: &str,
    evidence: Option<&PoolEvidence>,
    mechanism: &'static str,
    credential_expires_at: Option<i64>,
    expected: &ColdTicketDocument,
    original: Option<&str>,
) -> Result<crate::Reply, Failure> {
    let id = archive_detail_id(request).ok_or_else(changed)?;
    // The second inspection checks expiry and ensures a failed object read
    // cannot be reported in place of a concurrent authorization denial.
    let current = archive_detail_pointer(db, request, project, evidence, credential_expires_at)?;
    if current.as_ref() != Some(expected) {
        // Even when the pointer disappeared, recheck node authority before
        // reporting the changed state.
        read_ticket_document(db, request, project, evidence, id, None)?;
        return Err(changed());
    }
    let original = original.ok_or_else(unavailable)?;
    let TicketDocument::Original(verified) = read_ticket_document(
        db,
        request,
        project,
        evidence,
        id,
        Some((expected, original)),
    )?
    else {
        return Err(changed());
    };
    let mut operation = Operation::new(db, request, project, request.now.saturating_mul(1_000_000));
    operation.evidence = evidence;
    operation.mechanism = Some(mechanism);
    operation.credential_expires_at = credential_expires_at;
    let mut node = operation.load_node(id)?;
    node.document = verified;
    let body = operation.visible_task_node(&node)?;
    if tixology::is_foreground_node_detail(&request.method, &request.route)
        && matches!(mechanism, "nostr" | "jwt_dpop" | "oidc_dpop")
    {
        operation.record_archive_access(id, &node.path)?;
    }
    Ok(crate::Reply { status: 200, body })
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
    {
        return Err(changed());
    }
    let metadata = query(
        db,
        "SELECT projection_version, projection_digest FROM ticket_archive_documents
         WHERE task_id = ?1",
        &[json!(cold.task_id)],
    )?
    .pop()
    .ok_or_else(changed)?;
    let hot = hot_text(row)?;
    match metadata["projection_version"].as_i64() {
        Some(1)
            if metadata["projection_digest"].is_null() && project_legacy(db, original)? == hot => {}
        Some(2) if metadata["projection_digest"] == ticket_document_digest(hot) => {}
        _ => return Err(changed()),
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
    let (version, projection) = project(db, original)?;
    let mut bindings = vec![
        json!(cold.task_id),
        json!(cold.node_version),
        json!(cold.completed_at),
        json!(cold.object_key),
        json!(cold.key_version),
        json!(cold.original_digest),
        json!(original),
        json!(projection),
    ];
    let statement = if version == 2 {
        bindings.push(json!(ticket_document_digest(&projection)));
        "INSERT INTO ticket_archive_description_swap VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
    } else {
        "INSERT INTO ticket_archive_swap VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
    };
    query(db, statement, &bindings)?;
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
    check(description_search_hit(db, TASK)?)?;
    let mut stale = cold.clone();
    stale.node_version -= 1;
    check(compact_ticket_document(db, &stale).is_err())?;
    compact_ticket_document(db, cold)?;
    let compacted = source(db, TASK)?;
    let projection = hot_text(&compacted)?;
    let hot_bytes = projection.len();
    check(hot_bytes < original.len() / 4 && !projection.contains("coldtailmarker"))?;
    check(observable(db, TASK)? == before)?;
    check(!description_search_hit(db, TASK)?)?;
    crate::archive_consumers::qualify_exact_consumers(db, &request)?;
    check(
        read_ticket_document(db, &request, "fixture", None, TASK, None)?
            == TicketDocument::Cold(cold.clone()),
    )?;
    let mut request = request;
    request.method = "GET".into();
    request.route = format!("/nodes/{TASK}?access=foreground");
    request.body.clear();
    check(
        crate::dispatch(db, &request)
            .err()
            .is_some_and(|error| error.status == 503),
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
        "description": format!("Archive witness searchable. {} coldtailmarker", "Detailed Unicode evidence café. ".repeat(192)),
        "aliases":["witness"], "error_signature":"projection failure",
        "execution_requirements":{"os":"macos"}, "ticket_schema_version":1
    })
    .to_string()
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
fn observable(db: &dyn Db, id: &str) -> Result<Vec<Vec<Value>>, Failure> {
    [
            "SELECT id,path,title,version,task_open,document -> 'execution_requirements' AS requirements FROM nodes WHERE id = ?1",
            "SELECT d.id,d.path,d.title,d.aliases,d.scope FROM knowledge_search_fts
             JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
             WHERE d.id = ?1 AND knowledge_search_fts MATCH 'searchable'",
            "SELECT kind,value,path,task_open FROM ticket_duplicate_signals WHERE ticket_id = ?1 ORDER BY kind,value",
            "SELECT from_id,to_id,kind FROM edges WHERE from_id = ?1",
            "SELECT id,recipient,actions,revoked_at FROM grants WHERE ?1 IS NOT NULL ORDER BY id",
            "SELECT revision FROM agent_context_revision WHERE ?1 IS NOT NULL",
        ].iter().map(|sql| query(db, sql, &[json!(id)])).collect()
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
fn description_search_hit(db: &dyn Db, id: &str) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT d.id FROM knowledge_search_fts
         JOIN knowledge_search_documents d ON d.key = knowledge_search_fts.rowid
         WHERE d.id = ?1 AND knowledge_search_fts MATCH 'coldtailmarker'",
        &[json!(id)],
    )?
    .is_empty())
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
    check(description_search_hit(db, id)?)?;
    Ok(fixture.report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;
    use rusqlite::Connection;

    #[test]
    fn projects_real_description_without_losing_authored_summary() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        let original = json!({
            "summary":"authored summary",
            "description":"description café ".repeat(90),
            "other":{"a":1},
        })
        .to_string();
        let hot: Value = serde_json::from_str(&project(&db, &original).unwrap().1).unwrap();
        assert_eq!(hot, json!({"summary":"authored summary","other":{"a":1}}));
    }

    #[test]
    fn generated_excerpt_is_bounded_and_malformed_descriptions_are_rejected() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        let description = " λ🧪".repeat(300);
        let original = json!({"description":description}).to_string();
        let (version, projected) = project(&db, &original).unwrap();
        assert_eq!(version, 2);
        let hot: Value = serde_json::from_str(&projected).unwrap();
        let excerpt = hot["summary"].as_str().unwrap();
        assert!(excerpt.len() <= 160);
        assert!(excerpt.ends_with('…'));
        assert!(
            description
                .trim()
                .starts_with(excerpt.trim_end_matches('…'))
        );
        for summary in [Value::Null, json!("   ")] {
            let original = json!({"description":description, "summary":summary}).to_string();
            let (_, projected) = project(&db, &original).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&projected).unwrap()["summary"],
                hot["summary"]
            );
        }
        for size in [511, 512] {
            let original =
                json!({"description":"x".repeat(size), "summary":"Authored"}).to_string();
            assert_eq!(project(&db, &original).is_ok(), size == 512);
        }
        for bad in [
            "{\"description\":\"brief\"}".into(),
            json!({"description":description,"summary": {"unexpected":true}}).to_string(),
            json!({"description":description,"ticket_schema_version":2}).to_string(),
            format!(
                r#"{{"description":{},"description":"{}"}}"#,
                json!(description),
                description
            ),
            format!(
                r#"{{"description":{},"metadata":{{"x":1,"x":2}}}}"#,
                json!(description)
            ),
        ] {
            assert!(project(&db, &bad).is_err(), "bad input accepted");
        }
    }

    #[test]
    fn restores_existing_legacy_pointer_after_migration() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in &crate::MIGRATIONS[..139] {
            db.0.execute_batch(migration).unwrap();
        }
        let original = r#"{ "summary":"Legacy", "_archive_payload":"legacy payload" }"#;
        let cold = ColdTicketDocument {
            task_id: "legacy".into(),
            node_version: 1,
            completed_at: 100,
            object_key: format!("v1/{}", "c".repeat(64)),
            key_version: 1,
            original_digest: ticket_document_digest(original),
        };
        let hot = project_legacy(&db, original).unwrap();
        db.0.execute(
            "INSERT INTO nodes(id,path,title,document,version,task_open)
                      VALUES ('legacy','/task/legacy/','Legacy',?1,1,0)",
            [original],
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO task_state(task_id,completed_at) VALUES ('legacy',100)",
            [],
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO ticket_archive_swap VALUES ('legacy',1,100,?1,1,?2,?3,?4)",
            [&cold.object_key, &cold.original_digest, original, &hot],
        )
        .unwrap();
        db.0.execute_batch(crate::MIGRATIONS[139]).unwrap();
        assert_eq!(pointer(&db, "legacy").unwrap(), Some(cold.clone()));
        restore_ticket_document(&db, &cold, original).unwrap();
        assert_eq!(source(&db, "legacy").unwrap()["document"], original);
    }

    #[test]
    fn hydrated_detail_rechecks_expiry_and_revocation_before_coverage() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in crate::MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        let original = projection_fixture_document();
        let cold = ColdTicketDocument {
            task_id: "projection-example".into(),
            node_version: 3,
            completed_at: 200,
            object_key: format!("v1/{}", "9".repeat(64)),
            key_version: 1,
            original_digest: ticket_document_digest(&original),
        };
        let fixture = qualify_projection(&db, &original, &cold).unwrap();
        let req = fixture.request;
        let restore = Request {
            method: "POST".into(),
            route: "/archive/restore/projection-example".into(),
            body: json!({"operation_id":"restore-1","node_version":3,"original_digest":cold.original_digest}).to_string().into_bytes(),
            principal: req.principal.clone(), event_id: "2".repeat(64),
            now: req.now, valid_until: req.valid_until, operator: req.operator.clone(),
        };
        assert_eq!(crate::dispatch(&db, &restore).err().unwrap().status, 503);
        db.0.execute_batch(
            "INSERT INTO ticket_archive_policy(singleton,generation,settings,configured_by,configured_grants,paused)
             VALUES (1,1,'{\"scope\":\"/task/\"}','fixture','[]',1)",
        ).unwrap();
        let coverage = || query(&db, "SELECT task_id FROM ticket_archive_access", &[]).unwrap();
        assert_eq!(
            archive_detail_pointer(&db, &req, "fixture", None, None).unwrap(),
            Some(cold.clone())
        );
        let finish = |mechanism, expires, recovered| {
            finish_archive_detail(
                &db, &req, "fixture", None, mechanism, expires, &cold, recovered,
            )
        };
        assert_eq!(
            finish("nostr", Some(req.now), Some(&original))
                .err()
                .unwrap()
                .status,
            401
        );
        assert_eq!(finish("nostr", None, None).err().unwrap().status, 503);
        assert!(finish("nostr", None, Some("{}")).is_err());
        let bearer = finish("jwt_bearer", None, Some(&original)).unwrap().body;
        assert_eq!(
            bearer["document"],
            serde_json::from_str::<Value>(&original).unwrap()
        );
        assert!(coverage().is_empty());
        db.0.execute("INSERT INTO revoked_keys VALUES(?1,300)", [&req.principal])
            .unwrap();
        assert_eq!(finish("nostr", None, None).err().unwrap().status, 403);
        assert!(coverage().is_empty());
        db.0.execute_batch("DELETE FROM revoked_keys;").unwrap();
        assert_eq!(finish("nostr", None, Some(&original)).unwrap().body, bearer);
        assert_eq!(coverage().len(), 1);
    }

    #[test]
    fn signed_restore_rolls_back_and_replays_exact_receipt() {
        use crate::ticket_archive_restore::{finish_restore, prepare_restore};
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in crate::MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        let original = projection_fixture_document();
        let cold = ColdTicketDocument {
            task_id: "projection-example".into(),
            node_version: 3,
            completed_at: 200,
            object_key: format!("v1/{}", "9".repeat(64)),
            key_version: 1,
            original_digest: ticket_document_digest(&original),
        };
        let fixture = qualify_projection(&db, &original, &cold).unwrap();
        db.0.execute_batch(
            "INSERT INTO ticket_archive_policy(singleton,generation,settings,configured_by,
                                                configured_grants,paused)
             VALUES (1,1,'{}','fixture','[]',0);
             INSERT INTO ticket_archive_compaction(singleton,revision,preview_generation,
                  settings,configured_by,configured_grants,approved_by,approved_grants,
                  approved_at,approved_until,paused,batch_until,pending)
             VALUES (1,1,1,'{}','fixture','[]','reviewer','[]',100,500,0,500,'[1]');
             INSERT INTO ticket_archive_compaction_usage VALUES (1,0,1,1024);",
        )
        .unwrap();
        let mut request = fixture.request;
        request.method = "POST".into();
        request.route = "/archive/restore/projection-example".into();
        request.event_id = "8".repeat(64);
        request.body = json!({"operation_id":"restore-1","node_version":3,"original_digest":cold.original_digest}).to_string().into_bytes();
        let finish = |request: &Request, bytes| {
            finish_restore(&db, request, "fixture", None, None, &cold, bytes)
        };
        assert!(prepare_restore(&db, &request, "fixture", None, None).is_ok());
        assert_eq!(crate::dispatch(&db, &request).err().unwrap().status, 503);
        db.0.execute(
            "INSERT INTO revoked_keys VALUES(?1,300)",
            [&request.principal],
        )
        .unwrap();
        assert_eq!(finish(&request, None).err().unwrap().status, 403);
        db.0.execute_batch("DELETE FROM revoked_keys;").unwrap();
        assert_eq!(finish(&request, None).err().unwrap().status, 503);
        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        assert!(finish(&request, Some("{}")).is_err());
        db.0.execute_batch("ROLLBACK;").unwrap();
        assert_eq!(pointer(&db, &cold.task_id).unwrap(), Some(cold.clone()));
        db.0.execute_batch(
            "CREATE TRIGGER fail_receipt BEFORE INSERT ON ticket_archive_restore_receipts
             BEGIN SELECT RAISE(ABORT, 'interrupted receipt'); END;
             BEGIN IMMEDIATE;",
        )
        .unwrap();
        assert!(finish(&request, Some(&original)).is_err());
        db.0.execute_batch("ROLLBACK; DROP TRIGGER fail_receipt; BEGIN IMMEDIATE;")
            .unwrap();
        assert_eq!(pointer(&db, &cold.task_id).unwrap(), Some(cold.clone()));
        let fences = || {
            db.0.query_row(
                "SELECT p.generation,p.paused,c.paused,c.pending,c.batch_until,
                    c.approved_by,u.items,u.bytes
             FROM ticket_archive_policy p,ticket_archive_compaction c,
                  ticket_archive_compaction_usage u",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .unwrap()
        };
        assert_eq!(
            fences(),
            (1, 0, 0, "[1]".into(), 500, Some("reviewer".into()), 1, 1024)
        );
        let receipt = finish(&request, Some(&original)).unwrap().body;
        db.0.execute_batch("COMMIT;").unwrap();
        assert_eq!(fences(), (2, 1, 1, "[]".into(), 0, None, 1, 1024));
        assert!(receipt.get("document").is_none());
        assert_eq!(pointer(&db, &cold.task_id).unwrap(), None);
        assert_eq!(source(&db, &cold.task_id).unwrap()["document"], original);
        assert_eq!(crate::dispatch(&db, &request).unwrap().body, receipt);
        request.event_id = "7".repeat(64);
        request.now += 1;
        assert_eq!(finish(&request, None).unwrap().body, receipt);
        request.body =
            json!({"operation_id":"other","node_version":3,"original_digest":cold.original_digest})
                .to_string()
                .into_bytes();
        assert_eq!(finish(&request, Some(&original)).err().unwrap().status, 409);
        db.0.execute(
            "UPDATE nodes SET document='{}',version=version+1,task_open=1 WHERE id=?1",
            [&cold.task_id],
        )
        .unwrap();
        assert_eq!(source(&db, &cold.task_id).unwrap()["document"], "{}");
    }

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
                json!(project(&db, &original).unwrap().1),
            ],
        );
        assert!(stale_swap.is_err());
        assert_eq!(source(&db, id).unwrap()["document"], original);
        assert_eq!(pointer(&db, id).unwrap(), None);
        let before_swap = db.0.total_changes();
        compact_ticket_document(&db, &cold).unwrap();
        let swap_changes = db.0.total_changes() - before_swap;
        db.0.execute_batch(
            "SAVEPOINT corrupt_projection;
             INSERT INTO ticket_archive_restoring VALUES ('projection-example');
             UPDATE nodes SET document = json_set(document, '$.summary', 'tampered')
               WHERE id = 'projection-example';
             DELETE FROM ticket_archive_restoring;",
        )
        .unwrap();
        assert!(restore_ticket_document(&db, &cold, &original).is_err());
        db.0.execute_batch("ROLLBACK TO corrupt_projection; RELEASE corrupt_projection;")
            .unwrap();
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
