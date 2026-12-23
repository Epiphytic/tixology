//! Assignment-bound evidence over the existing verified archive stores.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation, Reply,
    authority::{READ, WRITE},
    validate_id, workspace_artifacts as artifacts,
};

const DAY: i64 = 86_400;
const MAX_EXTENSION: i64 = 365 * DAY;

const EFFECTIVE_DEADLINE: &str = "max(e.retain_until,coalesce((
    SELECT max(p.expires_at) FROM build_evidence_pins p WHERE p.evidence_id=e.id AND p.revoked=0
),0))";

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Upload,
    CiLog,
    Manifest,
    Provenance,
}

impl Kind {
    fn minimum_retention(self) -> i64 {
        match self {
            Self::Upload => 2 * DAY,
            Self::CiLog => 7 * DAY,
            Self::Manifest => 30 * DAY,
            Self::Provenance => 90 * DAY,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    predicate: String,
    proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    kind: Kind,
    project: String,
    run_id: String,
    attempt: i64,
    revision: i64,
    head: String,
    tree: String,
    artifact_iri: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reader {
    principal: String,
    expires_at: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    artifact_iri: String,
    sha256: String,
    expires_at: i64,
}

fn hidden() -> Failure {
    Failure::new(404, "build evidence not found")
}

fn mismatch() -> Failure {
    Failure::new(409, "build evidence conflicts with immutable scope")
}

fn hex_value(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9' | b'a'..=b'f'))
}

fn binding(op: &Operation<'_>, run: &str) -> Result<Value, Failure> {
    if !hex_value(run) {
        return Err(hidden());
    }
    op.query(
        "SELECT a.document,a.generation,a.expires_at,a.archive_retention_seconds,
                r.attempt,q.task_id,q.document AS request_document,c.archive_sha256,
                c.verified_outcome,s.size AS log_size
         FROM ticket_ci_assignments a JOIN ticket_ci_runs r USING(run_id)
         JOIN ticket_ci_requests q USING(request_id)
         LEFT JOIN ticket_ci_receipts c USING(run_id)
         LEFT JOIN build_evidence_log_sizes s USING(run_id)
         WHERE r.run_id=?1",
        &[json!(run)],
    )?
    .pop()
    .ok_or_else(hidden)
}

fn assignment(row: &Value) -> Result<Value, Failure> {
    serde_json::from_str(row["document"].as_str().ok_or_else(Failure::internal)?)
        .map_err(|_| Failure::internal())
}

fn active(op: &Operation<'_>, run: &str, row: &Value) -> Result<(), Failure> {
    let request = crate::Request {
        method: op.req.method.clone(),
        route: op.req.route.clone(),
        body: Vec::new(),
        principal: op.req.principal.clone(),
        event_id: op.req.event_id.clone(),
        valid_until: op.req.valid_until,
        now: op.req.now,
        operator: op.req.operator.clone(),
    };
    crate::ticket_ci_receipt::prepare_log_upload(
        op.db,
        &request,
        op.project,
        op.now_micros,
        op.credential_expires_at,
        run,
        row["generation"]
            .as_u64()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(Failure::internal)?,
    )
    .map(|_| ())
}

fn evidence(op: &Operation<'_>, id: &str) -> Result<Option<Value>, Failure> {
    Ok(op
        .query(
            &format!(
                "SELECT e.*,{EFFECTIVE_DEADLINE} AS deadline FROM build_evidence e WHERE e.id=?1"
            ),
            &[json!(id)],
        )?
        .pop())
}

fn text<'a>(row: &'a Value, field: &str) -> Result<&'a str, Failure> {
    row[field].as_str().ok_or_else(Failure::internal)
}

fn task_allowed(op: &Operation<'_>, binding: &Value, action: u8) -> Result<bool, Failure> {
    let task = op.load_node(text(binding, "task_id")?)?;
    op.check_permission("task", &task.path, action, false)
}

fn can_read(op: &Operation<'_>, evidence: &Value, binding: &Value) -> Result<bool, Failure> {
    let task_reader = task_allowed(op, binding, READ)?;
    if evidence["kind"] == "ci_log" {
        return Ok(task_reader);
    }
    Ok(task_reader
        || evidence["producer"] == op.req.principal
        || !op
            .query(
                "SELECT 1 FROM build_evidence_readers WHERE run_id=?1 AND principal=?2
           AND expires_at>?3 AND revoked=0 LIMIT 1",
                &[
                    evidence["run_id"].clone(),
                    json!(op.req.principal),
                    json!(op.req.now),
                ],
            )?
            .is_empty())
}

fn reply(row: &Value, status: u16) -> Result<Reply, Failure> {
    let statement: Value =
        serde_json::from_str(text(row, "predicate")?).map_err(|_| Failure::internal())?;
    Ok(Reply {
        status,
        body: json!({
            "id":row["id"],"producer":row["producer"],"predicate":statement,
            "signed_predicate":row["predicate"],"proof":row["proof"],"published_at":row["published_at"],
            "retain_until":row["retain_until"],"effective_deadline":row["deadline"],
        }),
    })
}

fn legacy_log_size(op: &Operation<'_>, run: &str, digest: &str) -> Result<Option<u64>, Failure> {
    if op
        .query(
            "SELECT 1 FROM sqlite_schema WHERE name='ci_log_upload_chunk'",
            &[],
        )?
        .is_empty()
    {
        return Ok(None);
    }
    Ok(op.query(
        "SELECT sum(json_extract(c.reference,'$.length')) AS size
         FROM ci_log_upload u JOIN ci_log_upload_chunk c ON c.run=u.run
         WHERE u.run=?1 AND json_extract(u.result,'$.archive.sha256')=?2 AND c.reference IS NOT NULL",
        &[json!(run),json!(digest)],
    )?.pop().and_then(|row| row["size"].as_u64()))
}

fn publish(op: &Operation<'_>, origin: &str, run: &str, id: &str) -> Result<Reply, Failure> {
    let input: Publication = op.parse()?;
    let predicate: Predicate = serde_json::from_str(&input.predicate)
        .map_err(|_| Failure::bad_request("invalid build evidence predicate"))?;
    let row = binding(op, run)?;
    let signed = assignment(&row)?;
    if !crate::is_nostr_principal(&op.req.principal)
        || signed["listener_principal"] != op.req.principal
        || op.key_revoked(text(&signed, "issuer_principal")?)?
    {
        return Err(Failure::forbidden());
    }
    if let Some(existing) = evidence(op, id)? {
        if existing["run_id"] != run
            || existing["producer"] != op.req.principal
            || existing["predicate"] != input.predicate
            || existing["proof"] != input.proof
        {
            return Err(mismatch());
        }
        return reply(&existing, 200);
    }
    let frozen: tixology_identity::evidence::checks::Request =
        serde_json::from_str(text(&row, "request_document")?).map_err(|_| Failure::internal())?;
    if predicate.project != op.project
        || frozen.project != op.project
        || predicate.run_id != run
        || row["attempt"] != predicate.attempt
        || predicate.revision != i64::from(frozen.revision)
        || predicate.head != frozen.head
        || predicate.tree != frozen.tree
        || predicate.artifact_iri != format!("urn:tixology:artifact:{}:{id}", hex::encode(origin))
        || !hex_value(&predicate.sha256)
        || predicate.size > crate::workspace_uploads::MAX_FILE_BYTES as u64
    {
        return Err(mismatch());
    }
    let url = format!("{origin}{}", op.req.route);
    let verified = tixology_identity::verify(
        &input.proof,
        &url,
        "PUT",
        input.predicate.as_bytes(),
        op.req.now,
    )
    .map_err(|_| Failure::bad_request("invalid build evidence signature"))?;
    if verified.principal != op.req.principal {
        return Err(Failure::forbidden());
    }
    if artifacts::lookup(op, id)?.is_some() || crate::workspace_uploads::claimed(op.db, id)? {
        return Err(mismatch());
    }
    let minimum_deadline = op.req.now + predicate.kind.minimum_retention();
    let retain_until = if predicate.kind == Kind::CiLog {
        let issued = signed["signed"]["assignment"]["issued_at"]
            .as_i64()
            .ok_or_else(Failure::internal)?;
        let original_deadline = issued / 1000
            + row["archive_retention_seconds"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
        let size = if let Some(size) = row["log_size"].as_u64() {
            Some(size)
        } else {
            legacy_log_size(op, run, &predicate.sha256)?
        };
        if row["verified_outcome"].is_null()
            || row["archive_sha256"] != predicate.sha256
            || size != Some(predicate.size)
            || original_deadline <= op.req.now
        {
            return Err(mismatch());
        }
        original_deadline.max(minimum_deadline)
    } else {
        active(op, run, &row)?;
        minimum_deadline
    };
    op.consume_event()?;
    op.query(
        "INSERT INTO build_evidence
            (id,run_id,producer,kind,artifact_iri,sha256,size,predicate,proof,published_at,retain_until)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        &[json!(id),json!(run),json!(op.req.principal),json!(predicate.kind),json!(predicate.artifact_iri),
          json!(predicate.sha256),json!(predicate.size),json!(input.predicate),json!(input.proof),
          json!(op.req.now),json!(retain_until)],
    )?;
    reply(&evidence(op, id)?.ok_or_else(Failure::internal)?, 201)
}

fn log_path(row: &Value, run: &str) -> Result<String, Failure> {
    let request: Value =
        serde_json::from_str(text(row, "request_document")?).map_err(|_| Failure::internal())?;
    Ok(format!(
        "/tasks/{}/ci/requests/{}/runs/{run}/logs",
        text(row, "task_id")?,
        text(&request, "request_id")?
    ))
}

/// Resolve only the catalog alias. Log bytes remain in the run archive and
/// the paginated log endpoint separately authorizes their retrieval.
pub(super) fn log_artifact(
    op: &Operation<'_>,
    id: &str,
    linking: bool,
) -> Result<Option<Reply>, Failure> {
    let Some(item) = evidence(op, id)?.filter(|item| item["kind"] == "ci_log") else {
        return Ok(None);
    };
    let run = text(&item, "run_id")?;
    let row = binding(op, run)?;
    if !task_allowed(op, &row, READ)?
        || item["deadline"].as_i64().ok_or_else(Failure::internal)? <= op.req.now
        || row["verified_outcome"].is_null()
        || row["archive_sha256"] != item["sha256"]
    {
        return Err(hidden());
    }
    if linking && !task_allowed(op, &row, WRITE)? {
        return Err(Failure::forbidden());
    }
    Ok(Some(Reply {
        status: 200,
        body: json!({
            "id":item["id"],"iri":item["artifact_iri"],"kind":"ci_log",
            "owner":item["producer"],"sha256":item["sha256"],"size":item["size"],
            "created_at":item["published_at"],"logs":log_path(&row,run)?,
        }),
    }))
}

fn published_file(op: &Operation<'_>, item: &Value) -> Result<bool, Failure> {
    let Some(stored) = artifacts::lookup(op, text(item, "id")?)? else {
        return Ok(false);
    };
    let metadata = artifacts::metadata_reply(&stored.metadata).body;
    Ok(metadata["kind"] == "archive_upload"
        && metadata["iri"] == item["artifact_iri"]
        && metadata["owner"] == item["producer"]
        && metadata["size"] == item["size"]
        && metadata["sha256"] == item["sha256"])
}

fn expiry(op: &Operation<'_>, expires_at: i64) -> Result<(), Failure> {
    if expires_at <= op.req.now || expires_at > op.req.now.saturating_add(MAX_EXTENSION) {
        return Err(Failure::bad_request(
            "evidence expiry must be within one year",
        ));
    }
    Ok(())
}

fn pin(op: &Operation<'_>, item: &Value, row: &Value, id: &str) -> Result<Reply, Failure> {
    if !can_read(op, item, row)? {
        return Err(hidden());
    }
    let existing = op.query(
        "SELECT owner,expires_at,revoked FROM build_evidence_pins WHERE evidence_id=?1 AND id=?2",
        &[item["id"].clone(),json!(id)],
    )?.pop();
    let mut status = 200;
    let result = if op.req.method == "DELETE" {
        let existing = existing.ok_or_else(hidden)?;
        if existing["owner"] != op.req.principal {
            return Err(hidden());
        }
        op.consume_event()?;
        op.query(
            "UPDATE build_evidence_pins SET revoked=1 WHERE evidence_id=?1 AND id=?2",
            &[item["id"].clone(), json!(id)],
        )?;
        json!({"id":id,"revoked":true})
    } else {
        let pin: Pin = op.parse()?;
        if item["producer"] != op.req.principal && !task_allowed(op, row, WRITE)? {
            return Err(Failure::forbidden());
        }
        if item["artifact_iri"] != pin.artifact_iri || item["sha256"] != pin.sha256 {
            return Err(mismatch());
        }
        if item["kind"] != "ci_log" && !published_file(op, item)? {
            return Err(hidden());
        }
        if let Some(existing) = existing {
            if existing["owner"] != op.req.principal
                || existing["expires_at"] != pin.expires_at
                || existing["revoked"] != 0
            {
                return Err(mismatch());
            }
        } else {
            expiry(op, pin.expires_at)?;
            if item["deadline"].as_i64().ok_or_else(Failure::internal)? <= op.req.now {
                return Err(hidden());
            }
            if op
                .query(
                    "SELECT count(*) AS n FROM build_evidence_pins WHERE evidence_id=?1",
                    &[item["id"].clone()],
                )?
                .first()
                .is_some_and(|row| row["n"].as_i64().unwrap_or(64) >= 64)
            {
                return Err(Failure::new(409, "evidence pin registry is full"));
            }
            op.consume_event()?;
            op.query("INSERT INTO build_evidence_pins(evidence_id,id,owner,expires_at) VALUES(?1,?2,?3,?4)",
                &[item["id"].clone(),json!(id),json!(op.req.principal),json!(pin.expires_at)])?;
            status = 201;
        }
        json!({"id":id,"expires_at":pin.expires_at})
    };
    Ok(Reply {
        status,
        body: result,
    })
}

fn reader(op: &Operation<'_>, run: &str, id: &str) -> Result<Reply, Failure> {
    let row = binding(op, run)?;
    if !task_allowed(op, &row, WRITE)? {
        return Err(hidden());
    }
    if op.req.method == "DELETE" {
        op.consume_event()?;
        let rows = op.query(
            "UPDATE build_evidence_readers SET revoked=1 WHERE run_id=?1 AND id=?2 RETURNING id",
            &[json!(run), json!(id)],
        )?;
        return if rows.is_empty() {
            Err(hidden())
        } else {
            Ok(Reply {
                status: 200,
                body: json!({"id":id,"revoked":true}),
            })
        };
    }
    let reader: Reader = op.parse()?;
    if !crate::is_nostr_principal(&reader.principal) || op.key_revoked(&reader.principal)? {
        return Err(Failure::bad_request("invalid evidence reader"));
    }
    let existing = op.query("SELECT principal,expires_at,revoked FROM build_evidence_readers WHERE run_id=?1 AND id=?2",
        &[json!(run),json!(id)])?.pop();
    let body = json!({"id":id,"principal":reader.principal,"expires_at":reader.expires_at});
    if let Some(old) = existing {
        if old["principal"] != reader.principal
            || old["expires_at"] != reader.expires_at
            || old["revoked"] != 0
        {
            return Err(mismatch());
        }
        return Ok(Reply { status: 200, body });
    }
    expiry(op, reader.expires_at)?;
    op.consume_event()?;
    let inserted = op.query(
        "INSERT INTO build_evidence_readers(run_id,id,principal,expires_at)
         SELECT ?1,?2,?3,?4 WHERE (SELECT count(*) FROM build_evidence_readers WHERE run_id=?1)<64 RETURNING id",
        &[json!(run),json!(id),json!(reader.principal),json!(reader.expires_at)],
    )?;
    if inserted.is_empty() {
        return Err(Failure::new(409, "evidence reader registry is full"));
    }
    Ok(Reply { status: 201, body })
}

pub fn is_route(route: &str) -> bool {
    let path = route.split('?').next().unwrap_or_default();
    let mut segments = path.split('/');
    matches!(
        (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next()
        ),
        (
            Some(""),
            Some("ci"),
            Some("runs"),
            Some(_),
            Some("evidence" | "evidence-readers")
        )
    )
}

pub(super) fn dispatch(op: &Operation<'_>, origin: &str, parts: &[&str]) -> Result<Reply, Failure> {
    if op.req.now > op.req.valid_until {
        return Err(Failure::new(401, "authentication event expired"));
    }
    match (op.req.method.as_str(), parts) {
        ("PUT", ["ci", "runs", run, "evidence", id]) if artifacts::id_valid(id) => {
            publish(op, origin, run, id)
        }
        ("GET", ["ci", "runs", run, "evidence", id]) => {
            let item = evidence(op, id)?
                .filter(|item| item["run_id"] == *run)
                .ok_or_else(hidden)?;
            let row = binding(op, run)?;
            if !can_read(op, &item, &row)? || !live_read(op, &item)? {
                return Err(hidden());
            }
            if item["kind"] != "ci_log" && !published_file(op, &item)? {
                return Err(hidden());
            }
            let mut result = reply(&item, 200)?;
            if item["kind"] == "ci_log" {
                result.body["logs"] = json!(log_path(&row, run)?);
            } else {
                result.body["chunks"] = json!(format!("/artifacts/{id}/chunks/"));
            }
            Ok(result)
        }
        ("PUT" | "DELETE", ["ci", "runs", run, "evidence", id, "pins", pin_id]) => {
            validate_id(pin_id)?;
            let item = evidence(op, id)?
                .filter(|item| item["run_id"] == *run)
                .ok_or_else(hidden)?;
            pin(op, &item, &binding(op, run)?, pin_id)
        }
        ("PUT" | "DELETE", ["ci", "runs", run, "evidence-readers", id]) => {
            validate_id(id)?;
            reader(op, run, id)
        }
        _ => Err(hidden()),
    }
}

pub(super) fn reserved(op: &Operation<'_>, id: &str) -> Result<bool, Failure> {
    Ok(evidence(op, id)?.is_some())
}

fn live_read(op: &Operation<'_>, item: &Value) -> Result<bool, Failure> {
    let deadline = item["deadline"].as_i64().ok_or_else(Failure::internal)?;
    Ok(deadline > op.req.now
        || (item["kind"] != "ci_log" && crate::artifact_links::source_held(op, text(item, "id")?)?))
}

pub(super) fn require_linkable_file(op: &Operation<'_>, id: &str) -> Result<(), Failure> {
    if let Some(item) = evidence(op, id)?
        && !live_read(op, &item)?
    {
        return Err(hidden());
    }
    Ok(())
}

pub(super) fn retention_visible(op: &Operation<'_>, id: &str) -> Result<(), Failure> {
    if let Some(item) = evidence(op, id)? {
        let row = binding(op, text(&item, "run_id")?)?;
        if !can_read(op, &item, &row)? {
            return Err(hidden());
        }
    }
    Ok(())
}

pub(super) fn upload_access(op: &Operation<'_>, id: &str, write: bool) -> Result<bool, Failure> {
    let Some(item) = evidence(op, id)? else {
        return Ok(false);
    };
    if item["kind"] == "ci_log"
        || (write && item["deadline"].as_i64().ok_or_else(Failure::internal)? <= op.req.now)
        || (!write && !live_read(op, &item)?)
    {
        return Err(hidden());
    }
    let run = text(&item, "run_id")?;
    let row = binding(op, run)?;
    if write {
        if item["producer"] != op.req.principal {
            return Err(Failure::forbidden());
        }
        // An authenticated published replay can return its previous receipt.
        if !published_file(op, &item)? {
            active(op, run, &row)?;
        }
    } else if !can_read(op, &item, &row)? || !published_file(op, &item)? {
        return Err(hidden());
    }
    Ok(true)
}

pub(super) fn upload_manifest(
    op: &Operation<'_>,
    id: &str,
    size: usize,
    digest: &str,
) -> Result<(), Failure> {
    if let Some(item) = evidence(op, id)? {
        if item["size"] != size || item["sha256"] != digest {
            return Err(mismatch());
        }
    }
    Ok(())
}

pub(super) fn finalize_upload(op: &Operation<'_>, id: &str) -> Result<(), Failure> {
    let Some(item) = evidence(op, id)? else {
        return Ok(());
    };
    let kind: Kind =
        serde_json::from_value(item["kind"].clone()).map_err(|_| Failure::internal())?;
    if kind == Kind::CiLog {
        return Err(mismatch());
    }
    op.query(
        "UPDATE build_evidence SET retain_until=max(retain_until,?2) WHERE id=?1",
        &[json!(id), json!(op.req.now + kind.minimum_retention())],
    )?;
    Ok(())
}

pub(super) fn log_deadline(op: &Operation<'_>, run: &str, original: u64) -> Result<u64, Failure> {
    let deadline = op.query(
        &format!("SELECT max({EFFECTIVE_DEADLINE}) AS deadline FROM build_evidence e WHERE run_id=?1 AND kind='ci_log'"),
        &[json!(run)],
    )?.pop().and_then(|row|row["deadline"].as_u64()).unwrap_or(original);
    Ok(original.max(deadline))
}

pub(super) fn upload_deadline_sql() -> &'static str {
    EFFECTIVE_DEADLINE
}

#[cfg(test)]
mod tests {
    use crate::{authority::rdf_validation_tests::Sqlite, workspace_uploads};
    use rusqlite::Connection;

    #[test]
    fn a_new_attachment_cannot_resurrect_due_unheld_evidence() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "PRAGMA foreign_keys=OFF;",
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            include_str!("../../../migrations/0156_artifact_source_holds.sql"),
            "INSERT INTO build_evidence VALUES
              ('file','run','owner','upload','iri','digest',1,'fixture','proof',1,10);",
        ))
        .unwrap();
        let req = crate::Request {
            method: "POST".into(),
            route: "/hold".into(),
            body: vec![],
            principal: "owner".into(),
            event_id: "fixture".into(),
            valid_until: 100,
            now: 10,
            operator: "owner".into(),
        };
        let op = crate::Operation::new(&db, &req, "source", 10_000_000);
        assert_eq!(
            super::require_linkable_file(&op, "file")
                .unwrap_err()
                .status,
            404
        );
        db.0.execute(
            "INSERT INTO artifact_source_holds(artifact,destination,key)
                      VALUES ('file','destination','hold')",
            [],
        )
        .unwrap();
        assert!(super::require_linkable_file(&op, "file").is_ok());
    }

    #[test]
    fn evidence_deadline_includes_live_pins_while_payload_cleanup_is_paused() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "CREATE TABLE ticket_ci_runs(run_id TEXT PRIMARY KEY);",
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            include_str!("../../../migrations/0156_artifact_source_holds.sql"),
            "INSERT INTO ticket_ci_runs VALUES ('run');
             INSERT INTO workspace_uploads VALUES
              ('item','generation','owner','origin',1,5,'published',NULL,1,'digest','media','fixture','retain',1,0);
             INSERT INTO workspace_upload_chunks VALUES ('generation',0,1,'digest','v1/key',1);
             INSERT INTO build_evidence VALUES
              ('item','run','owner','manifest','iri','digest',1,'predicate','proof',1,10);
             INSERT INTO build_evidence_pins VALUES ('item','one','first',20,0),('item','two','second',30,0);"
        )).unwrap();
        let deadline = || {
            db.0.query_row(
                &format!(
                    "SELECT {} FROM build_evidence e WHERE id='item'",
                    super::upload_deadline_sql()
                ),
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(deadline(), 30);
        assert!(workspace_uploads::retire_due(&db, 20).unwrap().is_empty());
        db.0.execute(
            "UPDATE build_evidence_pins SET revoked=1 WHERE id='two'",
            [],
        )
        .unwrap();
        assert_eq!(deadline(), 20);
        assert_eq!(workspace_uploads::next_deadline(&db).unwrap(), None);
        assert!(workspace_uploads::retire_due(&db, 19).unwrap().is_empty());
        assert!(workspace_uploads::retire_due(&db, 20).unwrap().is_empty());
    }
}
