//! Coarse observations from the destination's private project transaction.
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{Failure, Operation, Reply, validate_id, workspace_artifacts};

const MAX_FAMILY: usize = 128;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    pub source_project: String,
    pub artifacts: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub unfinished_ticket: bool,
    pub active_graph: bool,
    pub pending_reference: bool,
    pub non_task_reference: bool,
    pub latest_finished_at: Option<i64>,
}

impl Family {
    pub fn destination_step(
        &self,
        destination: &str,
    ) -> Result<crate::artifact_links::Step, Failure> {
        validate_id(destination)?;
        Ok(crate::artifact_links::Step {
            project: destination.into(),
            method: "POST",
            route: "/_artifact-links/attest-destination".into(),
            body: serde_json::to_vec(self).map_err(|_| Failure::internal())?,
        })
    }
}

pub(super) fn attest(op: &Operation<'_>, family: &Family) -> Result<Reply, Failure> {
    validate_id(&family.source_project)?;
    if family.artifacts.is_empty()
        || family.artifacts.len() > MAX_FAMILY
        || family
            .artifacts
            .iter()
            .any(|id| !workspace_artifacts::id_valid(id))
    {
        return Err(Failure::bad_request("invalid artifact reference family"));
    }
    if op
        .query(
            "SELECT 1 FROM grants WHERE id='root-task' AND parent_id IS NULL",
            &[],
        )?
        .is_empty()
        && crate::applied_deployment_version(op.db)?.is_none()
    {
        return Err(Failure::new(503, "reference inventory unavailable"));
    }
    let facts = op.query(
        "WITH family(id) AS (SELECT value FROM json_each(?2)),
         tickets AS (
            SELECT t.finished_at FROM artifact_links l
            LEFT JOIN nodes n ON n.id=l.node
            LEFT JOIN artifact_reference_ticket_completion t ON t.id=l.node
            WHERE l.source_project=?1 AND l.artifact IN family AND l.detached=0
              AND (n.id IS NULL OR substr(n.path,1,6)='/task/')
         )
         SELECT max(CASE WHEN finished_at>0 AND finished_at<=?3 THEN finished_at END) AS latest_finished_at,
                coalesce(max(finished_at IS NULL OR finished_at<=0 OR finished_at>?3),0) AS unfinished_ticket,
                EXISTS(SELECT 1 FROM graph_artifact_links
                    WHERE source_project=?1 AND artifact IN family AND detached=0 AND (
                        EXISTS(SELECT 1 FROM rdf_index_revisions g WHERE g.destination=graph_artifact_links.destination
                            AND g.source=graph_source AND g.version=graph_version)
                        OR EXISTS(SELECT 1 FROM import_graphs g WHERE g.destination=graph_artifact_links.destination
                            AND g.source=graph_source AND g.version=graph_version)
                        OR EXISTS(SELECT 1 FROM rdf_publications g WHERE g.destination=graph_artifact_links.destination
                            AND g.source=graph_source AND g.version=graph_version)
                    )) AS active_graph
                ,EXISTS(SELECT 1 FROM artifact_reference_pending_preparations p
                    WHERE p.source_project=?1 AND p.artifact IN family) AS pending_reference
                ,EXISTS(SELECT 1 FROM artifact_links l JOIN nodes n ON n.id=l.node
                    WHERE l.source_project=?1 AND l.artifact IN family AND l.detached=0
                      AND substr(n.path,1,6)!='/task/') AS non_task_reference
         FROM tickets",
        &[json!(family.source_project),json!(json!(family.artifacts).to_string()),json!(op.req.now)],
    )?.pop().ok_or_else(Failure::internal)?;
    let result = Attestation {
        unfinished_ticket: facts["unfinished_ticket"] == 1,
        active_graph: facts["active_graph"] == 1,
        pending_reference: facts["pending_reference"] == 1,
        non_task_reference: facts["non_task_reference"] == 1,
        latest_finished_at: facts["latest_finished_at"].as_i64(),
    };
    Ok(Reply {
        status: 200,
        body: json!(result),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, authority::rdf_validation_tests::Sqlite};

    #[test]
    fn destination_family_tracks_close_reopen_and_graph_retirement() {
        let db = Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "CREATE TABLE nodes(id TEXT PRIMARY KEY,path TEXT,task_open INTEGER);
             CREATE TABLE task_state(task_id TEXT PRIMARY KEY,completed_at INTEGER);
             CREATE TABLE task_resolution_current(task_id TEXT PRIMARY KEY,recorded_at INTEGER);
             CREATE TABLE artifact_link_preparations(key TEXT,source_project TEXT,artifact TEXT);
             CREATE TABLE artifact_link_tombstones(key TEXT);
             CREATE TABLE artifact_link_outbox(key TEXT,source_project TEXT,artifact TEXT);
             CREATE TABLE grants(id TEXT,parent_id TEXT);
             INSERT INTO grants VALUES ('root-task',NULL);
             CREATE TABLE rdf_index_revisions(destination TEXT,source TEXT,version INTEGER,ready INT);
             CREATE TABLE import_graphs(destination TEXT,source TEXT,version INTEGER);
             CREATE TABLE rdf_publications(destination TEXT,source TEXT,version INTEGER);",
            include_str!("../../../migrations/0151_artifact_links.sql"),
            include_str!("../../../migrations/0158_artifact_reference_attestations.sql"),
            "INSERT INTO nodes VALUES ('task','/task/example/',1);
             INSERT INTO task_state VALUES ('task',1);
             INSERT INTO artifact_links(node,id,source_project,artifact,relation,owner,node_version)
             VALUES ('task','ref','archive','11111111111111111111111111111111','cites','owner',1);
             INSERT INTO graph_artifact_links(id,destination,graph_source,graph_version,source_project,artifact,relation,owner)
             VALUES ('ref','/spec/','index',1,'archive','22222222222222222222222222222222','cites','owner');
             INSERT INTO import_graphs VALUES ('/spec/','index',1);",
        )).unwrap();
        let now =
            db.0.query_row("SELECT unixepoch()", [], |row| row.get::<_, i64>(0))
                .unwrap();
        let req = Request {
            method: "POST".into(),
            route: String::new(),
            principal: "owner".into(),
            event_id: String::new(),
            body: vec![],
            operator: "owner".into(),
            now: now + 30,
            valid_until: now + 60,
        };
        let op = Operation::new(&db, &req, "conversations", now * 1000000);
        let family = Family {
            source_project: "archive".into(),
            artifacts: vec!["1".repeat(32), "2".repeat(32)],
        };
        let read =
            || serde_json::from_value::<Attestation>(attest(&op, &family).unwrap().body).unwrap();
        assert!(read().unfinished_ticket);
        assert!(read().active_graph);
        db.0.execute(
            "INSERT INTO artifact_link_preparations VALUES ('pending','archive',?1)",
            [&family.artifacts[0]],
        )
        .unwrap();
        assert!(read().pending_reference);
        db.0.execute(
            "INSERT INTO artifact_link_tombstones VALUES ('pending')",
            [],
        )
        .unwrap();
        assert!(!read().pending_reference);
        db.0.execute("INSERT INTO nodes VALUES ('note','/spec/note/',NULL)", [])
            .unwrap();
        db.0.execute("INSERT INTO artifact_links(node,id,source_project,artifact,relation,owner,node_version)
            VALUES ('note','ref','archive',?1,'cites','owner',1)", [&family.artifacts[0]]).unwrap();
        assert!(read().non_task_reference);

        db.0.execute("UPDATE nodes SET task_open=0 WHERE id='task'", [])
            .unwrap();
        let closed = read();
        assert!(!closed.unfinished_ticket);
        assert!(closed.latest_finished_at.unwrap() >= now);
        db.0.execute("UPDATE nodes SET task_open=1 WHERE id='task'", [])
            .unwrap();
        assert!(read().unfinished_ticket);
        assert_eq!(read().latest_finished_at, None);
        db.0.execute("DELETE FROM import_graphs", []).unwrap();
        assert!(!read().active_graph);
        let overflow = Family {
            source_project: "archive".into(),
            artifacts: vec!["1".repeat(32); MAX_FAMILY + 1],
        };
        assert_eq!(attest(&op, &overflow).unwrap_err().status, 400);
        db.0.execute("DELETE FROM grants", []).unwrap();
        assert_eq!(attest(&op, &family).unwrap_err().status, 503);
    }
}

pub(super) fn public_remote_deadline(finished_at: i64, days: i64) -> i64 {
    let day = 86_400;
    let rounded = finished_at.saturating_add((day - finished_at.rem_euclid(day)) % day);
    rounded.saturating_add(days.saturating_mul(day))
}

#[cfg(test)]
mod review_tests {
    #[test]
    fn exported_remote_deadline_uses_utc_day_buckets() {
        assert_eq!(super::public_remote_deadline(86_401, 7), 9 * 86_400);
        assert_eq!(super::public_remote_deadline(86_400, 7), 8 * 86_400);
    }
}
