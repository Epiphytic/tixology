use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{CLAIM, READ, WRITE, action_mask},
    forest::not_found,
};

const PAGE_SIZE: usize = 20;
const PAGE_BYTES: usize = crate::MAX_BODY_BYTES;
const MAX_SPECIFICATIONS: usize = 2048;
const MAX_PROJECT_ONTOLOGIES: usize = 16;

// Project specification roots and task references are the only traversal
// entry points. A spec reachable through an unreadable hop never joins specs.
const CONTEXT: &str = "
WITH RECURSIVE
branches(path) AS (SELECT value FROM json_each(?2)),
rdf_links(source, target) AS (
    SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?6)
),
specs(id) AS (
    SELECT n.id FROM nodes n
    WHERE (n.path >= '/spec/project/' AND n.path < '/spec/project0'
      OR n.path >= '/spec/repository/' AND n.path < '/spec/repository0'
      OR n.path >= '/spec/rules/' AND n.path < '/spec/rules0')
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM edges e JOIN nodes n ON n.id = e.to_id
    WHERE e.from_id = ?1 AND e.kind = 'references' AND substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM rdf_links l JOIN nodes n ON n.id = l.target
    WHERE l.source = ?1 AND substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM specs s JOIN edges e ON e.from_id = s.id JOIN nodes n ON n.id = e.to_id
    WHERE e.kind = 'references' AND substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    UNION
    SELECT n.id
    FROM specs s JOIN rdf_links l ON l.source = s.id JOIN nodes n ON n.id = l.target
    WHERE substr(n.path, 1, 6) = '/spec/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
    LIMIT ?3
),
targets(id) AS (SELECT ?1 UNION SELECT id FROM specs),
entries(kind, id) AS (
    SELECT 'project_ontologies', CAST(key AS TEXT) FROM json_each(?7)
    UNION
    SELECT CASE WHEN n.path GLOB '/spec/rules/*' OR json_extract(n.document, '$.kind') = 'rule'
                THEN 'rules' ELSE 'specifications' END, n.id
    FROM specs s JOIN nodes n ON n.id = s.id
    UNION
    SELECT 'decisions', n.id
    FROM targets t JOIN edges e ON e.to_id = t.id JOIN nodes n ON n.id = e.from_id
    WHERE e.kind = 'records' AND substr(n.path, 1, 9) = '/history/'
      AND EXISTS (SELECT 1 FROM branches b WHERE substr(n.path, 1, length(b.path)) = b.path)
)
SELECT kind, id, (SELECT count(*) FROM specs) AS spec_count
FROM entries
ORDER BY kind, id
LIMIT ?4 OFFSET ?5";

impl Operation<'_> {
    pub(super) fn get_claim_context(&self, id: &str) -> Result<Value, Failure> {
        let cursor = self
            .req
            .route
            .split_once('?')
            .and_then(|(_, query)| query.strip_prefix("cursor="));
        if self.req.route.contains('?') && cursor.is_none() {
            return Err(Failure::bad_request("context accepts a cursor"));
        }
        let node = self.load_node(id)?;
        if !self.permitted("task", &node.path, READ)?
            || !self.permitted("task", &node.path, CLAIM)?
        {
            return Err(not_found());
        }
        let lease = self.query(
            "SELECT token FROM task_leases WHERE task_id = ?1 AND owner = ?2 AND expires_at > ?3",
            &[json!(id), json!(self.req.principal), json!(self.req.now)],
        )?.pop().ok_or_else(not_found)?;
        self.claim_context(
            id,
            lease["token"].as_str().ok_or_else(Failure::internal)?,
            cursor,
        )
    }

    pub(super) fn claim_context(
        &self,
        id: &str,
        token: &str,
        cursor: Option<&str>,
    ) -> Result<Value, Failure> {
        let task = self.load_node(id)?;
        let mut branches = self.read_branches()?;
        branches.sort_unstable();
        branches.dedup();
        let revision = self
            .query(
                "SELECT revision FROM agent_context_revision WHERE id = 1",
                &[],
            )?
            .pop()
            .ok_or_else(Failure::internal)?["revision"]
            .clone();
        let binding = json!([self.project, self.req.principal, id, revision, branches]);
        let cursor_for = |offset: usize| {
            let material = json!([binding, offset, token]);
            format!("{offset}.{:x}", Sha256::digest(material.to_string()))
        };
        let mut offset = 0;
        if let Some(cursor) = cursor {
            offset = cursor
                .split_once('.')
                .and_then(|(offset, _)| offset.parse::<usize>().ok())
                .filter(|offset| *offset <= i32::MAX as usize)
                .ok_or_else(|| Failure::bad_request("invalid context cursor"))?;
            if cursor_for(offset) != cursor {
                return Err(Failure::new(
                    409,
                    "context changed or cursor expired; restart context traversal",
                ));
            }
        }

        let can_delegate = self.delegable_parent(&task.path, WRITE)?.is_some()
            && self.delegable_parent(&task.path, CLAIM)?.is_some()
            && self.delegable_parent("/task/", READ)?.is_some()
            && self.delegable_parent("/spec/", READ)?.is_some()
            && self.delegable_parent("/history/", READ)?.is_some();
        let mut permissions = Vec::new();
        for (name, action) in [
            ("read", READ),
            ("write", WRITE),
            ("claim", CLAIM),
            ("suggest", action_mask(&["suggest".into()]).unwrap_or(16)),
            ("approve", action_mask(&["approve".into()]).unwrap_or(32)),
        ] {
            if self.permitted("task", &task.path, action)? {
                permissions.push(name);
            }
        }
        let mut instructions = vec!["Check the ticket's current status before continuing work."];
        if can_delegate {
            instructions.push("Use tix subagent new with this task as the parent to delegate a direct child task.");
        }
        let mut response = json!({
            "project":self.project,
            "permissions":permissions,
            "can_delegate":can_delegate,
            "instructions":instructions,
            "project_ontologies":[],
            "specifications":[],
            "rules":[],
            "decisions":[],
            "notes":[],
            "next_cursor":null
        });
        let branches = serde_json::to_string(&branches).map_err(|_| Failure::internal())?;
        let graph_bindings = self.query(
            "SELECT destination, source FROM import_graphs g
             WHERE (destination = '/spec/' OR destination GLOB '/spec/project/*'
                OR destination GLOB '/spec/repository/*' OR destination GLOB '/spec/rules/*')
               AND EXISTS (
                 SELECT 1 FROM json_each(?1) WHERE substr(g.destination, 1, length(value)) = value
               )
             ORDER BY destination, source LIMIT ?2",
            &[json!(branches), json!(MAX_PROJECT_ONTOLOGIES + 1)],
        )?;
        if graph_bindings.len() > MAX_PROJECT_ONTOLOGIES {
            return Err(Failure::new(
                422,
                "claim context exceeds 16 project ontologies",
            ));
        }
        let mut ontologies = Vec::new();
        let mut rdf_links = std::collections::BTreeSet::new();
        for graph in graph_bindings {
            let destination = graph["destination"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let source = graph["source"].as_str().ok_or_else(Failure::internal)?;
            let mut export = self.export_rdf(destination, source)?;
            let turtle = export["turtle"].as_str().ok_or_else(Failure::internal)?;
            rdf_links.extend(self.rdf_spec_links(turtle)?);
            export["destination"] = json!(destination);
            export["source"] = json!(source);
            ontologies.push(export);
        }
        let rows = self.query(
            CONTEXT,
            &[
                json!(id),
                json!(branches),
                json!(MAX_SPECIFICATIONS + 1),
                json!(PAGE_SIZE + 1),
                json!(offset),
                json!(serde_json::to_string(&rdf_links).map_err(|_| Failure::internal())?),
                json!(
                    serde_json::to_string(&(0..ontologies.len()).collect::<Vec<_>>())
                        .map_err(|_| Failure::internal())?
                ),
            ],
        )?;
        if rows
            .first()
            .is_some_and(|row| row["spec_count"] == MAX_SPECIFICATIONS + 1)
        {
            return Err(Failure::new(
                422,
                "claim context exceeds 2048 reachable specifications",
            ));
        }
        let mut bytes = 0;
        for (index, row) in rows.into_iter().enumerate() {
            let item_id = row["id"].as_str().ok_or_else(Failure::internal)?;
            let kind = row["kind"].as_str().ok_or_else(Failure::internal)?;
            let item = if kind == "project_ontologies" {
                let index = item_id.parse::<usize>().map_err(|_| Failure::internal())?;
                ontologies
                    .get_mut(index)
                    .ok_or_else(Failure::internal)?
                    .take()
            } else {
                self.load_node(item_id)?.response()?
            };
            bytes += item.to_string().len();
            if index == PAGE_SIZE || (index != 0 && bytes > PAGE_BYTES) {
                response["next_cursor"] = json!(cursor_for(offset + index));
                break;
            }
            response[kind]
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(item);
        }
        if offset == 0 {
            let notes = self.query(
                "SELECT owner, claim_id, turn_id, comment, state, recorded_at
                 FROM task_turn_updates WHERE task_id = ?1
                 ORDER BY recorded_at DESC, rowid DESC LIMIT 20",
                &[json!(id)],
            )?;
            response["notes"] = json!(notes);
        }
        Ok(response)
    }
}
