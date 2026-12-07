use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    forest::{CreateNode, not_found, tree},
    validate_id,
};

const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 100;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum HistoryKind {
    Adr,
    Pr,
    Approval,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendHistory {
    id: String,
    path: String,
    kind: HistoryKind,
    title: String,
    commit: String,
    affected: Vec<String>,
    #[serde(default)]
    document: Value,
    supersedes: Option<String>,
    task_id: Option<String>,
    lease_token: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    recorded_at: i64,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    affected: String,
    limit: Option<usize>,
    cursor: Option<Cursor>,
}

#[derive(Deserialize)]
struct HistoryRow {
    id: String,
    path: String,
    title: String,
    document: String,
    kind: HistoryKind,
    commit_hash: String,
    recorded_at: i64,
    supersedes: Option<String>,
    task_id: Option<String>,
}

const HISTORY_COLUMNS: &str = "
    n.id, n.path, n.title, n.document, h.kind, h.commit_hash, h.recorded_at,
    h.supersedes, a.task_id";

fn reads(branches: &[String], path: &str) -> bool {
    branches.iter().any(|branch| path.starts_with(branch))
}

impl Operation<'_> {
    pub(super) fn is_structured_history(&self, id: &str) -> Result<bool, Failure> {
        Ok(!self
            .query("SELECT id FROM history_entries WHERE id = ?1", &[json!(id)])?
            .is_empty())
    }

    pub(super) fn append_history(&self) -> Result<Value, Failure> {
        let input: AppendHistory = self.parse()?;
        if tree(&input.path) != "history" {
            return Err(Failure::bad_request(
                "history entries require a /history/ path",
            ));
        }
        if input.commit.is_empty()
            || input.commit.len() > 64
            || !input.commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(Failure::bad_request(
                "commit must be a hexadecimal object ID",
            ));
        }
        if input.affected.is_empty() {
            return Err(Failure::bad_request(
                "at least one affected node is required",
            ));
        }
        let mut distinct = BTreeSet::new();
        for id in &input.affected {
            validate_id(id)?;
            if id == &input.id || !distinct.insert(id) {
                return Err(Failure::bad_request(
                    "affected nodes must be distinct from each other and the history entry",
                ));
            }
        }
        if let Some(id) = &input.supersedes {
            validate_id(id)?;
            if id == &input.id {
                return Err(Failure::bad_request(
                    "a history entry cannot supersede itself",
                ));
            }
        }

        let kind = json!(input.kind);
        let document = indexed_document(input.document, &kind, &input.commit, self.req.now);
        self.insert_node(CreateNode {
            id: input.id.clone(),
            path: input.path,
            title: input.title,
            document,
            priority: None,
            task_id: input.task_id,
            lease_token: input.lease_token,
        })?;

        let branches = self.read_branches()?;
        let affected_json = json!(input.affected).to_string();
        let targets = self.query(
            "SELECT n.path FROM json_each(?1) AS affected
             CROSS JOIN nodes n ON n.id = affected.value",
            &[json!(affected_json)],
        )?;
        if targets.len() != input.affected.len()
            || targets.iter().any(|row| {
                !row["path"]
                    .as_str()
                    .is_some_and(|path| reads(&branches, path))
            })
        {
            return Err(not_found());
        }
        if let Some(id) = &input.supersedes
            && (!self.can_read_related(id, &branches)? || !self.is_structured_history(id)?)
        {
            return Err(not_found());
        }

        self.query(
            "INSERT INTO history_entries (id, kind, commit_hash, recorded_at, supersedes)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                json!(input.id),
                kind,
                json!(input.commit),
                json!(self.req.now),
                json!(input.supersedes),
            ],
        )?;
        self.query(
            "INSERT INTO edges (from_id, to_id, kind, history_recorded_at)
             SELECT ?1, value, 'records', ?2 FROM json_each(?3)",
            &[json!(input.id), json!(self.req.now), json!(affected_json)],
        )?;
        self.history_response(self.load_history(&input.id)?, &branches)
    }

    pub(super) fn get_history(&self, id: &str) -> Result<Value, Failure> {
        validate_id(id)?;
        let row = self.load_history(id)?;
        let branches = self.read_branches()?;
        if !reads(&branches, &row.path) {
            return Err(not_found());
        }
        self.history_response(row, &branches)
    }

    fn load_history(&self, id: &str) -> Result<HistoryRow, Failure> {
        let row = self
            .query(
                &format!(
                    "SELECT {HISTORY_COLUMNS}
                 FROM history_entries h JOIN nodes n ON n.id = h.id
                 LEFT JOIN task_attributions a ON a.node_id = h.id AND a.node_version = 1
                 WHERE h.id = ?1"
                ),
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    fn can_read_related(&self, id: &str, branches: &[String]) -> Result<bool, Failure> {
        let rows = self.query("SELECT path FROM nodes WHERE id = ?1", &[json!(id)])?;
        Ok(rows
            .first()
            .and_then(|row| row["path"].as_str())
            .is_some_and(|path| reads(branches, path)))
    }

    fn history_response(&self, row: HistoryRow, branches: &[String]) -> Result<Value, Failure> {
        let affected: Vec<Value> = self
            .query(
                "SELECT n.id, n.path FROM edges e JOIN nodes n ON n.id = e.to_id
             WHERE e.from_id = ?1 AND e.kind = 'records' AND e.history_recorded_at IS NOT NULL
             ORDER BY n.id",
                &[json!(row.id)],
            )?
            .into_iter()
            .filter(|target| {
                target["path"]
                    .as_str()
                    .is_some_and(|path| reads(branches, path))
            })
            .map(|target| target["id"].clone())
            .collect();
        let mut document: Value =
            serde_json::from_str(&row.document).map_err(|_| Failure::internal())?;
        let mut response = json!({
            "id": row.id, "path": row.path, "title": row.title, "kind": row.kind,
            "commit": row.commit_hash, "recorded_at": row.recorded_at,
            "affected": affected, "document": document["content"].take(),
        });
        if let Some(id) = row.supersedes
            && self.can_read_related(&id, branches)?
        {
            response["supersedes"] = json!(id);
        }
        if let Some(id) = row.task_id
            && self.can_read_related(&id, branches)?
        {
            response["task_id"] = json!(id);
        }
        Ok(response)
    }

    pub(super) fn query_history(&self) -> Result<Value, Failure> {
        let input: HistoryQuery = self.parse()?;
        validate_id(&input.affected)?;
        let limit = input.limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(Failure::bad_request("limit must be between 1 and 100"));
        }
        let mut args = vec![json!(input.affected)];
        let cursor_clause = if let Some(cursor) = input.cursor {
            validate_id(&cursor.id)?;
            // Both hosts serialize cursor values through JSON. Reject integers
            // outside the range that the Workers JavaScript binding preserves.
            if cursor.recorded_at.unsigned_abs() > (1_u64 << 53) - 1 {
                return Err(Failure::bad_request("timestamp outside supported range"));
            }
            args.extend([json!(cursor.recorded_at), json!(cursor.id)]);
            "AND (e.history_recorded_at, e.from_id) < (?, ?)"
        } else {
            ""
        };
        let branches = self.read_branches()?;
        if !self.can_read_related(&input.affected, &branches)? {
            return Err(not_found());
        }
        let history_branches: Vec<&String> = branches
            .iter()
            .filter(|path| tree(path) == "history")
            .collect();
        if history_branches.is_empty() {
            return Ok(json!({"entries": [], "next_cursor": null}));
        }

        args.extend([json!(json!(history_branches).to_string()), json!(limit + 1)]);
        let mut rows: Vec<HistoryRow> = self.query(
            &format!(
                "SELECT {HISTORY_COLUMNS}
                 FROM edges e
                 CROSS JOIN history_entries h ON h.id = e.from_id
                 CROSS JOIN nodes n ON n.id = h.id
                 LEFT JOIN task_attributions a ON a.node_id = h.id AND a.node_version = 1
                 WHERE e.to_id = ?1 AND e.kind = 'records' AND e.history_recorded_at IS NOT NULL
                   {cursor_clause}
                   AND EXISTS (SELECT 1 FROM json_each(?) grant_scope
                               WHERE substr(n.path, 1, length(grant_scope.value)) = grant_scope.value)
                 ORDER BY e.history_recorded_at DESC, e.from_id DESC LIMIT ?"
            ),
            &args,
        )?
        .into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect::<Result<_, _>>()?;
        let next_cursor = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().map(|row| Cursor {
                recorded_at: row.recorded_at,
                id: row.id.clone(),
            })
        } else {
            None
        };
        let entries = rows
            .into_iter()
            .map(|row| self.history_response(row, &branches))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"entries": entries, "next_cursor": next_cursor}))
    }
}

fn indexed_document(content: Value, kind: &Value, commit: &str, recorded_at: i64) -> Value {
    let summary = content.get("summary").and_then(Value::as_str);
    let aliases: Vec<&str> = content
        .get("aliases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    json!({
        "kind": kind, "commit": commit, "recorded_at": recorded_at,
        "summary": summary, "aliases": aliases, "content": content,
    })
}
