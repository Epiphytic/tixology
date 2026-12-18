//! Managed graph observations are fresh, signed Tix reads. Retain only
//! pagination cursors, never the graph or reporter's raw comment.

mod schema;

use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use serde_json::{Value, json};

use super::super::{Method, Request, validate_id, workflow_review::lower_hex};

const MAX_CONFIG_BYTES: usize = 4096;
const MAX_COMMENT_BYTES: usize = 16_384;
const PAGE_BUDGET: usize = 4;
const PAGE_SIZE: usize = 20;
const MAX_AGE_MS: u64 = 300_000;

type ReadResult = Result<Value, u16>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    origin: String,
    project: String,
    root: String,
    reporter: String,
    reader: Option<String>,
    supervisor: Option<String>,
    operator: Option<String>,
}

pub(super) struct Config {
    reporter: String,
    scopes: Vec<Observation>,
}

struct Observation {
    tier: &'static str,
    id: String,
    after: u64,
}

impl Config {
    pub(super) fn parse(
        input: &str,
        origin: &str,
        project: &str,
        root: &str,
    ) -> Result<Self, &'static str> {
        let invalid = "invalid managed graph observation mapping";
        if input.len() > MAX_CONFIG_BYTES {
            return Err(invalid);
        }
        let mapping: Mapping = serde_json::from_str(input).map_err(|_| invalid)?;
        if mapping.origin != origin
            || mapping.project != project
            || mapping.root != root
            || !lower_hex(&mapping.reporter, 64)
        {
            return Err(invalid);
        }
        let mut ids = BTreeSet::new();
        let mut scopes = Vec::new();
        for (tier, id) in [
            ("operator", mapping.operator),
            ("supervisor", mapping.supervisor),
            ("reader", mapping.reader),
        ] {
            if let Some(id) = id {
                if id == root || validate_id(&id).is_err() || !ids.insert(id.clone()) {
                    return Err(invalid);
                }
                scopes.push(Observation { tier, id, after: 0 });
            }
        }
        if scopes.is_empty() {
            return Err(invalid);
        }
        Ok(Self {
            reporter: mapping.reporter,
            scopes,
        })
    }

    pub(super) fn contains(&self, id: &str) -> bool {
        self.scopes.iter().any(|scope| scope.id == id)
    }

    pub(super) fn clear(&mut self) {
        for scope in &mut self.scopes {
            scope.after = 0;
        }
    }

    pub(super) fn read(
        &mut self,
        read: &mut impl FnMut(Request) -> ReadResult,
        root_path: &str,
        ticket: &str,
    ) -> Option<Value> {
        for scope in &mut self.scopes {
            match scope.read(read, root_path, ticket, &self.reporter) {
                Err(401 | 403 | 404) => scope.after = 0,
                Ok(result) => return result,
                Err(_) => {
                    scope.after = 0;
                    return None;
                }
            }
        }
        None
    }
}

impl Observation {
    fn read(
        &mut self,
        read: &mut impl FnMut(Request) -> ReadResult,
        root_path: &str,
        ticket: &str,
        reporter: &str,
    ) -> Result<Option<Value>, u16> {
        let path = format!("{root_path}{}/", self.id);
        check_node(read, &self.id, &path)?;
        for _ in 0..PAGE_BUDGET {
            let page = read(Request::new(
                Method::GET,
                format!("/tasks/{}/turns?after={}", self.id, self.after),
                None,
            ))?;
            let rows = page["updates"]
                .as_array()
                .filter(|rows| rows.len() <= PAGE_SIZE)
                .ok_or(503u16)?;
            let mut cursor = self.after;
            let mut predecessor = cursor;
            for row in rows {
                predecessor = cursor;
                cursor = row["sequence"]
                    .as_u64()
                    .filter(|seq| *seq > predecessor)
                    .ok_or(503u16)?;
                if row["task_id"] != self.id || row["kind"] != "comment" {
                    return Err(503);
                }
            }
            if page["cursor"] != cursor || page.get("next_cursor").is_none() {
                return Err(503);
            }
            if !page["next_cursor"].is_null() {
                if rows.is_empty() || page["next_cursor"] != cursor {
                    return Err(503);
                }
                self.after = cursor;
                continue;
            }
            let Some(row) = rows.last() else {
                self.after = 0;
                return Ok(None);
            };
            // Re-read this exact last row on the next refresh. Its payload
            // never survives this call, even while a backlog is being read.
            self.after = predecessor;
            if row["owner"] != reporter {
                return Ok(None);
            }
            let text = row["comment"]
                .as_str()
                .filter(|text| text.len() <= MAX_COMMENT_BYTES)
                .ok_or(503u16)?;
            let snapshot: schema::Snapshot = serde_json::from_str(text).map_err(|_| 503u16)?;
            let Some(recorded_ms) = row["recorded_at"]
                .as_u64()
                .and_then(|at| at.checked_mul(1000))
            else {
                return Err(503);
            };
            check_node(read, &self.id, &path)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|now| u64::try_from(now.as_millis()).ok())
                .ok_or(503u16)?;
            return Ok(self.project(snapshot, ticket, recorded_ms, now));
        }
        Ok(None)
    }

    fn project(
        &self,
        snapshot: schema::Snapshot,
        ticket: &str,
        recorded_ms: u64,
        now: u64,
    ) -> Option<Value> {
        if !snapshot.valid(ticket)
            || snapshot.observed_at_ms > now
            || recorded_ms > now
            || snapshot.observed_at_ms > recorded_ms.saturating_add(999)
        {
            return None;
        }
        if now - snapshot.observed_at_ms >= MAX_AGE_MS {
            return Some(
                json!({"scope":self.tier, "observedAtMs":snapshot.observed_at_ms,"stale":true}),
            );
        }
        Some(json!({
            "scope":self.tier, "observedAtMs":snapshot.observed_at_ms,
            "nodes":snapshot.nodes, "edges":snapshot.edges,
        }))
    }
}

fn check_node(
    read: &mut impl FnMut(Request) -> ReadResult,
    id: &str,
    path: &str,
) -> Result<(), u16> {
    let node = read(Request::new(Method::GET, format!("/nodes/{id}"), None))?;
    if node["id"] != id || node["tree"] != "task" || node["path"] != path {
        return Err(503);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
