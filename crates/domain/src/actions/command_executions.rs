use serde_json::{Value, json};

use super::{CLOCK_TOLERANCE, Page, resync};
use crate::{Failure, Operation};

const MAX_PAGE: i64 = 20;
const COMPLETED_AT: &str = "json_extract(a.payload, '$.completed_at_ms')";
const COMMAND_KIND: &str = "a.kind = 'command_execution' AND a.version = 1";

impl Operation<'_> {
    pub(crate) fn list_command_executions(&self, id: &str, latest: bool) -> Result<Value, Failure> {
        self.readable_action_task(id)?;
        let (mut rows, limit) = if latest {
            if self.req.route.contains('?') {
                return Err(Failure::bad_request(
                    "invalid latest command execution query",
                ));
            }
            (self.command_execution_rows(id, None, 1, true)?, 1)
        } else {
            let page = Page::parse(&self.req.route, MAX_PAGE, false)?;
            (
                self.command_execution_rows(id, page.after, page.limit + 1, false)?,
                page.limit as usize,
            )
        };

        let next_cursor = if rows.len() > limit {
            rows.pop();
            rows.last().ok_or_else(Failure::internal)?["cursor"].clone()
        } else {
            Value::Null
        };
        let graph_id = format!("urn:tixology:command-executions:{}:{id}", self.project);
        let records = rows
            .iter()
            .map(|row| command_record(row, &graph_id))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({
            "graph": {
                "@context": {
                    "CommandExecution": "urn:tixology:command-execution:CommandExecution",
                    "run_id": "urn:tixology:command-execution:run_id",
                    "event_id": "urn:tixology:command-execution:event_id",
                    "generation": "urn:tixology:command-execution:generation",
                    "command": "urn:tixology:command-execution:command",
                    "completed_at_ms": "urn:tixology:command-execution:completed_at_ms",
                    "exit_code": "urn:tixology:command-execution:exit_code",
                    "signal": "urn:tixology:command-execution:signal",
                    "duration_ms": "urn:tixology:command-execution:duration_ms"
                },
                "@id": graph_id,
                "@graph": records
            },
            "next_cursor": next_cursor
        }))
    }

    // The status handler has already checked read access to this task.
    pub(crate) fn latest_command_execution(&self, id: &str) -> Result<Option<Value>, Failure> {
        self.command_execution_rows(id, None, 1, true)?
            .first()
            .map(|row| {
                let graph_id = format!("urn:tixology:command-executions:{}:{id}", self.project);
                command_record(row, &graph_id)
            })
            .transpose()
    }

    fn command_execution_rows(
        &self,
        id: &str,
        after: Option<&str>,
        limit: i64,
        latest: bool,
    ) -> Result<Vec<Value>, Failure> {
        let selection = format!(
            "SELECT a.run_id, a.event_id, a.cursor, a.payload,
                    json_extract(r.binding, '$.generation') AS generation
               FROM task_actions a JOIN task_action_runs r ON r.run_id = a.run_id
              WHERE a.task_id = ?1 AND a.expires_at > ?2 AND {COMMAND_KIND}"
        );
        let Some(cursor) = after else {
            // Use the original receipt time for latest. History retains all stored rows.
            // Round the safe millisecond value up to seconds to avoid overflow.
            let clock_filter = if latest {
                format!("AND a.received_at >= ({COMPLETED_AT} + 999) / 1000 - {CLOCK_TOLERANCE}")
            } else {
                String::new()
            };
            return self.query(
                &format!(
                    "{selection} {clock_filter} ORDER BY {COMPLETED_AT} DESC, a.sequence DESC LIMIT ?3"
                ),
                &[json!(id), json!(self.req.now), json!(limit)],
            );
        };
        let anchor = self
            .query(
                &format!(
                    "SELECT {COMPLETED_AT} AS completed_at_ms, a.sequence FROM task_actions a
                      WHERE a.task_id = ?1 AND a.expires_at > ?2 AND a.cursor = ?3 AND {COMMAND_KIND}"
                ),
                &[json!(id), json!(self.req.now), json!(cursor)],
            )?
            .pop()
            .ok_or_else(resync)?;

        // Seek the rest of the tie group and then older timestamps. Two ranges
        // let SQLite use the sequence bound even if many events share a timestamp.
        let completed_at = &anchor["completed_at_ms"];
        let mut rows = self.query(
            &format!(
                "{selection} AND {COMPLETED_AT} = ?4 AND a.sequence < ?5
                  ORDER BY a.sequence DESC LIMIT ?3"
            ),
            &[
                json!(id),
                json!(self.req.now),
                json!(limit),
                completed_at.clone(),
                anchor["sequence"].clone(),
            ],
        )?;
        let remaining = limit - rows.len() as i64;
        if remaining > 0 {
            rows.extend(self.query(
                &format!(
                    "{selection} AND {COMPLETED_AT} < ?4
                      ORDER BY {COMPLETED_AT} DESC, a.sequence DESC LIMIT ?3"
                ),
                &[
                    json!(id),
                    json!(self.req.now),
                    json!(remaining),
                    completed_at.clone(),
                ],
            )?);
        }
        Ok(rows)
    }
}

fn command_record(row: &Value, graph_id: &str) -> Result<Value, Failure> {
    let run_id = row["run_id"].as_str().ok_or_else(Failure::internal)?;
    let event_id = row["event_id"].as_str().ok_or_else(Failure::internal)?;
    let generation = row["generation"].as_str().ok_or_else(Failure::internal)?;
    let mut record = serde_json::from_str::<serde_json::Map<String, Value>>(
        row["payload"].as_str().ok_or_else(Failure::internal)?,
    )
    .map_err(|_| Failure::internal())?;
    record.insert(
        "@id".into(),
        json!(format!("{graph_id}:{run_id}:{event_id}")),
    );
    record.insert("@type".into(), json!("CommandExecution"));
    record.insert("run_id".into(), json!(run_id));
    record.insert("event_id".into(), json!(event_id));
    record.insert("generation".into(), json!(generation));
    Ok(Value::Object(record))
}
