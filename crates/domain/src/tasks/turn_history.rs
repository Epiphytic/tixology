use std::io;

use super::{Failure, MAX_SAFE_INTEGER, Operation, READ, Value, json, not_found, tree};

const PAGE_SIZE: usize = 20;
const MAX_TAIL: u32 = 100;
const MAX_TAIL_BYTES: usize = 8 * 1024 * 1024;
const SELECT: &str = "SELECT rowid AS sequence, kind, task_id, owner, claim_id, turn_id,
    comment, state, recorded_at, generation, artifact_head, revision FROM task_turn_updates";

#[derive(Default)]
struct Query {
    after: i64,
    latest: Option<u32>,
    turns_only: bool,
}

impl Query {
    fn parse(route: &str) -> Result<Self, Failure> {
        let Some((_, query)) = route.split_once('?') else {
            return Ok(Self::default());
        };
        let invalid = || {
            Failure::bad_request(
                "turns accepts a numeric after cursor and optional latest from 1 to 100 with kind=turn_update",
            )
        };
        let mut result = Self::default();
        let mut saw_after = false;
        for field in query.split('&') {
            match field.split_once('=') {
                Some(("after", value)) if !saw_after => {
                    result.after = value
                        .parse()
                        .ok()
                        .filter(|value| (0..=MAX_SAFE_INTEGER).contains(value))
                        .ok_or_else(invalid)?;
                    saw_after = true;
                }
                Some(("latest", value)) if result.latest.is_none() => {
                    result.latest = Some(
                        value
                            .parse()
                            .ok()
                            .filter(|value| (1..=MAX_TAIL).contains(value))
                            .ok_or_else(invalid)?,
                    );
                }
                Some(("kind", "turn_update")) if !result.turns_only => result.turns_only = true,
                _ => return Err(invalid()),
            }
        }
        if result.turns_only && result.latest.is_none() {
            return Err(invalid());
        }
        Ok(result)
    }
}

impl Operation<'_> {
    pub(crate) fn list_turn_updates(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let query = Query::parse(&self.req.route)?;
        if let Some(limit) = query.latest {
            return self.turn_tail(id, query.after, limit, query.turns_only);
        }
        let mut updates = self.query(
            &format!("{SELECT} WHERE task_id = ?1 AND rowid > ?2 ORDER BY rowid LIMIT ?3"),
            &[json!(id), json!(query.after), json!(PAGE_SIZE + 1)],
        )?;
        let more = updates.len() > PAGE_SIZE;
        if more {
            updates.pop();
        }
        let cursor = sequence(updates.last(), query.after)?;
        let next = more.then_some(cursor);
        project_review_fields(&mut updates)?;
        Ok(json!({"updates":updates, "cursor":cursor, "next_cursor":next}))
    }

    fn turn_tail(
        &self,
        id: &str,
        after: i64,
        limit: u32,
        turns_only: bool,
    ) -> Result<Value, Failure> {
        let (mut updates, cursor) = if turns_only {
            // Establish the watermark first, then stay inside it. The partial
            // index skips comments even when the newest turn report is old.
            let watermark = self.query(
                "SELECT rowid AS sequence FROM task_turn_updates
                 WHERE task_id = ?1 AND rowid > ?2 ORDER BY rowid DESC LIMIT 1",
                &[json!(id), json!(after)],
            )?;
            let cursor = sequence(watermark.first(), after)?;
            (
                self.query(
                    &format!(
                        "{SELECT} WHERE task_id = ?1 AND kind = 'turn_update'
                              AND rowid > ?2 AND rowid <= ?3 ORDER BY rowid DESC LIMIT ?4"
                    ),
                    &[json!(id), json!(after), json!(cursor), json!(limit)],
                )?,
                cursor,
            )
        } else {
            let updates = self.query(
                &format!("{SELECT} WHERE task_id = ?1 AND rowid > ?2 ORDER BY rowid DESC LIMIT ?3"),
                &[json!(id), json!(after), json!(limit)],
            )?;
            let cursor = sequence(updates.first(), after)?;
            (updates, cursor)
        };
        updates.reverse();
        project_review_fields(&mut updates)?;
        let kind = turns_only.then_some("turn_update");
        let reply = json!({"mode":"latest", "kind":kind, "updates":updates,
                           "cursor":cursor, "next_cursor":null});
        serde_json::to_writer(SizeLimit(MAX_TAIL_BYTES), &reply).map_err(|_| {
            Failure::new(
                413,
                "latest turn history exceeds the response limit; request fewer updates",
            )
        })?;
        Ok(reply)
    }
}

fn sequence(update: Option<&Value>, after: i64) -> Result<i64, Failure> {
    match update {
        Some(last) => last["sequence"]
            .as_i64()
            .filter(|sequence| (after + 1..=MAX_SAFE_INTEGER).contains(sequence))
            .ok_or_else(Failure::internal),
        None => Ok(after),
    }
}

fn project_review_fields(updates: &mut [Value]) -> Result<(), Failure> {
    for update in updates {
        let fields = update.as_object_mut().ok_or_else(Failure::internal)?;
        let generation = fields.remove("generation");
        let artifact_head = fields.remove("artifact_head");
        if generation.as_ref().is_some_and(Value::is_string) {
            fields.insert(
                "review_ready".into(),
                json!({"generation":generation, "artifact_head":artifact_head}),
            );
        } else {
            fields.remove("revision");
        }
    }
    Ok(())
}

struct SizeLimit(usize);

impl io::Write for SizeLimit {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("history response byte limit"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_tail_query_rejects_duplicate_fields_and_out_of_range_limits() {
        for query in [
            "after=0&after=1",
            "latest=1&latest=2",
            "latest=1&kind=turn_update&kind=turn_update",
            "kind=turn_update",
            "after=0&kind=turn_update",
            "latest=0",
            "latest=-1",
            "latest=101",
            "latest=4294967296",
        ] {
            let error = Query::parse(&format!("/tasks/ticket/turns?{query}"))
                .err()
                .expect(query);
            assert_eq!(error.status, 400, "{query}");
        }
    }

    #[test]
    fn turn_tail_query_accepts_both_limit_boundaries_and_legacy_after() {
        for limit in [1, MAX_TAIL] {
            let query = Query::parse(&format!(
                "/tasks/ticket/turns?latest={limit}&after=42&kind=turn_update"
            ))
            .unwrap();
            assert_eq!(query.latest, Some(limit));
            assert_eq!(query.after, 42);
            assert!(query.turns_only);
        }
        let query = Query::parse("/tasks/ticket/turns?after=42").unwrap();
        assert_eq!(query.latest, None);
        assert_eq!(query.after, 42);
        assert!(!query.turns_only);
    }
}
