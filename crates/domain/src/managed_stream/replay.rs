use sha2::{Digest, Sha256};
use tixology_identity::managed_stream::{SignedCheckpoint, SignedEvent};
use tixology_workflow::managed_events::MAX_PAGE_RECORDS;

use super::{authorize_managed_stream_read, digest_hex, read_head};
use crate::{Failure, Operation, Reply, forest::not_found};
use serde_json::json;

const MAX_PAGE: i64 = (MAX_PAGE_RECORDS / 4) as i64;
const DEFAULT_PAGE: i64 = 32;

struct Selection<'a> {
    publisher: &'a str,
    generation: u64,
    cursor: Option<&'a str>,
    limit: i64,
}

impl<'a> Selection<'a> {
    fn parse(route: &'a str) -> Result<Self, Failure> {
        let invalid = || Failure::bad_request("invalid managed stream query");
        let (_, query) = route.split_once('?').ok_or_else(invalid)?;
        if query.len() > 512 {
            return Err(invalid());
        }
        let mut publisher = None;
        let mut generation = None;
        let mut cursor = None;
        let mut limit = None;
        for item in query.split('&') {
            let (name, value) = item.split_once('=').ok_or_else(invalid)?;
            match name {
                "publisher" if publisher.is_none() => publisher = Some(value),
                "generation" if generation.is_none() => {
                    generation = Some(number(value).ok_or_else(invalid)?)
                }
                "after" if cursor.is_none() => cursor = Some(value),
                "limit" if limit.is_none() => {
                    limit = Some(
                        number(value)
                            .filter(|n| (1..=MAX_PAGE).contains(n))
                            .ok_or_else(invalid)?,
                    )
                }
                _ => return Err(invalid()),
            }
        }
        Ok(Self {
            publisher: publisher.ok_or_else(invalid)?,
            generation: generation.ok_or_else(invalid)? as u64,
            cursor,
            limit: limit.unwrap_or(DEFAULT_PAGE),
        })
    }
}

struct CursorBinding(String);

impl CursorBinding {
    fn new(project: &str, principal: &str, task: &str, selection: &Selection<'_>) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"tixology-managed-stream-cursor-v1\0");
        hasher.update(
            json!([
                project,
                principal,
                task,
                selection.publisher,
                selection.generation
            ])
            .to_string(),
        );
        Self(digest_hex(&hasher.finalize().into()))
    }

    fn cursor(&self, after: i64) -> String {
        format!("v1.{after}.{}", self.0)
    }

    fn position(&self, raw: &str) -> Result<i64, Failure> {
        let invalid = || Failure::bad_request("invalid managed stream cursor for this scope");
        let mut fields = raw.split('.');
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some("v1"), Some(position), Some(binding), None) if binding == self.0 => {
                number(position).ok_or_else(invalid)
            }
            _ => Err(invalid()),
        }
    }
}

fn number(raw: &str) -> Option<i64> {
    let result = raw.parse::<i64>().ok()?;
    (result >= 0 && raw == result.to_string()).then_some(result)
}

impl Operation<'_> {
    pub(crate) fn replay_managed_stream(&self, task: &str) -> Result<Reply, Failure> {
        self.check_managed_stream_request()?;
        if !self.req.body.is_empty() {
            return Err(Failure::bad_request(
                "managed stream replay does not take a body",
            ));
        }
        let selection = Selection::parse(&self.req.route)?;
        authorize_managed_stream_read(
            self.db,
            &self.req.principal,
            task,
            selection.publisher,
            selection.generation,
            self.req.now,
            self.evidence,
        )?;
        let binding = CursorBinding::new(self.project, &self.req.principal, task, &selection);
        let position = selection
            .cursor
            .map(|cursor| binding.position(cursor))
            .transpose()?
            .unwrap_or(0);
        let current = read_head(self.db, task, selection.publisher)?;
        let (head, floor) = current
            .as_ref()
            .map_or((0, 0), |head| (head.head, head.floor));
        if position > head {
            return Err(Failure::bad_request(
                "managed stream cursor is ahead of the head",
            ));
        }
        if position < floor {
            let checkpoint: SignedCheckpoint = current
                .and_then(|head| head.checkpoint)
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .ok_or_else(Failure::internal)?;
            let signed = &checkpoint.checkpoint;
            if checkpoint.verify().is_err()
                || signed.sequence as i64 != floor
                || signed.project != self.project
                || signed.task != task
                || signed.publisher != selection.publisher
                || signed.generation != selection.generation
            {
                return Err(Failure::internal());
            }
            return Ok(Reply {
                status: 200,
                body: json!({
                    "type":"resync_required", "cursor":binding.cursor(floor),
                    "checkpoint":checkpoint, "events":[], "more":floor < head,
                }),
            });
        }
        let rows = self.query(
            "SELECT sequence,event FROM managed_task_stream_events
             WHERE task_id=?1 AND publisher=?2 AND sequence>?3 ORDER BY sequence LIMIT ?4",
            &[
                json!(task),
                json!(selection.publisher),
                json!(position),
                json!(selection.limit),
            ],
        )?;
        let failure = || Failure::new(409, "managed stream replay gap");
        if rows.len() as i64 != (head - position).min(selection.limit) {
            return Err(failure());
        }
        let mut latest = position;
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            latest += 1;
            if row["sequence"] != latest {
                return Err(failure());
            }
            let event: SignedEvent = row["event"]
                .as_str()
                .and_then(|raw| serde_json::from_str(raw).ok())
                .ok_or_else(failure)?;
            let record = &event.record;
            if record.sequence as i64 != latest
                || record.generation != selection.generation
                || record.publisher != selection.publisher
                || record.task != task
                || record.project != self.project
            {
                return Err(not_found());
            }
            events.push(event);
        }
        Ok(Reply {
            status: 200,
            body: json!({
                "type":"replay", "cursor":binding.cursor(latest), "events":events, "more":latest < head,
            }),
        })
    }
}
