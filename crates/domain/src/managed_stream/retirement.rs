use serde::Deserialize;
use serde_json::json;
use tixology_identity::{managed_authority::valid_principal, managed_stream::SignedCheckpoint};

use super::{Head, authorize_publisher, authorize_reader, conflict, read_head, revoked, task_path};
use crate::{Db, Failure, Operation, Reply, forest::not_found};

const MAX_ARCHIVED_STREAMS: i64 = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retirement {
    publisher: String,
    generation: i64,
}

pub(super) fn retired_generation(
    db: &dyn Db,
    task: &str,
    publisher: &str,
) -> Result<Option<i64>, Failure> {
    db.query(
        "SELECT generation FROM managed_stream_retirements WHERE task_id=?1 AND publisher=?2",
        &[json!(task), json!(publisher)],
    )
    .map_err(|_| Failure::internal())?
    .pop()
    .map(|row| row["generation"].as_i64().ok_or_else(Failure::internal))
    .transpose()
}

impl Operation<'_> {
    pub(crate) fn managed_stream_head(&self, task: &str) -> Result<Reply, Failure> {
        self.check_managed_stream_request()?;
        let publisher = self
            .req
            .route
            .split_once("?publisher=")
            .map(|(_, key)| key)
            .filter(|key| valid_principal(key))
            .filter(|_| self.req.body.is_empty())
            .ok_or_else(|| Failure::bad_request("invalid managed stream head query"))?;
        authorize_reader(
            self.db,
            &self.req.principal,
            task,
            publisher,
            self.req.now,
            self.evidence,
        )?;
        let mut body = match read_head(self.db, task, publisher)? {
            Some(head) => {
                json!({"generation":head.generation,"head":head.head,"floor":head.floor,"retired":false})
            }
            None => {
                let retired = retired_generation(self.db, task, publisher)?;
                let generation = retired.unwrap_or(0).checked_add(1);
                json!({"generation":generation,"head":0,"floor":0,"retired":retired.is_some()})
            }
        };
        if let Some(row) = self.query(
            "SELECT generation,checkpoint FROM managed_stream_retirements WHERE task_id=?1 AND publisher=?2",
            &[json!(task), json!(publisher)],
        )?.pop() {
            let checkpoint = row["checkpoint"].as_str().ok_or_else(Failure::internal)?;
            let signed: SignedCheckpoint =
                serde_json::from_str(checkpoint).map_err(|_| Failure::internal())?;
            let record = &signed.checkpoint;
            if record.project != self.project || record.task != task || record.publisher != publisher
                || Some(record.generation as i64) != row["generation"].as_i64() || signed.verify().is_err()
            {
                return Err(Failure::internal());
            }
            body["prior_checkpoint"] = json!(signed);
        }
        Ok(Reply { status: 200, body })
    }

    pub(crate) fn retire_managed_stream(&self, task: &str) -> Result<Reply, Failure> {
        self.check_managed_stream_request()?;
        if self.req.principal != self.req.operator || revoked(self.db, &self.req.principal)? {
            return Err(Failure::forbidden());
        }
        if self.req.body.len() > 512 {
            return Err(Failure::new(
                413,
                "managed stream retirement exceeds size limit",
            ));
        }
        let input: Retirement = self.parse()?;
        if !valid_principal(&input.publisher) || input.generation <= 0 {
            return Err(Failure::bad_request("invalid managed stream retirement"));
        }
        let publisher = &input.publisher;
        let head = read_head(self.db, task, publisher)?.ok_or_else(not_found)?;
        if head.generation != input.generation {
            return Err(conflict(
                "managed stream retirement requires the current generation",
            ));
        }
        if head.head == 0 || head.head != head.floor {
            let authority = task_path(self.db, task)
                .and_then(|path| authorize_publisher(self.db, publisher, &path, self.req.now));
            match authority {
                Err(error) if error.status == 404 => {}
                Err(error) => return Err(error),
                Ok(()) => return Err(conflict("active stream must be fully checkpointed")),
            }
            if head.archived == 0 {
                let rows = self.query(
                    "SELECT count(*) AS size FROM managed_task_streams WHERE archived=1",
                    &[],
                )?;
                let count = rows
                    .first()
                    .and_then(|row| row["size"].as_i64())
                    .ok_or_else(Failure::internal)?;
                if count >= MAX_ARCHIVED_STREAMS {
                    return Err(Failure::new(429, "managed stream archive capacity reached"));
                }
                self.consume_event()?;
                self.query(
                    "UPDATE managed_task_streams SET archived=1 WHERE task_id=?1 AND publisher=?2",
                    &[json!(task), json!(publisher)],
                )?;
                self.wake_managed_stream(task, publisher, head.generation)?;
            }
            return Ok(Reply {
                status: 200,
                body: json!({"archived":true,"generation":head.generation}),
            });
        }
        self.consume_event()?;
        self.preserve_stream_checkpoint(task, publisher, &head)?;
        let selector = [json!(task), json!(publisher)];
        self.query(
            "DELETE FROM managed_task_stream_events WHERE task_id=?1 AND publisher=?2",
            &selector,
        )?;
        self.query(
            "DELETE FROM managed_task_streams WHERE task_id=?1 AND publisher=?2",
            &selector,
        )?;
        self.wake_managed_stream(task, publisher, head.generation)?;
        Ok(Reply {
            status: 200,
            body: json!({"retired":true,"generation":head.generation}),
        })
    }

    pub(super) fn preserve_stream_checkpoint(
        &self,
        task: &str,
        publisher: &str,
        head: &Head,
    ) -> Result<(), Failure> {
        let checkpoint = head.checkpoint.as_ref().ok_or_else(Failure::internal)?;
        self.query(
            "INSERT INTO managed_stream_retirements(task_id,publisher,generation,checkpoint)
             VALUES(?1,?2,?3,?4) ON CONFLICT(task_id,publisher) DO UPDATE
             SET generation=excluded.generation,checkpoint=excluded.checkpoint",
            &[
                json!(task),
                json!(publisher),
                json!(head.generation),
                json!(checkpoint),
            ],
        )?;
        Ok(())
    }
}
