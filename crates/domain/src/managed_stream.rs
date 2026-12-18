//! Persistent authenticated transport for producer-signed task event references.

mod replay;
mod retirement;

use retirement::retired_generation;

use serde_json::json;
use tixology_identity::{
    managed_authority::valid_principal,
    managed_stream::{Error, MAX_SIGNED_BYTES, SignedCheckpoint, SignedEvent},
};
use tixology_workflow::managed_events::MAX_STREAM_RECORDS;

use crate::{
    Db, Failure, Operation, PoolEvidence, Reply,
    authority::{READ, WRITE, permitted_for},
    forest::not_found,
};

const MAX_GENERATION_RECORDS: i64 = MAX_STREAM_RECORDS as i64;
const MAX_UNCHECKPOINTED: i64 = 256;
const MAX_PROJECT_STREAMS: i64 = 128;

#[derive(serde::Deserialize)]
struct Head {
    generation: i64,
    archived: i64,
    head: i64,
    floor: i64,
    checkpoint: Option<String>,
    checkpoint_digest: Option<String>,
}

pub fn authorize_managed_stream_read(
    db: &dyn Db,
    principal: &str,
    task: &str,
    publisher: &str,
    generation: u64,
    now: i64,
    evidence: Option<&PoolEvidence>,
) -> Result<(), Failure> {
    if !valid_principal(publisher) || !(1..=i64::MAX as u64).contains(&generation) {
        return Err(Failure::bad_request("invalid managed stream selector"));
    }
    authorize_reader(db, principal, task, publisher, now, evidence)?;
    let current = read_head(db, task, publisher)?;
    let expected = match current {
        Some(head) => Some(head.generation),
        None => retired_generation(db, task, publisher)?
            .unwrap_or(0)
            .checked_add(1),
    };
    if expected != Some(generation as i64) {
        return Err(not_found());
    }
    Ok(())
}

fn authorize_reader(
    db: &dyn Db,
    principal: &str,
    task: &str,
    publisher: &str,
    now: i64,
    evidence: Option<&PoolEvidence>,
) -> Result<(), Failure> {
    let path = task_path(db, task)?;
    if revoked(db, principal)? || !crate::watch::task_readable(db, principal, &path, now, evidence)?
    {
        return Err(not_found());
    }
    authorize_publisher(db, publisher, &path, now)
}

fn task_path(db: &dyn Db, task: &str) -> Result<String, Failure> {
    tixology::validate_id(task).map_err(|_| not_found())?;
    db.query(
        "SELECT path FROM nodes WHERE id=?1 AND substr(path,1,6)='/task/'",
        &[json!(task)],
    )
    .map_err(|_| Failure::internal())?
    .pop()
    .and_then(|row| row["path"].as_str().map(str::to_owned))
    .ok_or_else(not_found)
}

fn revoked(db: &dyn Db, principal: &str) -> Result<bool, Failure> {
    db.query(
        "SELECT 1 FROM revoked_keys WHERE principal=?1",
        &[json!(principal)],
    )
    .map(|rows| !rows.is_empty())
    .map_err(|_| Failure::internal())
}

fn authorize_publisher(db: &dyn Db, publisher: &str, path: &str, now: i64) -> Result<(), Failure> {
    if revoked(db, publisher)?
        || !permitted_for(db, now, publisher, "task", path, READ)?
        || !permitted_for(db, now, publisher, "task", path, WRITE)?
    {
        return Err(not_found());
    }
    Ok(())
}

fn read_head(db: &dyn Db, task: &str, publisher: &str) -> Result<Option<Head>, Failure> {
    db.query(
        "SELECT generation,archived,head,floor,checkpoint,checkpoint_digest FROM managed_task_streams
         WHERE task_id=?1 AND publisher=?2",
        &[json!(task), json!(publisher)],
    )
    .map_err(|_| Failure::internal())?
    .pop()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .transpose()
}

fn wire_failure(error: Error) -> Failure {
    match error {
        Error::Claim => Failure::bad_request("invalid managed stream claim"),
        Error::Signature => Failure::new(401, "invalid managed stream signature"),
    }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn digest_hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Operation<'_> {
    fn check_managed_stream_request(&self) -> Result<(), Failure> {
        if self.req.valid_until < self.req.now {
            return Err(Failure::new(401, "authentication event expired"));
        }
        Ok(())
    }

    fn require_managed_publisher(
        &self,
        task: &str,
        signed_task: &str,
        project: &str,
        publisher: &str,
    ) -> Result<(), Failure> {
        if task != signed_task || project != self.project || publisher != self.req.principal {
            return Err(not_found());
        }
        authorize_publisher(self.db, publisher, &task_path(self.db, task)?, self.req.now)
    }

    fn wake_managed_stream(
        &self,
        task: &str,
        publisher: &str,
        generation: i64,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT OR IGNORE INTO managed_stream_watch_dirty(task_id,publisher,generation) VALUES(?1,?2,?3)",
            &[json!(task), json!(publisher), json!(generation)],
        )?;
        Ok(())
    }

    pub(super) fn publish_managed_stream_event(&self, task: &str) -> Result<Reply, Failure> {
        self.check_managed_stream_request()?;
        if self.req.body.len() > MAX_SIGNED_BYTES {
            return Err(Failure::new(413, "managed stream event exceeds size limit"));
        }
        let event: SignedEvent = self.parse()?;
        let record = &event.record;
        let digest = event.verify().map_err(wire_failure)?;
        self.require_managed_publisher(task, &record.task, &record.project, &record.publisher)?;
        let publisher = &record.publisher;
        let generation = record.generation as i64;
        let sequence = record.sequence as i64;
        let current = read_head(self.db, task, publisher)?;
        if let Some(current) = &current
            && generation == current.generation
            && sequence <= current.head
        {
            let prior = self
                .query(
                    "SELECT digest,operation_key FROM managed_task_stream_events
                 WHERE task_id=?1 AND publisher=?2 AND sequence=?3",
                    &[json!(task), json!(publisher), json!(sequence)],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            if prior["digest"] != digest_hex(&digest)
                || prior["operation_key"] != record.operation_key
            {
                return Err(conflict("managed stream sequence already used"));
            }
            return Ok(Reply {
                status: 200,
                body: json!({"digest":digest,"duplicate":true,"sequence":sequence}),
            });
        }

        let now = u64::try_from(self.now_micros / 1000).map_err(|_| Failure::internal())?;
        if now >= record.expires_at {
            return Err(Failure::new(401, "managed stream event expired"));
        }
        let (head, floor) = match &current {
            None => {
                let prior = retired_generation(self.db, task, publisher)?.unwrap_or(0);
                if prior.checked_add(1) != Some(generation) {
                    return Err(conflict("managed stream generation is not available"));
                }
                (0, 0)
            }
            Some(current) if generation == current.generation => (current.head, current.floor),
            Some(current)
                if current.generation.checked_add(1) == Some(generation)
                    && current.head > 0
                    && current.head == current.floor =>
            {
                (0, 0)
            }
            _ => return Err(conflict("managed stream generation is not available")),
        };
        if head.checked_add(1) != Some(sequence) {
            return Err(conflict("managed stream sequence gap"));
        }
        if sequence > MAX_GENERATION_RECORDS || sequence - floor > MAX_UNCHECKPOINTED {
            return Err(Failure::new(
                429,
                "managed stream capacity reached; checkpoint or rotate",
            ));
        }
        if current.as_ref().is_none_or(|head| head.archived != 0) {
            let count = self
                .query(
                    "SELECT count(*) AS size FROM managed_task_streams WHERE archived=0",
                    &[],
                )?
                .pop()
                .and_then(|row| row["size"].as_i64())
                .ok_or_else(Failure::internal)?;
            if count >= MAX_PROJECT_STREAMS {
                return Err(Failure::new(429, "managed stream project capacity reached"));
            }
        }
        if head != 0 && !self.query(
            "SELECT 1 FROM managed_task_stream_events WHERE task_id=?1 AND publisher=?2 AND operation_key=?3",
            &[json!(task), json!(publisher), json!(record.operation_key)],
        )?.is_empty() {
            return Err(conflict("managed stream operation key already used"));
        }

        self.consume_event()?;
        if current.is_none() {
            self.query(
                "INSERT INTO managed_task_streams(task_id,publisher,generation,head,floor) VALUES(?1,?2,?3,?4,0)",
                &[json!(task), json!(publisher), json!(generation), json!(sequence)],
            )?;
        } else if let Some(current) = &current
            && current.generation != generation
        {
            self.preserve_stream_checkpoint(task, publisher, current)?;
            self.query(
                "DELETE FROM managed_task_stream_events WHERE task_id=?1 AND publisher=?2",
                &[json!(task), json!(publisher)],
            )?;
            self.query(
                "UPDATE managed_task_streams SET generation=?3,head=?4,floor=0,archived=0,checkpoint=NULL,checkpoint_digest=NULL
                 WHERE task_id=?1 AND publisher=?2",
                &[json!(task), json!(publisher), json!(generation), json!(sequence)],
            )?;
            self.wake_managed_stream(task, publisher, current.generation)?;
        } else {
            self.query(
                "UPDATE managed_task_streams SET head=?3,archived=0 WHERE task_id=?1 AND publisher=?2",
                &[json!(task), json!(publisher), json!(sequence)],
            )?;
        }
        self.query(
            "INSERT INTO managed_task_stream_events(task_id,publisher,sequence,operation_key,digest,event)
             VALUES(?1,?2,?3,?4,?5,?6)",
            &[
                json!(task), json!(publisher), json!(sequence), json!(record.operation_key), json!(digest_hex(&digest)),
                json!(serde_json::to_string(&event).map_err(|_| Failure::internal())?),
            ],
        )?;
        self.wake_managed_stream(task, publisher, generation)?;
        Ok(Reply {
            status: 200,
            body: json!({"digest":digest,"duplicate":false,"sequence":sequence}),
        })
    }

    pub(super) fn publish_managed_stream_checkpoint(&self, task: &str) -> Result<Reply, Failure> {
        self.check_managed_stream_request()?;
        if self.req.body.len() > MAX_SIGNED_BYTES {
            return Err(Failure::new(
                413,
                "managed stream checkpoint exceeds size limit",
            ));
        }
        let checkpoint: SignedCheckpoint = self.parse()?;
        let record = &checkpoint.checkpoint;
        let digest = digest_hex(&checkpoint.verify().map_err(wire_failure)?);
        self.require_managed_publisher(task, &record.task, &record.project, &record.publisher)?;
        let publisher = &record.publisher;
        let generation = record.generation as i64;
        let sequence = record.sequence as i64;
        let head = read_head(self.db, task, publisher)?
            .filter(|head| head.generation == generation)
            .ok_or_else(not_found)?;
        if sequence == head.floor && head.checkpoint_digest.as_deref() == Some(&digest) {
            return Ok(Reply {
                status: 200,
                body: json!({"sequence":sequence,"duplicate":true}),
            });
        }
        if sequence <= head.floor || sequence > head.head {
            return Err(conflict(
                "managed stream checkpoint is outside the retained prefix",
            ));
        }
        let anchor = self
            .query(
                "SELECT digest FROM managed_task_stream_events
             WHERE task_id=?1 AND publisher=?2 AND sequence=?3",
                &[json!(task), json!(publisher), json!(sequence)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if anchor["digest"] != digest_hex(&record.head_digest) {
            return Err(conflict(
                "managed stream checkpoint does not match its head",
            ));
        }
        self.consume_event()?;
        self.query(
            "UPDATE managed_task_streams SET floor=?3,checkpoint=?4,checkpoint_digest=?5
             WHERE task_id=?1 AND publisher=?2",
            &[
                json!(task),
                json!(publisher),
                json!(sequence),
                json!(serde_json::to_string(&checkpoint).map_err(|_| Failure::internal())?),
                json!(digest),
            ],
        )?;
        self.query(
            "UPDATE managed_task_stream_events SET event=NULL
             WHERE task_id=?1 AND publisher=?2 AND sequence>?3 AND sequence<=?4",
            &[
                json!(task),
                json!(publisher),
                json!(head.floor),
                json!(sequence),
            ],
        )?;
        self.wake_managed_stream(task, publisher, generation)?;
        Ok(Reply {
            status: 200,
            body: json!({"sequence":sequence,"duplicate":false}),
        })
    }
}
