use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::rdf::packing::{MAX_PART_BYTES, MAX_PART_STATEMENTS};

use super::rdf_index::IndexBudget;
use crate::{Failure, Operation};

#[derive(Deserialize)]
struct Backfill {
    id: i64,
    destination: String,
    source: String,
    version: i64,
    next_part: usize,
    byte_offset: usize,
}

const MAX_DISCOVERED_BACKFILLS: i64 = 4096;

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Stall {
    StorageQuota,
    SourceFailed,
    NoProgress,
}

impl Operation<'_> {
    // Advance at most one source part per successful RDF mutation. The cursor
    // and each batch commit together using the host's project transaction.
    pub(super) fn advance_rdf_backfill(&self) -> Result<(), Failure> {
        self.discover_rdf_backfill()?;
        let Some(row) = self.query(
            "SELECT id,destination,source,version,next_part,byte_offset FROM rdf_backfill_pending
             WHERE failure IS NULL ORDER BY id LIMIT 1", &[],
        )?.pop() else {
            return Ok(());
        };
        self.advance_rdf_backfill_row(row, IndexBudget::Normal)
            .map(|_| ())
    }

    pub(super) fn advance_exact_rdf_backfill(
        &self,
        binding: &[Value; 3],
        budget: IndexBudget,
    ) -> Result<Option<Stall>, Failure> {
        let cursor = || {
            self.query(
            "SELECT id,destination,source,version,next_part,byte_offset,failure IS NOT NULL AS failed
             FROM rdf_backfill_pending WHERE destination=?1 AND source=?2 AND version=?3",
            binding,
        ).map(|mut rows| rows.pop())
        };
        let row = match cursor()? {
            Some(row) => row,
            None => {
                self.query(
                    "INSERT INTO rdf_backfill_pending(destination,source,version) VALUES(?1,?2,?3)",
                    binding,
                )?;
                cursor()?.ok_or_else(Failure::internal)?
            }
        };
        if row["failed"] == 1 {
            return Ok(Some(Stall::SourceFailed));
        }
        let before = (row["next_part"].clone(), row["byte_offset"].clone());
        if let Some(reason) = self.advance_rdf_backfill_row(row, budget)? {
            return Ok(Some(reason));
        }
        // Completion deletes the queue entry. A retained entry must move forward.
        Ok(cursor()?
            .filter(|r| r["next_part"] == before.0 && r["byte_offset"] == before.1)
            .map(|_| Stall::NoProgress))
    }

    fn advance_rdf_backfill_row(
        &self,
        row: Value,
        budget: IndexBudget,
    ) -> Result<Option<Stall>, Failure> {
        let work: Backfill = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        let key = [
            json!(work.destination),
            json!(work.source),
            json!(work.version),
        ];
        let Some(head) = self.query(
            "SELECT staged FROM import_graphs WHERE destination=?1 AND source=?2 AND version=?3",
            &key,
        )?.pop() else {
            return self.finish_rdf_backfill(work.id).map(|_| None);
        };
        let generated = format!(
            "{:x}",
            Sha256::digest(
                json!([
                    "RDF backfill revision",
                    work.id,
                    work.destination,
                    work.source,
                    work.version,
                ])
                .to_string()
            )
        );
        let indexed = self
            .query(
                "SELECT id,ready,transport_ready FROM rdf_index_revisions
             WHERE destination=?1 AND source=?2 AND version=?3",
                &key,
            )?
            .pop();
        if indexed.as_ref().is_some_and(|row| row["ready"] == 1) {
            return self.finish_rdf_backfill(work.id).map(|_| None);
        }
        let revision = indexed
            .as_ref()
            .and_then(|row| row["id"].as_str())
            .unwrap_or(&generated);
        let rebuild = indexed
            .as_ref()
            .is_some_and(|row| row["transport_ready"] == 1);
        let result = self.backfill_rdf_part(
            &work,
            revision,
            head["staged"] == 1,
            indexed.is_some(),
            rebuild,
            budget,
        );
        match result {
            Ok(stall) => Ok(stall),
            // Leave the current cursor available for retry after collection.
            Err(error) if error.status == 429 => Ok(Some(Stall::NoProgress)),
            Err(error) if error.status == 400 || error.status == 413 => {
                self.query(
                    "UPDATE rdf_index_revisions SET retired=1,ready=0,version=NULL
                     WHERE id=?1 AND transport_ready=0",
                    &[json!(revision)],
                )?;
                self.query(
                    "UPDATE rdf_backfill_pending SET failure=?2 WHERE id=?1",
                    &[json!(work.id), error.body["error"].clone()],
                )?;
                Ok(Some(Stall::SourceFailed))
            }
            Err(error) => Err(error),
        }
    }

    fn discover_rdf_backfill(&self) -> Result<(), Failure> {
        let Some(cursor) = self
            .query(
                "SELECT destination,source FROM rdf_backfill_scan WHERE singleton=1 AND finished=0
             AND (SELECT count(*) FROM rdf_backfill_pending)<?1",
                &[json!(MAX_DISCOVERED_BACKFILLS)],
            )?
            .pop()
        else {
            return Ok(());
        };
        let rows = self.query(
            "SELECT destination,source,version FROM import_graphs
             WHERE (destination,source)>(?1,?2) ORDER BY destination,source LIMIT 1",
            &[cursor["destination"].clone(), cursor["source"].clone()],
        )?;
        if let Some(head) = rows.into_iter().next() {
            self.query(
                "INSERT OR IGNORE INTO rdf_backfill_pending(destination,source,version)
                 SELECT ?1,?2,?3 WHERE NOT EXISTS (
                     SELECT 1 FROM rdf_index_revisions
                     WHERE destination=?1 AND source=?2 AND version=?3 AND ready=1
                 )",
                &[
                    head["destination"].clone(),
                    head["source"].clone(),
                    head["version"].clone(),
                ],
            )?;
            self.query(
                "UPDATE rdf_backfill_scan SET destination=?1,source=?2 WHERE singleton=1",
                &[head["destination"].clone(), head["source"].clone()],
            )?;
        } else {
            self.query(
                "UPDATE rdf_backfill_scan SET finished=1 WHERE singleton=1 AND finished=0",
                &[],
            )?;
        }
        Ok(())
    }

    fn backfill_rdf_part(
        &self,
        work: &Backfill,
        revision: &str,
        staged: bool,
        exists: bool,
        rebuild: bool,
        budget: IndexBudget,
    ) -> Result<Option<Stall>, Failure> {
        let args = [
            json!(work.destination),
            json!(work.source),
            json!(work.version),
            json!(work.next_part),
            json!(work.byte_offset),
            json!(MAX_PART_BYTES),
        ];
        let invalid = || Failure::bad_request("RDF backfill source failed parity verification");
        let (turtle, done) = if rebuild || staged {
            // Fetch bytes as text-free hex so a damaged stored encoding cannot
            // make the host SQL adapter fail an unrelated authoritative write.
            let row = if rebuild {
                self.query(
                    "SELECT revision.parts,data.digest IS NOT NULL AS present,
                            hex(substr(CAST(data.turtle AS BLOB),1,?3)) AS chunk
                     FROM rdf_index_revisions revision
                     LEFT JOIN rdf_index_parts part ON part.revision=revision.id AND part.part=?2
                     LEFT JOIN rdf_part_content data ON data.digest=part.digest WHERE revision.id=?1",
                    &[json!(revision),json!(work.next_part),json!(MAX_PART_BYTES+1)],
                )?
            } else {
                self.query(
                    "SELECT p.parts,coalesce(data.part,prepared.part) IS NOT NULL AS present,
                            hex(substr(CAST(coalesce(data.turtle,prepared.turtle) AS BLOB),1,?5)) AS chunk
                     FROM rdf_publications p LEFT JOIN rdf_publication_parts data
                     ON data.destination=p.destination AND data.source=p.source
                        AND data.version=p.version AND data.part=?4
                     LEFT JOIN rdf_transfer_payload_parts prepared ON prepared.stage_id=p.payload_stage
                        AND prepared.part=?4
                     WHERE p.destination=?1 AND p.source=?2 AND p.version=?3",
                    &[args[0].clone(),args[1].clone(),args[2].clone(),args[3].clone(),json!(MAX_PART_BYTES+1)],
                )?
            }.pop().ok_or_else(invalid)?;
            let count = row["parts"].as_u64().ok_or_else(invalid)? as usize;
            if count == 0 {
                (String::new(), true)
            } else {
                if row["present"] != 1 {
                    return Err(invalid());
                }
                let chunk = decode_chunk(row["chunk"].as_str().ok_or_else(invalid)?)
                    .filter(|part| !part.is_empty())
                    .ok_or_else(invalid)?;
                let part = String::from_utf8(chunk).map_err(|_| invalid())?;
                (part, work.next_part + 1 == count)
            }
        } else {
            let row = self
                .query(
                    "SELECT hex(substr(CAST(document AS BLOB),?5+1,?6)) AS chunk,
                 length(CAST(document AS BLOB)) AS bytes FROM import_graphs
                 WHERE destination=?1 AND source=?2 AND version=?3",
                    &args,
                )?
                .pop()
                .ok_or_else(invalid)?;
            let chunk =
                decode_chunk(row["chunk"].as_str().ok_or_else(invalid)?).ok_or_else(invalid)?;
            let part = inline_backfill_part(&chunk)?;
            let end = part.len();
            let content = String::from_utf8(part.to_vec()).map_err(|_| invalid())?;
            (
                content,
                row["bytes"].as_u64() == Some((work.byte_offset + end) as u64),
            )
        };
        let statements = turtle.bytes().filter(|byte| *byte == b'\n').count();
        if !turtle.is_empty()
            && (turtle.len() > MAX_PART_BYTES
                || statements == 0
                || statements > MAX_PART_STATEMENTS)
        {
            return Err(Failure::new(
                413,
                "RDF backfill part exceeds processing limits",
            ));
        }
        // A transport-ready revision already reserves both bytes and assertions.
        // Check new storage before inserting even the first revision row.
        if !rebuild && !self.rdf_index_has_capacity(budget, !exists, turtle.len(), statements)? {
            return Ok(Some(Stall::StorageQuota));
        }
        if !exists {
            self.create_rdf_index(
                budget,
                revision,
                None,
                &work.destination,
                &work.source,
                Some(work.version),
            )?;
        }
        if !turtle.is_empty() {
            if rebuild {
                self.rebuild_rdf_assertions(revision, work.next_part, &turtle, statements)?;
            } else {
                let triples = super::rdf_index::parse_rdf_part(&turtle, statements)?;
                self.store_rdf_index_part(revision, work.next_part, &turtle, &triples)?;
            }
            self.verify_rdf_index_part(revision, work.next_part, &turtle)?;
        }
        if done {
            self.query(
                "UPDATE rdf_index_revisions SET ready=1,transport_ready=1,parts=?2 WHERE id=?1",
                &[
                    json!(revision),
                    json!(work.next_part + usize::from(!turtle.is_empty())),
                ],
            )?;
            self.finish_rdf_backfill(work.id)?;
        } else {
            self.query(
                "UPDATE rdf_backfill_pending SET next_part=next_part+1,byte_offset=byte_offset+?2
                 WHERE id=?1",
                &[json!(work.id), json!(turtle.len())],
            )?;
        }
        Ok(None)
    }

    fn finish_rdf_backfill(&self, id: i64) -> Result<(), Failure> {
        self.query("DELETE FROM rdf_backfill_pending WHERE id=?1", &[json!(id)])?;
        Ok(())
    }
}

pub(super) fn inline_backfill_part(remaining: &[u8]) -> Result<&[u8], Failure> {
    let window = &remaining[..remaining.len().min(MAX_PART_BYTES)];
    let end = window
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'\n')
        .take(MAX_PART_STATEMENTS)
        .last()
        .map_or(0, |(index, _)| index + 1);
    if end == 0 && !window.is_empty() {
        return Err(Failure::new(
            413,
            "RDF backfill statement exceeds part limit",
        ));
    }
    Ok(&window[..end])
}

pub(super) fn decode_chunk(encoded: &str) -> Option<Vec<u8>> {
    encoded
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            if pair.len() != 2 {
                return None;
            }
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect()
}
