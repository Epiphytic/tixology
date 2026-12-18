use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use tixology_identity::managed_stream::{EventKind, EventReference, SignedCheckpoint, SignedEvent};

use crate::{
    Error, HoldReason, MAX_FENCES, MAX_PAGE, MAX_PENDING, Pin, ReplayPage, Result, Router,
    RoutingContext,
    store::{encode, integer, raise_wake, status},
};

impl Router {
    /// Validate one signed-endpoint page against a separately supplied trusted
    /// context. A rejected page leaves cursor, inbox and wake unchanged and
    /// persists the reason for holding the route in the same transaction.
    pub fn apply_page(
        &mut self,
        page: &ReplayPage,
        context: &RoutingContext,
        now_ms: u64,
    ) -> Result<()> {
        let mut tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = status(&tx)?;
        if let Some(reason) = current.held {
            return Err(Error::Held(reason));
        }
        let outcome = if context == &self.pin.selector {
            let mut staged = tx.savepoint()?;
            let outcome = apply(&staged, &self.pin, page, current.sequence, now_ms);
            if outcome.is_ok() {
                staged.commit()?;
            } else {
                staged.rollback()?;
            }
            outcome
        } else {
            Err(Error::Held(HoldReason::Context))
        };
        if let Err(Error::Held(reason)) = outcome {
            tx.execute("UPDATE state SET held=?1", [encode(&reason)?])?;
            tx.commit()?;
            return Err(Error::Held(reason));
        }
        outcome?;
        tx.commit()?;
        Ok(())
    }
}

fn apply(
    conn: &Connection,
    pin: &Pin,
    page: &ReplayPage,
    mut position: u64,
    now_ms: u64,
) -> Result<()> {
    check_generation_sequence(position)?;
    let cursor = match page {
        ReplayPage::Replay {
            cursor,
            events,
            more,
        } => {
            if events.len() > MAX_PAGE || (*more && events.is_empty()) {
                return Err(Error::Held(HoldReason::InvalidPage));
            }
            let mut previous = None;
            for event in events {
                if previous
                    .is_some_and(|prev: u64| prev.checked_add(1) != Some(event.record.sequence))
                {
                    return Err(Error::Held(HoldReason::Gap));
                }
                position = ingest(conn, pin, event, position, now_ms)?;
                previous = Some(event.record.sequence);
            }
            cursor
        }
        ReplayPage::ResyncRequired {
            cursor,
            checkpoint,
            events,
            ..
        } => {
            if !events.is_empty() {
                return Err(Error::Held(HoldReason::InvalidPage));
            }
            position = resync(conn, pin, checkpoint, position)?;
            cursor
        }
    };
    if *cursor != cursor_for(pin, position) {
        return Err(Error::Held(HoldReason::InvalidPage));
    }
    conn.execute(
        "UPDATE state SET sequence=?1,cursor=?2",
        params![integer(position)?, cursor],
    )?;
    Ok(())
}

fn ingest(
    conn: &Connection,
    pin: &Pin,
    event: &SignedEvent,
    position: u64,
    now_ms: u64,
) -> Result<u64> {
    let record = &event.record;
    let digest = event
        .verify()
        .map_err(|_| Error::Held(HoldReason::InvalidPage))?;
    verify_scope(
        pin,
        &record.project,
        &record.task,
        &record.publisher,
        record.generation,
    )?;
    check_generation_sequence(record.sequence)?;
    let sequence = integer(record.sequence)?;
    if record.sequence <= position {
        if fence(conn, sequence)?.as_deref() == Some(&digest) {
            return Ok(position);
        }
        return Err(Error::Held(HoldReason::Conflict));
    }
    if position.checked_add(1) != Some(record.sequence) {
        return Err(Error::Held(HoldReason::Gap));
    }
    if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fences WHERE operation_key=?1)",
        [&record.operation_key],
        |row| row.get(0),
    )? {
        return Err(Error::Held(HoldReason::Conflict));
    }
    insert_fence(conn, sequence, &digest, Some(&record.operation_key))?;
    if now_ms < record.expires_at {
        route(conn, record.sequence, &record.reference)?;
    } else {
        remember_reference(conn, &encode(&record.reference)?, false)?;
    }
    Ok(record.sequence)
}

fn resync(conn: &Connection, pin: &Pin, signed: &SignedCheckpoint, position: u64) -> Result<u64> {
    let checkpoint = &signed.checkpoint;
    let digest = signed
        .verify()
        .map_err(|_| Error::Held(HoldReason::InvalidPage))?;
    verify_scope(
        pin,
        &checkpoint.project,
        &checkpoint.task,
        &checkpoint.publisher,
        checkpoint.generation,
    )?;
    check_generation_sequence(checkpoint.sequence)?;
    let sequence = integer(checkpoint.sequence)?;
    if checkpoint.sequence < position {
        return Err(Error::Held(HoldReason::Conflict));
    }
    if let Some(known) = fence(conn, sequence)? {
        if known.as_slice() != checkpoint.head_digest {
            return Err(Error::Held(HoldReason::Conflict));
        }
    } else if checkpoint.sequence == position {
        return Err(Error::Held(HoldReason::Conflict));
    } else {
        insert_fence(conn, sequence, &checkpoint.head_digest, None)?;
    }
    let prior: Option<Vec<u8>> =
        conn.query_row("SELECT checkpoint_digest FROM state", [], |row| row.get(0))?;
    if checkpoint.sequence == position && prior.is_some() && prior.as_deref() != Some(&digest) {
        // A prior checkpoint digest may belong to an earlier position.
        let prior_position: Option<i64> =
            conn.query_row("SELECT checkpoint_sequence FROM state", [], |row| {
                row.get(0)
            })?;
        if prior_position == Some(sequence) {
            return Err(Error::Held(HoldReason::Conflict));
        }
    }
    if prior.as_deref() != Some(&digest) {
        for reference in &checkpoint.references {
            // Preserve pending attention, and do not duplicate references
            // already observed from signed events or earlier snapshots.
            route_snapshot(conn, checkpoint.sequence, reference)?;
        }
        conn.execute(
            "UPDATE state SET checkpoint_digest=?1,checkpoint_sequence=?2",
            params![digest.as_slice(), sequence],
        )?;
    }
    Ok(checkpoint.sequence)
}

fn verify_scope(
    pin: &Pin,
    project: &str,
    task: &str,
    publisher: &str,
    generation: u64,
) -> Result<()> {
    if (project, task, publisher)
        != (
            pin.project.as_str(),
            pin.task.as_str(),
            pin.publisher.as_str(),
        )
    {
        return Err(Error::Held(HoldReason::Scope));
    }
    if pin.generation != generation {
        return Err(Error::Held(HoldReason::UnsupportedGeneration));
    }
    Ok(())
}

fn fence(conn: &Connection, sequence: i64) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row(
            "SELECT digest FROM fences WHERE sequence=?1",
            [sequence],
            |row| row.get(0),
        )
        .optional()?)
}

fn check_generation_sequence(sequence: u64) -> Result<()> {
    // The managed-stream server caps each generation at 4096 records.
    if sequence > MAX_FENCES as u64 {
        return Err(Error::Held(HoldReason::GenerationExhausted));
    }
    Ok(())
}

fn insert_fence(conn: &Connection, sequence: i64, digest: &[u8], key: Option<&str>) -> Result<()> {
    if count(conn, "SELECT count(*) FROM fences")? >= MAX_FENCES {
        return Err(Error::Held(HoldReason::GenerationExhausted));
    }
    conn.execute(
        "INSERT INTO fences VALUES (?1,?2,?3)",
        params![sequence, digest, key],
    )?;
    Ok(())
}

fn count(conn: &Connection, stmt: &str) -> Result<usize> {
    let count: u32 = conn.query_row(stmt, [], |row| row.get(0))?;
    Ok(count as usize)
}

fn route_snapshot(conn: &Connection, sequence: u64, reference: &EventReference) -> Result<()> {
    let encoded = encode(reference)?;
    if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM seen_references WHERE reference=?1)",
        [encoded],
        |row| row.get(0),
    )? {
        return Ok(());
    }
    route(conn, sequence, reference)
}

fn route(conn: &Connection, sequence: u64, reference: &EventReference) -> Result<()> {
    let coalescing = match reference.kind {
        EventKind::EligibleWork | EventKind::TicketEdit | EventKind::Workflow => true,
        EventKind::Suggestion
        | EventKind::Review
        | EventKind::Comment
        | EventKind::Command
        | EventKind::Error => false,
        EventKind::Response => return Ok(()),
    };
    let encoded = encode(reference)?;
    let already_routed = remember_reference(conn, &encoded, true)?;
    if already_routed && !coalescing {
        return Ok(());
    }
    let key = coalescing.then_some(&encoded);
    if let Some(key) = key {
        conn.execute("DELETE FROM inbox WHERE coalescing_key=?1", [key])?;
    }
    if count(conn, "SELECT count(*) FROM inbox")? >= MAX_PENDING {
        return Err(Error::Held(HoldReason::Capacity));
    }
    conn.execute(
        "INSERT INTO inbox(sequence,reference,coalescing_key) VALUES (?1,?2,?3)",
        params![integer(sequence)?, encoded, key],
    )?;
    raise_wake(conn)
}

fn remember_reference(conn: &Connection, reference: &str, routed: bool) -> Result<bool> {
    let old: Option<bool> = conn
        .query_row(
            "SELECT routed FROM seen_references WHERE reference=?1",
            [reference],
            |row| row.get(0),
        )
        .optional()?;
    match old {
        None => {
            if count(conn, "SELECT count(*) FROM seen_references")? >= MAX_FENCES {
                return Err(Error::Held(HoldReason::GenerationExhausted));
            }
            conn.execute(
                "INSERT INTO seen_references VALUES (?1,?2)",
                params![reference, routed],
            )?;
        }
        Some(false) if routed => {
            conn.execute(
                "UPDATE seen_references SET routed=1 WHERE reference=?1",
                [reference],
            )?;
        }
        Some(_) => {}
    }
    Ok(old == Some(true))
}

fn cursor_for(pin: &Pin, sequence: u64) -> String {
    let mut digest = Sha256::new();
    digest.update(b"tixology-managed-stream-cursor-v1\0");
    digest.update(
        serde_json::json!([
            pin.project,
            pin.reader,
            pin.task,
            pin.publisher,
            pin.generation
        ])
        .to_string(),
    );
    let digest = digest.finalize();
    let hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("v1.{sequence}.{hex}")
}
