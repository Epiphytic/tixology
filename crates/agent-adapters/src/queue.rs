use std::{path::Path, time::Instant};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Accepted, Assignment, Authority, Completed, Error, Gate, Result, SignedBrief, StartupReceipt,
    Transport, TransportError, TurnOutcome,
    model::token,
    store::{InboxLocation, Store, decode, encode, pin},
};

pub const MAX_MESSAGES: usize = 256;
pub const MAX_INPUT_BYTES: usize = 16_384;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    New,
    Starting,
    Ready,
    Sending,
    Held,
    Retired,
}

impl State {
    pub(crate) fn parse(phase: &str) -> Result<Self> {
        match phase {
            "new" => Ok(Self::New),
            "starting" => Ok(Self::Starting),
            "ready" => Ok(Self::Ready),
            "sending" => Ok(Self::Sending),
            "held" => Ok(Self::Held),
            "retired" => Ok(Self::Retired),
            _ => Err(Error::Storage),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enqueue {
    Recorded,
    Duplicate,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Delivery {
    pub message_id: String,
    pub accepted: Accepted,
    pub completed: Completed,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Status {
    pub state: State,
    pub startup: Option<StartupReceipt>,
    pub bootstrap: Option<Completed>,
    pub pending: u32,
}

pub struct Queue {
    pub(crate) assignment: Assignment,
    pin: String,
    pub(crate) store: Store,
}

impl Queue {
    pub fn create(path: &Path, assignment: &Assignment) -> Result<Self> {
        Self::open_inner(path, assignment, true)
    }

    /// A started session that lost its native connection remains held, even
    /// if the previous turn had committed. A new process cannot attach or send.
    pub fn open(path: &Path, assignment: &Assignment) -> Result<Self> {
        Self::open_inner(path, assignment, false)
    }

    fn open_inner(path: &Path, assignment: &Assignment, create: bool) -> Result<Self> {
        let pin = pin(assignment)?;
        let store = Store::open(path, &pin, create)?;
        Ok(Self {
            assignment: assignment.clone(),
            pin,
            store,
        })
    }

    pub fn status(&self) -> Result<Status> {
        let (phase, startup, bootstrap): (String, Option<String>, Option<String>) =
            self.store.conn.query_row(
                "SELECT phase,startup,bootstrap FROM queue_state WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
        let state = State::parse(&phase)?;
        let pending = self.store.conn.query_row(
            "SELECT count(*) FROM messages WHERE phase != 'completed'",
            [],
            |row| row.get(0),
        )?;
        Ok(Status {
            state,
            startup: startup.as_deref().map(decode).transpose()?,
            bootstrap: bootstrap.as_deref().map(decode).transpose()?,
            pending,
        })
    }

    /// Return an enqueue-only handle usable from another thread while a
    /// native turn is waiting. It cannot acquire or operate the session.
    pub fn inbox(&self) -> Inbox {
        Inbox {
            location: self.store.inbox.clone(),
        }
    }

    pub fn enqueue(&mut self, id: &str, input: &str) -> Result<Enqueue> {
        enqueue(&mut self.store.conn, id, input)
    }

    /// Verify live authority first, then native startup attestation, then
    /// separately authorize and deliver the operator-signed bootstrap turn.
    pub fn start(
        &mut self,
        transport: &mut impl Transport,
        authority: &mut impl Authority,
        brief: &SignedBrief,
        now_ms: u64,
    ) -> Result<StartupReceipt> {
        if self.status()?.state != State::New {
            return Err(Error::Held);
        }
        let started = Instant::now();
        brief.verify(&self.assignment, now_ms)?;
        self.check_authority(authority, Gate::Startup)?;
        self.update_phase("starting")?;
        let outcome = self.start_inner(transport, authority, brief, now_ms, started);
        self.hold_on_error(outcome)
    }

    fn start_inner(
        &mut self,
        transport: &mut impl Transport,
        authority: &mut impl Authority,
        brief: &SignedBrief,
        now_ms: u64,
        started: Instant,
    ) -> Result<StartupReceipt> {
        let launch = &self.assignment.launch;
        let startup = transport.start(launch).map_err(native_error)?;
        if startup.engine != launch.engine
            || startup.model != launch.model
            || startup.plugins != launch.plugins
            || startup.home != launch.home
            || !token(&startup.session_id)
        {
            return Err(Error::Receipt);
        }
        self.store.conn.execute(
            "UPDATE queue_state SET startup=?1 WHERE singleton=1",
            [encode(&startup)?],
        )?;
        self.check_authority(authority, Gate::Bootstrap)?;
        let elapsed = u64::try_from(started.elapsed().as_millis()).map_err(|_| Error::Brief)?;
        if now_ms.saturating_add(elapsed) >= brief.brief.expires_at_ms {
            return Err(Error::Brief);
        }
        let input = format!("{}\n\n{}", brief.brief.role_prompt, brief.brief.tix_brief);
        let accepted = self.submit(transport, &startup, &input)?;
        self.store.conn.execute(
            "UPDATE queue_state SET gate_receipt=?1 WHERE singleton=1",
            [encode(&accepted)?],
        )?;
        let completed = wait(transport, &accepted)?;
        if completed.outcome != TurnOutcome::Succeeded {
            return Err(Error::Held);
        }
        self.store.conn.execute(
            "UPDATE queue_state SET phase='ready',bootstrap=?1 WHERE singleton=1",
            [encode(&completed)?],
        )?;
        Ok(startup)
    }

    /// Process at most one queued message. The pre-dispatch fence commits
    /// before submitting; any unknown response leaves it held without replay.
    pub fn drive_next(
        &mut self,
        transport: &mut impl Transport,
        authority: &mut impl Authority,
    ) -> Result<Option<Delivery>> {
        let status = self.status()?;
        if status.state != State::Ready {
            return Err(Error::Held);
        }
        let startup = status.startup.ok_or(Error::Storage)?;
        let pending: Option<(String, String)> = self
            .store
            .conn
            .query_row(
                "SELECT id,content FROM messages WHERE phase='pending' ORDER BY ordinal LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((message_id, input)) = pending else {
            return Ok(None);
        };
        let outcome = self.deliver(transport, authority, &startup, message_id, input);
        self.hold_on_error(outcome).map(Some)
    }

    fn deliver(
        &mut self,
        transport: &mut impl Transport,
        authority: &mut impl Authority,
        startup: &StartupReceipt,
        message_id: String,
        input: String,
    ) -> Result<Delivery> {
        self.check_authority(authority, Gate::Turn)?;
        let tx = self.store.conn.transaction()?;
        tx.execute(
            "UPDATE queue_state SET phase='sending' WHERE singleton=1",
            [],
        )?;
        tx.execute(
            "UPDATE messages SET phase='sending' WHERE id=?1",
            [&message_id],
        )?;
        tx.commit()?;
        let accepted = self.submit(transport, startup, &input)?;
        self.store.conn.execute(
            "UPDATE messages SET accepted=?1 WHERE id=?2",
            params![encode(&accepted)?, message_id],
        )?;
        let completed = wait(transport, &accepted)?;
        let tx = self.store.conn.transaction()?;
        tx.execute(
            "UPDATE messages SET phase='completed',completed=?1,content=NULL WHERE id=?2",
            params![encode(&completed)?, message_id],
        )?;
        tx.execute("UPDATE queue_state SET phase='ready' WHERE singleton=1", [])?;
        tx.commit()?;
        Ok(Delivery {
            message_id,
            accepted,
            completed,
        })
    }

    fn submit(
        &self,
        transport: &mut impl Transport,
        startup: &StartupReceipt,
        input: &str,
    ) -> Result<Accepted> {
        let accepted = transport.submit(input).map_err(native_error)?;
        if accepted.session_id != startup.session_id || !token(&accepted.turn_id) {
            return Err(Error::Receipt);
        }
        let encoded = encode(&accepted)?;
        let reused: bool = self.store.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE accepted=?1 UNION ALL SELECT 1 FROM queue_state WHERE gate_receipt=?1)",
            [encoded], |row| row.get(0),
        )?;
        if reused {
            Err(Error::Receipt)
        } else {
            Ok(accepted)
        }
    }

    fn check_authority(&self, authority: &mut impl Authority, gate: Gate) -> Result<()> {
        if self.pin != pin(&self.assignment)? {
            return Err(Error::Invalid);
        }
        let actual = authority
            .authorize(&self.assignment, gate)
            .map_err(|_| Error::Authority)?;
        if actual != self.assignment.signer {
            return Err(Error::Authority);
        }
        Ok(())
    }

    fn update_phase(&self, phase: &str) -> Result<()> {
        self.store
            .conn
            .execute("UPDATE queue_state SET phase=?1 WHERE singleton=1", [phase])?;
        Ok(())
    }

    fn hold_on_error<T>(&self, outcome: Result<T>) -> Result<T> {
        if outcome.is_err() {
            self.update_phase("held")?;
        }
        outcome
    }

    /// Recover durable delivery evidence without resubmitting any input.
    pub fn delivery(&self, id: &str) -> Result<Option<Delivery>> {
        let row: Option<(String, String)> = self
            .store
            .conn
            .query_row(
                "SELECT accepted,completed FROM messages WHERE id=?1 AND phase='completed'",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(accepted, completed)| {
            Ok(Delivery {
                message_id: id.into(),
                accepted: decode(&accepted)?,
                completed: decode(&completed)?,
            })
        })
        .transpose()
    }
}

/// A cloneable, assignment-pinned enqueue capability.
#[derive(Clone)]
pub struct Inbox {
    location: InboxLocation,
}

impl Inbox {
    /// Store an assignment-scoped message independently of the session owner.
    /// A successful enqueue means SQLite committed the message. It provides
    /// no dispatch authority.
    pub fn enqueue(&self, id: &str, input: &str) -> Result<Enqueue> {
        enqueue(&mut self.location.connect()?, id, input)
    }
}

fn enqueue(conn: &mut Connection, id: &str, input: &str) -> Result<Enqueue> {
    if !token(id) || input.trim().is_empty() || input.len() > MAX_INPUT_BYTES {
        return Err(Error::Invalid);
    }
    let hash = Sha256::digest(input.as_bytes());
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let phase: String = tx.query_row(
        "SELECT phase FROM queue_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    if State::parse(&phase)? == State::Retired {
        return Err(Error::Held);
    }

    let prior: Option<Vec<u8>> = tx
        .query_row("SELECT digest FROM messages WHERE id=?1", [id], |row| {
            row.get(0)
        })
        .optional()?;
    if let Some(prior) = prior {
        return if prior.as_slice() == &hash[..] {
            Ok(Enqueue::Duplicate)
        } else {
            Err(Error::Conflict)
        };
    }
    let count: u32 = tx.query_row("SELECT count(*) FROM messages", [], |row| row.get(0))?;
    if count as usize >= MAX_MESSAGES {
        return Err(Error::Capacity);
    }
    tx.execute(
        "INSERT INTO messages(id,digest,content,phase) VALUES(?1,?2,?3,'pending')",
        params![id, &hash[..], input],
    )?;
    tx.commit()?;
    Ok(Enqueue::Recorded)
}

fn wait(transport: &mut impl Transport, accepted: &Accepted) -> Result<Completed> {
    let completed = transport.wait(accepted).map_err(native_error)?;
    if completed.session_id != accepted.session_id || completed.turn_id != accepted.turn_id {
        return Err(Error::Receipt);
    }
    if completed.outcome == TurnOutcome::Interrupted {
        return Err(Error::Uncertain);
    }
    Ok(completed)
}

fn native_error(error: TransportError) -> Error {
    match error {
        TransportError::Unsupported => Error::Unsupported,
        TransportError::Uncertain => Error::Uncertain,
    }
}
