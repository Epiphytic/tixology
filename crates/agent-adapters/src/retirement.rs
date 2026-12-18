//! Durable retirement is an input fence, not native process termination.
//! A supervisor must prove the previous session stopped or was fenced before
//! replacement. Unknown attempts also require definitive effect settlement.

use rusqlite::{Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::{
    Accepted, Assignment, Completed, Error, MAX_MESSAGES, Queue, Result, StartupReceipt, State,
    TurnOutcome,
    store::{decode, encode},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementBoundary {
    NeverStarted,
    Verified,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetiredIntentState {
    /// This intent did not cross the dispatch fence.
    Pending,
    /// A dispatch fence exists without native acceptance evidence.
    Uncertain,
    /// Native acceptance exists without a definitive completion.
    Accepted,
    Completed,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub assignment: Assignment,
    pub prior_state: State,
    pub boundary: RetirementBoundary,
    pub startup: Option<StartupReceipt>,
    pub bootstrap_accepted: Option<Accepted>,
    pub bootstrap: Option<Completed>,
    pub intents: Vec<RetiredIntent>,
}

impl Retirement {
    /// Even a verified idle boundary requires independent proof that the old
    /// native session stopped or was fenced before starting a replacement.
    pub fn requires_native_stop(&self) -> bool {
        self.boundary != RetirementBoundary::NeverStarted
    }

    /// Do not dispatch unresolved intents again based on this record alone.
    pub fn requires_reconciliation(&self) -> bool {
        self.boundary == RetirementBoundary::Uncertain
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredIntent {
    pub message_id: String,
    pub digest: [u8; 32],
    pub status: RetiredIntentState,
    pub accepted: Option<Accepted>,
    pub completed: Option<Completed>,
}

impl Queue {
    /// Atomically fence all future enqueues and freeze redacted receipts for
    /// this assignment. A concurrent successful enqueue is always included.
    pub fn retire(&mut self) -> Result<Retirement> {
        let tx = self
            .store
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(retired) = read_retirement(&tx, &self.assignment)? {
            return Ok(retired);
        }
        let retirement = snapshot(&tx, &self.assignment)?;
        tx.execute(
            "INSERT INTO queue_retirement(singleton,evidence) VALUES(1,?1)",
            [encode(&retirement)?],
        )?;
        tx.execute(
            "UPDATE queue_state SET phase='retired' WHERE singleton=1",
            [],
        )?;
        tx.commit()?;
        Ok(retirement)
    }

    /// Read retained retirement evidence without opening the dispatch gate.
    pub fn retirement(&self) -> Result<Option<Retirement>> {
        read_retirement(&self.store.conn, &self.assignment)
    }
}

fn read_retirement(conn: &Connection, assignment: &Assignment) -> Result<Option<Retirement>> {
    let (phase, record): (String, Option<String>) = conn.query_row(
        "SELECT queue_state.phase, queue_retirement.evidence FROM queue_state
         LEFT JOIN queue_retirement USING(singleton) WHERE queue_state.singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    match (State::parse(&phase)?, record) {
        (State::Retired, Some(record)) => {
            let retirement: Retirement = decode(&record)?;
            if retirement.assignment != *assignment {
                return Err(Error::Storage);
            }
            Ok(Some(retirement))
        }
        (State::Retired, None) | (_, Some(_)) => Err(Error::Storage),
        (_, None) => Ok(None),
    }
}

fn snapshot(conn: &Connection, assignment: &Assignment) -> Result<Retirement> {
    let (phase, startup, complete, accepted): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = conn.query_row(
        "SELECT phase,startup,bootstrap,gate_receipt FROM queue_state WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let prior_state = State::parse(&phase)?;
    let startup: Option<StartupReceipt> = startup.as_deref().map(decode).transpose()?;
    let bootstrap_accepted: Option<Accepted> = accepted.as_deref().map(decode).transpose()?;
    let bootstrap: Option<Completed> = complete.as_deref().map(decode).transpose()?;
    let intents = read_intents(conn)?;
    let boundary = match prior_state {
        State::New
            if startup.is_none()
                && bootstrap_accepted.is_none()
                && bootstrap.is_none()
                && intents
                    .iter()
                    .all(|intent| intent.status == RetiredIntentState::Pending) =>
        {
            RetirementBoundary::NeverStarted
        }
        State::Ready
            if startup
                .as_ref()
                .zip(bootstrap_accepted.as_ref())
                .zip(bootstrap.as_ref())
                .is_some_and(|((startup, accepted), completed)| {
                    startup.session_id == accepted.session_id
                        && accepted.session_id == completed.session_id
                        && accepted.turn_id == completed.turn_id
                        && completed.outcome == TurnOutcome::Succeeded
                })
                && intents.iter().all(|intent| {
                    matches!(
                        intent.status,
                        RetiredIntentState::Pending | RetiredIntentState::Completed
                    )
                }) =>
        {
            RetirementBoundary::Verified
        }
        _ => RetirementBoundary::Uncertain,
    };
    Ok(Retirement {
        assignment: assignment.clone(),
        prior_state,
        boundary,
        startup,
        bootstrap_accepted,
        bootstrap,
        intents,
    })
}

fn read_intents(conn: &Connection) -> Result<Vec<RetiredIntent>> {
    let mut statement = conn.prepare(
        "SELECT id,digest,phase,accepted,completed FROM messages ORDER BY ordinal LIMIT ?1",
    )?;
    let mut rows = statement.query([(MAX_MESSAGES + 1) as u32])?;
    let mut intents = Vec::new();
    while let Some(row) = rows.next()? {
        let phase: String = row.get(2)?;
        let accepted: Option<Accepted> = row
            .get::<_, Option<String>>(3)?
            .as_deref()
            .map(decode)
            .transpose()?;
        let completed: Option<Completed> = row
            .get::<_, Option<String>>(4)?
            .as_deref()
            .map(decode)
            .transpose()?;
        let status = match (phase.as_str(), accepted.as_ref(), completed.as_ref()) {
            ("pending", None, None) => RetiredIntentState::Pending,
            ("sending", None, None) => RetiredIntentState::Uncertain,
            ("sending", Some(_), None) => RetiredIntentState::Accepted,
            ("completed", Some(accepted), Some(completed))
                if accepted.session_id == completed.session_id
                    && accepted.turn_id == completed.turn_id
                    && completed.outcome != TurnOutcome::Interrupted =>
            {
                RetiredIntentState::Completed
            }
            _ => return Err(Error::Storage),
        };
        let digest: Vec<u8> = row.get(1)?;
        intents.push(RetiredIntent {
            message_id: row.get(0)?,
            digest: digest.try_into().map_err(|_| Error::Storage)?,
            status,
            accepted,
            completed,
        });
    }
    if intents.len() > MAX_MESSAGES {
        return Err(Error::Storage);
    }
    Ok(intents)
}
