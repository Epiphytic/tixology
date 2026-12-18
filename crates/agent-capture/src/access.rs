use std::collections::BTreeSet;

use unicode_width::UnicodeWidthChar;

use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tixology_workflow::{
    managed_authority::{Admission, Authority, AuthorityPolicy, Permission, RevocationSnapshot},
    managed_events::{EnvelopeKind, ReplayWindow, digest},
};

use crate::{
    CaptureJournal, Error, Event, Limits, MAX_PAGE, Page, Pin, Result, RetentionGap,
    store::{Head, decode, encode, integer, prune_audits, prune_events, state, unsigned},
};

pub const MAX_SCREEN_BYTES: usize = 16 * 1024;
pub const MAX_SCREEN_LINES: u32 = 128;
const MAX_APPROVED_LINE_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadKind {
    Transcript,
    Screen,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessQuery {
    pub access_sequence: u64,
    pub kind: ReadKind,
    pub after: u64,
    pub limit: u32,
}

impl AccessQuery {
    /// Exact managed envelope payload for one authorized read. Use envelope
    /// sequence and cursor sequence 1, for a fresh authorization evaluation.
    /// The journal independently fences the monotonic access_sequence here.
    pub fn payload(&self, pin: &Pin) -> Result<Vec<u8>> {
        serde_json::to_vec(&("tix-capture-read-v1", pin.assignment, self))
            .map_err(|_| Error::Invalid)
    }
}

/// Current host-owned policy and revocations. Never take either from the
/// requesting client. Admission is the requesting reader's signed proof.
pub struct Access<'a> {
    pub policy: AuthorityPolicy,
    pub revocations: &'a RevocationSnapshot,
    pub admission: Admission<'a>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScreenFrame {
    pub lines: Vec<String>,
    pub hidden: u32,
}

/// Trusted, local exact-line allowlist. Screen responses copy only approved
/// literals. A CR in a CRLF line ending is ignored; no other text is normalized.
pub struct ScreenPolicy {
    approved: BTreeSet<String>,
}

impl ScreenPolicy {
    /// Empty policy hides every line. Approved values never enter the journal.
    pub fn new(lines: Vec<String>) -> Result<Self> {
        if lines.len() > MAX_SCREEN_LINES as usize
            || lines.iter().any(|line| {
                line.is_empty()
                    || line.len() > MAX_APPROVED_LINE_BYTES
                    || line.chars().any(disallowed_screen_literal)
            })
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            approved: lines.into_iter().collect(),
        })
    }

    fn apply(&self, raw: &str, limit: u32) -> Result<ScreenFrame> {
        if raw.len() > MAX_SCREEN_BYTES {
            return Err(Error::Limit);
        }
        let mut frame = ScreenFrame {
            lines: Vec::new(),
            hidden: 0,
        };
        for (index, line) in raw.lines().enumerate() {
            if index >= limit as usize {
                return Err(Error::Limit);
            }
            match self.approved.get(line) {
                Some(approved) => frame.lines.push(approved.clone()),
                None => frame.hidden += 1,
            }
        }
        Ok(frame)
    }
}

/// Reject screen literals that are controls, zero-width, or explicitly
/// disallowed Unicode bidi and default-ignorable code points. Use this same
/// predicate when constructing an allowlist and when accepting a frame.
pub fn disallowed_screen_literal(ch: char) -> bool {
    ch.is_control()
        || ch.width() == Some(0)
        || matches!(
            ch,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

impl CaptureJournal {
    pub fn next_access_sequence(&self) -> Result<u64> {
        let prior: i64 = self.conn.query_row(
            "SELECT audit_head FROM capture WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        unsigned(prior.checked_add(1).ok_or(Error::Limit)?)
    }

    pub fn transcript(
        &mut self,
        query: AccessQuery,
        access: Access<'_>,
        now_ms: u64,
    ) -> Result<Page> {
        let reader = self.authorize(query, access, ReadKind::Transcript, now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = state(&tx, now_ms)?;
        if integer(query.after)? > head.event_head {
            return Err(Error::Invalid);
        }
        prune_events(&tx, head.event_head, now_ms, self.limits)?;
        let page = read_page(&tx, query, head.event_head)?;
        audit(&tx, self.limits, query, head, &reader)?;
        tx.commit()?;
        Ok(page)
    }

    /// Authorize and durably record access before invoking the trusted
    /// terminal reader. Redaction runs before returning to the transport.
    /// Failed capture remains audited as an authorized access attempt.
    pub fn screen(
        &mut self,
        query: AccessQuery,
        access: Access<'_>,
        now_ms: u64,
        policy: &ScreenPolicy,
        capture: impl FnOnce() -> Result<String>,
    ) -> Result<ScreenFrame> {
        let reader = self.authorize(query, access, ReadKind::Screen, now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = state(&tx, now_ms)?;
        prune_events(&tx, head.event_head, now_ms, self.limits)?;
        audit(&tx, self.limits, query, head, &reader)?;
        tx.commit()?;
        policy.apply(&capture()?, query.limit)
    }

    fn authorize(
        &self,
        query: AccessQuery,
        access: Access<'_>,
        expected: ReadKind,
        now: u64,
    ) -> Result<[u8; 32]> {
        let (permission, max) = match expected {
            ReadKind::Transcript => (Permission::Transcript, MAX_PAGE),
            ReadKind::Screen => (Permission::Screen, MAX_SCREEN_LINES),
        };
        let admission = access.admission;
        if query.kind != expected
            || !(1..=max).contains(&query.limit)
            || (expected == ReadKind::Screen && query.after != 0)
            || admission.permission != permission
            || admission.envelope.sequence != 1
            || admission.envelope.kind != EnvelopeKind::Command
            || admission.envelope.stream != self.pin.stream
            || admission.payload != query.payload(&self.pin)?
        {
            return Err(Error::Denied);
        }
        let reader = digest(admission.envelope.actor.as_bytes());
        let replay = ReplayWindow::new(self.pin.stream.clone(), 1).map_err(|_| Error::Denied)?;
        let mut current = Authority::from_replay(access.policy, replay, access.revocations.clone())
            .map_err(|_| Error::Denied)?;
        current.admit(admission, now).map_err(|_| Error::Denied)?;
        Ok(reader)
    }
}

fn audit(
    conn: &Connection,
    limits: Limits,
    query: AccessQuery,
    state: Head,
    reader: &[u8; 32],
) -> Result<()> {
    let seq = integer(query.access_sequence)?;
    if state.audit_head.checked_add(1) != Some(seq) {
        return Err(Error::Sequence);
    }
    conn.execute(
        "INSERT INTO audits VALUES(?1,?2,?3,?4)",
        params![seq, state.now, encode(&query.kind)?, &reader[..]],
    )?;
    conn.execute(
        "UPDATE capture SET audit_head=?1,observed=?2 WHERE singleton=1",
        params![seq, state.now],
    )?;
    prune_audits(conn, seq, unsigned(state.now)?, limits)
}

fn read_page(conn: &Connection, query: AccessQuery, head: i64) -> Result<Page> {
    let after = integer(query.after)?;
    let mut stmt =
        conn.prepare("SELECT seq,at_ms,kind FROM events WHERE seq>?1 ORDER BY seq LIMIT ?2")?;
    let mut rows = stmt.query(params![after, query.limit])?;
    let mut events = Vec::new();
    while let Some(row) = rows.next()? {
        events.push(Event {
            sequence: unsigned(row.get(0)?)?,
            at_ms: unsigned(row.get(1)?)?,
            kind: decode(&row.get::<_, String>(2)?)?,
        });
    }
    let head = unsigned(head)?;
    let through = events.first().map_or(head, |event| event.sequence - 1);
    let gap = (through > query.after).then_some(RetentionGap {
        from: query.after + 1,
        through,
    });
    let next = events.last().map_or(through, |event| event.sequence);
    Ok(Page {
        events,
        gap,
        next,
        more: next < head,
    })
}
