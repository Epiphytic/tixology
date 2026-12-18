use std::collections::{HashMap, HashSet};

use super::{Cursor, Envelope, EnvelopeKind, ReplayError, Stream};

pub const MAX_STREAM_RECORDS: usize = 4096;
pub const MAX_PAGE_RECORDS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordOutcome {
    Recorded,
    Duplicate,
}

/// One contiguous stream generation. Retention is fail-closed at capacity:
/// the caller must checkpoint and reconcile before opening a new generation.
pub struct ReplayWindow {
    stream: Stream,
    capacity: usize,
    records: Vec<Envelope>,
    operations: HashMap<EnvelopeKind, HashSet<String>>,
}

impl ReplayWindow {
    pub fn stream(&self) -> &Stream {
        &self.stream
    }

    pub fn new(stream: Stream, capacity: usize) -> Result<Self, ReplayError> {
        stream.validate()?;
        if !(1..=MAX_STREAM_RECORDS).contains(&capacity) {
            return Err(ReplayError::Limit);
        }
        Ok(Self {
            stream,
            capacity,
            records: Vec::new(),
            operations: HashMap::new(),
        })
    }

    /// Rebuild from a trusted journal using the accepted record's time and
    /// exact payload. Persist each new accepted record before using its effect.
    pub fn record(
        &mut self,
        envelope: &Envelope,
        payload: &[u8],
        now: u64,
    ) -> Result<RecordOutcome, ReplayError> {
        envelope.validate(payload)?;
        if envelope.stream != self.stream {
            return Err(ReplayError::Stream);
        }

        let committed = self.records.len() as u64;
        if envelope.sequence <= committed {
            return if &self.records[envelope.sequence as usize - 1] == envelope {
                Ok(RecordOutcome::Duplicate)
            } else {
                Err(ReplayError::Conflict)
            };
        }
        if self
            .operations
            .get(&envelope.kind)
            .is_some_and(|operations| operations.contains(&envelope.operation_key))
        {
            return Err(ReplayError::Conflict);
        }
        if envelope.sequence != committed + 1 {
            return Err(ReplayError::Gap);
        }
        if now >= envelope.expires_at {
            return Err(ReplayError::Expired);
        }
        if self.records.len() == self.capacity {
            return Err(ReplayError::Capacity);
        }
        self.operations
            .entry(envelope.kind)
            .or_default()
            .insert(envelope.operation_key.clone());
        self.records.push(envelope.clone());
        Ok(RecordOutcome::Recorded)
    }

    /// Return at most `limit` records strictly after the cursor. Sequence zero
    /// is the starting cursor. The last returned envelope carries the next cursor.
    pub fn replay(&self, cursor: &Cursor, limit: usize) -> Result<&[Envelope], ReplayError> {
        if cursor.stream != self.stream {
            return Err(ReplayError::Stream);
        }
        if !(1..=MAX_PAGE_RECORDS).contains(&limit) {
            return Err(ReplayError::Limit);
        }
        if cursor.sequence > self.records.len() as u64 {
            return Err(ReplayError::Cursor);
        }
        let next = cursor.sequence as usize;
        Ok(&self.records[next..(next + limit).min(self.records.len())])
    }
}
