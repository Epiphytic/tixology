//! Bounded local projection for one exact, independently authorized binding.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::human_workspace::Binding;

mod replay;
#[cfg(unix)]
mod state;
#[cfg(test)]
mod tests;

pub use replay::{Edit, Lookup, Replay, ReplayTransport, replay};

pub const PAGE_LIMIT: usize = 256;
pub const RELATION_LIMIT: usize = 32;
pub const TICKET_LIMIT: usize = 16_384;
pub const STATE_LIMIT: u64 = 32 * 1024 * 1024;
const STATE_OVERHEAD: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Scope,
    Gap,
    Invalid,
    Limit,
    Storage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Freshness {
    Unknown,
    Current,
    Revoked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Position {
    Empty,
    Snapshot {
        epoch: u64,
        head: u64,
        offset: usize,
    },
    Changes {
        epoch: u64,
        after: u64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub id: String,
    pub path: String,
    pub version: u64,
    pub title: String,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TicketView<'a> {
    pub id: &'a str,
    pub path: &'a str,
    pub version: u64,
    pub title: &'a str,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Upsert { sequence: u64, row: Ticket },
    Delete { sequence: u64, id: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Page {
    Snapshot {
        epoch: u64,
        head: u64,
        offset: usize,
        rows: Vec<Ticket>,
        more: bool,
    },
    Changes {
        epoch: u64,
        after: u64,
        head: u64,
        changes: Vec<Change>,
    },
}

impl Page {
    /// Decode a bounded response body from the trusted transport.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        if body.len() > 2 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        serde_json::from_slice(body).map_err(|_| Error::Invalid)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FetchError {
    Unavailable,
    Gap,
    Revoked,
    InvalidPage(Error),
    Checkpoint(Error),
}

/// A page together with the exact authority verified by the transport.
pub struct FetchedPage {
    pub binding: Binding,
    pub page: Page,
}

/// Only trusted implementations may provide pages. They must authenticate the
/// origin, revalidate the exact binding on every fetch and use stable snapshots.
pub trait Feed {
    fn fetch(&mut self, binding: &Binding, position: Position) -> Result<FetchedPage, FetchError>;
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Data {
    pin: [u8; 32],
    position: Position,
    rows: BTreeMap<String, Ticket>,
    known_epoch: u64,
    known_head: u64,
    last_page: Option<[u8; 32]>,
    revoked: bool,
}

pub struct Cache {
    binding: Binding,
    data: Data,
    freshness: Freshness,
    row_bytes: usize,
}

fn fingerprint(binding: &Binding) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(binding).expect("binding is serializable")).into()
}

fn row_bytes(row: &Ticket) -> Result<usize, Error> {
    // JSON object key, separators and row value. IDs cannot require escaping.
    Ok(serde_json::to_vec(row).map_err(|_| Error::Invalid)?.len() + row.id.len() + 4)
}

fn bounded_storage(rows: usize) -> Result<usize, Error> {
    if rows + STATE_OVERHEAD > STATE_LIMIT as usize {
        return Err(Error::Limit);
    }
    Ok(rows)
}

impl Cache {
    pub fn new(binding: Binding) -> Self {
        Self {
            data: Data {
                pin: fingerprint(&binding),
                position: Position::Empty,
                rows: BTreeMap::new(),
                known_epoch: 0,
                known_head: 0,
                last_page: None,
                revoked: false,
            },
            binding,
            freshness: Freshness::Unknown,
            row_bytes: 0,
        }
    }

    pub fn position(&self) -> Position {
        self.data.position
    }

    pub fn freshness(&self) -> Freshness {
        self.freshness
    }

    fn current_row(&self, id: &str) -> Option<&Ticket> {
        if self.freshness == Freshness::Current {
            self.data.rows.get(id)
        } else {
            None
        }
    }

    /// Only serve after an authorized refresh caught up to the observed head.
    pub fn get(&self, id: &str) -> Option<TicketView<'_>> {
        self.current_row(id).map(|row| TicketView {
            id: &row.id,
            path: &row.path,
            version: row.version,
            title: &row.title,
        })
    }

    /// Expose an edge only when both endpoints belong to the current projection.
    pub fn dependencies<'a>(&'a self, id: &str) -> impl Iterator<Item = TicketView<'a>> {
        self.current_row(id)
            .into_iter()
            .flat_map(|node| node.dependencies.iter())
            .filter_map(|target| self.get(target))
    }

    pub fn disconnected(&mut self) {
        if !self.data.revoked {
            self.freshness = Freshness::Unknown;
        }
    }

    /// Clear cached content after a server reports an explicit cursor gap.
    pub fn reset(&mut self) {
        if !self.data.revoked {
            self.data.position = Position::Empty;
            self.data.rows.clear();
            self.data.last_page = None;
            self.row_bytes = 0;
            self.freshness = Freshness::Unknown;
        }
    }

    pub fn refresh_page(&mut self, feed: &mut impl Feed) -> Result<Freshness, FetchError> {
        if self.data.revoked {
            return Err(FetchError::Revoked);
        }
        match feed.fetch(&self.binding, self.position()) {
            Ok(FetchedPage { binding, page }) => {
                match self.apply(&binding, page) {
                    Ok(()) => {}
                    Err(Error::Gap) => {
                        self.reset();
                        return Err(FetchError::Gap);
                    }
                    Err(error) => return Err(FetchError::InvalidPage(error)),
                }
                Ok(self.freshness)
            }
            Err(error) => {
                match error {
                    FetchError::Unavailable
                    | FetchError::InvalidPage(_)
                    | FetchError::Checkpoint(_) => self.disconnected(),
                    FetchError::Gap => self.reset(),
                    FetchError::Revoked => {
                        self.reset();
                        self.data.revoked = true;
                        self.freshness = Freshness::Revoked;
                    }
                }
                Err(error)
            }
        }
    }

    /// Apply one scope-checked page atomically. Only the immediately previous
    /// byte-equivalent page may be received again, without advancing the cursor.
    fn apply(&mut self, binding: &Binding, page: Page) -> Result<(), Error> {
        if &self.binding != binding || self.data.revoked {
            self.disconnected();
            return Err(Error::Scope);
        }
        self.disconnected();
        let size = match &page {
            Page::Snapshot { rows, .. } => rows.len(),
            Page::Changes { changes, .. } => changes.len(),
        };
        if size > PAGE_LIMIT {
            return Err(Error::Limit);
        }
        match &page {
            Page::Snapshot { rows, .. } => {
                for row in rows {
                    self.validate(row)?;
                }
            }
            Page::Changes { changes, .. } => {
                for change in changes {
                    match change {
                        Change::Upsert { row, .. } => self.validate(row)?,
                        Change::Delete { id, .. } => {
                            self.binding
                                .qualify(id, self.binding.subtree())
                                .map_err(|_| Error::Scope)?;
                        }
                    }
                }
            }
        }
        let digest: [u8; 32] =
            Sha256::digest(serde_json::to_vec(&page).map_err(|_| Error::Invalid)?).into();
        if self.data.last_page == Some(digest) {
            let revalidated = matches!(&page, Page::Changes { epoch, after, head, changes }
                if changes.is_empty() && after == head
                    && self.position() == (Position::Changes { epoch: *epoch, after: *after }));
            self.freshness = if revalidated {
                Freshness::Current
            } else {
                Freshness::Unknown
            };
            return Ok(());
        }

        let current = match page {
            Page::Snapshot {
                epoch,
                head,
                offset,
                rows,
                more,
            } => {
                self.snapshot(epoch, head, offset, rows, more)?;
                !more
            }
            Page::Changes {
                epoch,
                after,
                head,
                changes,
            } => self.changes(epoch, after, head, changes)?,
        };
        self.data.last_page = Some(digest);
        if current {
            self.freshness = Freshness::Current;
        }
        Ok(())
    }

    fn validate(&self, row: &Ticket) -> Result<(), Error> {
        self.binding
            .qualify(&row.id, &row.path)
            .map_err(|_| Error::Scope)?;
        if row.version == 0
            || row.path.len() > 1024
            || row.title.len() > 512
            || row.title.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        if row.dependencies.len() > RELATION_LIMIT {
            return Err(Error::Limit);
        }
        let mut dependencies = BTreeSet::new();
        for id in &row.dependencies {
            self.binding
                .qualify(id, self.binding.subtree())
                .map_err(|_| Error::Scope)?;
            if id == &row.id || !dependencies.insert(id) {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    fn snapshot(
        &mut self,
        epoch: u64,
        head: u64,
        offset: usize,
        rows: Vec<Ticket>,
        more: bool,
    ) -> Result<(), Error> {
        if epoch == 0
            || (epoch, head) < (self.data.known_epoch, self.data.known_head)
            || !(self.data.position == Position::Empty && offset == 0
                || self.data.position
                    == (Position::Snapshot {
                        epoch,
                        head,
                        offset,
                    }))
            || (more && rows.is_empty())
        {
            return Err(Error::Gap);
        }
        let next = offset.checked_add(rows.len()).ok_or(Error::Limit)?;
        if next > TICKET_LIMIT {
            return Err(Error::Limit);
        }
        let mut ids = BTreeSet::new();
        let mut bytes = self.row_bytes;
        for row in &rows {
            if self.data.rows.contains_key(&row.id) || !ids.insert(&row.id) {
                return Err(Error::Invalid);
            }
            bytes += row_bytes(row)?;
        }
        self.row_bytes = bounded_storage(bytes)?;
        self.data.known_epoch = epoch;
        self.data.known_head = head;
        self.data
            .rows
            .extend(rows.into_iter().map(|row| (row.id.clone(), row)));
        self.data.position = if more {
            Position::Snapshot {
                epoch,
                head,
                offset: next,
            }
        } else {
            Position::Changes { epoch, after: head }
        };
        Ok(())
    }

    fn changes(
        &mut self,
        epoch: u64,
        after: u64,
        head: u64,
        changes: Vec<Change>,
    ) -> Result<bool, Error> {
        if self.data.position != (Position::Changes { epoch, after })
            || head < self.data.known_head
            || head < after
            || (head > after && changes.is_empty())
        {
            return Err(Error::Gap);
        }
        let mut next = after;
        let mut touched = BTreeMap::new();
        for change in changes {
            next = next.checked_add(1).ok_or(Error::Gap)?;
            match change {
                Change::Upsert { sequence, row } if sequence == next && sequence <= head => {
                    let old = touched
                        .get(&row.id)
                        .map(|row: &Option<Ticket>| row.as_ref())
                        .unwrap_or_else(|| self.data.rows.get(&row.id));
                    if old.is_some_and(|old| old.version >= row.version) {
                        return Err(Error::Invalid);
                    }
                    touched.insert(row.id.clone(), Some(row));
                }
                Change::Delete { sequence, id } if sequence == next && sequence <= head => {
                    touched.insert(id, None);
                }
                _ => return Err(Error::Gap),
            }
        }
        let mut total = self.data.rows.len();
        let mut bytes = self.row_bytes;
        for (id, row) in &touched {
            if let Some(previous) = self.data.rows.get(id) {
                bytes -= row_bytes(previous)?;
            }
            if let Some(row) = row {
                bytes += row_bytes(row)?;
            }
            match (self.data.rows.contains_key(id), row.is_some()) {
                (false, true) => total += 1,
                (true, false) => total -= 1,
                _ => {}
            }
        }
        if total > TICKET_LIMIT {
            return Err(Error::Limit);
        }
        self.row_bytes = bounded_storage(bytes)?;
        self.data.known_head = head;
        for (id, row) in touched {
            match row {
                Some(row) => {
                    self.data.rows.insert(id, row);
                }
                None => {
                    self.data.rows.remove(&id);
                }
            }
        }
        self.data.position = Position::Changes { epoch, after: next };
        Ok(next == head)
    }
}
