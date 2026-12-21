use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::human_workspace::Binding;

use super::{Code, Outcome};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key {
    binding: [u8; 32],
    operation_id: String,
}

impl Key {
    pub(super) fn new(binding: &Binding, operation_id: &str) -> Self {
        Self {
            binding: Sha256::digest(serde_json::to_vec(binding).expect("bindings serialize"))
                .into(),
            operation_id: operation_id.into(),
        }
    }

    pub fn binding_digest(&self) -> [u8; 32] {
        self.binding
    }
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
}

pub enum Entry {
    Missing,
    Pending,
    Settled(Outcome),
}

/// A production journal must reserve atomically, persist pending entries before
/// effects, and retain the intent and settlement across controller restarts.
pub trait Journal {
    fn lookup(&mut self, key: &Key, intent: &[u8; 32]) -> Result<Entry, Code>;
    fn reserve(&mut self, key: &Key, intent: &[u8; 32]) -> Result<(), Code>;
    /// Release only a reservation that this caller owns and never dispatched.
    fn release_unused(&mut self, key: &Key, intent: &[u8; 32]) -> Result<(), Code>;
    fn settle(&mut self, key: &Key, intent: &[u8; 32], outcome: &Outcome) -> Result<(), Code>;
}

/// Bounded process-local journal for tests or a single nonpersistent fixture.
#[derive(Default)]
pub struct MemoryJournal {
    records: BTreeMap<Key, ([u8; 32], Option<Outcome>)>,
}

impl Journal for MemoryJournal {
    fn lookup(&mut self, key: &Key, intent: &[u8; 32]) -> Result<Entry, Code> {
        match self.records.get(key) {
            None => Ok(Entry::Missing),
            Some((known, _)) if known != intent => Err(Code::Conflict),
            Some((_, None)) => Ok(Entry::Pending),
            Some((_, Some(result))) => Ok(Entry::Settled(result.clone())),
        }
    }

    fn reserve(&mut self, key: &Key, intent: &[u8; 32]) -> Result<(), Code> {
        match self.lookup(key, intent)? {
            Entry::Missing if self.records.len() < 1024 => {
                self.records.insert(key.clone(), (*intent, None));
                Ok(())
            }
            Entry::Missing => Err(Code::Unavailable),
            _ => Err(Code::Conflict),
        }
    }

    fn release_unused(&mut self, key: &Key, intent: &[u8; 32]) -> Result<(), Code> {
        if self
            .records
            .get(key)
            .is_some_and(|(known, outcome)| known == intent && outcome.is_none())
        {
            self.records.remove(key);
            Ok(())
        } else {
            Err(Code::Conflict)
        }
    }

    fn settle(&mut self, key: &Key, intent: &[u8; 32], outcome: &Outcome) -> Result<(), Code> {
        let (known, settled) = self.records.get_mut(key).ok_or(Code::OutcomeUnknown)?;
        if known != intent || settled.as_ref().is_some_and(|known| known != outcome) {
            return Err(Code::Conflict);
        }
        *settled = Some(outcome.clone());
        Ok(())
    }
}
