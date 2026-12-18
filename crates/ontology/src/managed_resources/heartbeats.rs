//! Bounded latest-heartbeat projection, separate from the durable graph.
use std::collections::HashMap;

use super::{ResourceId, ResourceKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatError {
    Capacity,
    UnknownInstallation,
    StaleGeneration,
    StaleSequence,
    GenerationExhausted,
}

struct ActiveInstallation {
    generation: u64,
    latest: Option<u64>,
}

/// A projection for one supervisor lifetime. Only the supervisor can issue
/// activation generations. Heartbeat producers cannot allocate entries.
pub struct Heartbeats {
    capacity: usize,
    generation: u64,
    active: HashMap<ResourceId, ActiveInstallation>,
}

impl Heartbeats {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            generation: 0,
            active: HashMap::new(),
        }
    }

    /// Activate or replace an installation and allocate a fresh generation.
    pub fn activate(&mut self, id: &ResourceId) -> Result<u64, HeartbeatError> {
        if id.kind() != ResourceKind::Installation {
            return Err(HeartbeatError::UnknownInstallation);
        }
        if self.active.len() == self.capacity && !self.active.contains_key(id) {
            return Err(HeartbeatError::Capacity);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(HeartbeatError::GenerationExhausted)?;
        self.active.insert(
            id.clone(),
            ActiveInstallation {
                generation,
                latest: None,
            },
        );
        self.generation = generation;
        Ok(generation)
    }

    /// Release capacity while preserving the supervisor's generation high water mark.
    pub fn retire(&mut self, id: &ResourceId, generation: u64) -> Result<(), HeartbeatError> {
        self.active_generation(id, generation)?;
        self.active.remove(id);
        Ok(())
    }

    pub fn observe(
        &mut self,
        id: &ResourceId,
        generation: u64,
        sequence: u64,
    ) -> Result<(), HeartbeatError> {
        let entry = self.active_generation(id, generation)?;
        if entry.latest.is_some_and(|latest| sequence <= latest) {
            return Err(HeartbeatError::StaleSequence);
        }
        entry.latest = Some(sequence);
        Ok(())
    }

    pub fn latest(&self, id: &ResourceId) -> Option<u64> {
        self.active.get(id)?.latest
    }

    fn active_generation(
        &mut self,
        id: &ResourceId,
        generation: u64,
    ) -> Result<&mut ActiveInstallation, HeartbeatError> {
        let entry = self
            .active
            .get_mut(id)
            .ok_or(HeartbeatError::UnknownInstallation)?;
        if entry.generation != generation {
            return Err(HeartbeatError::StaleGeneration);
        }
        Ok(entry)
    }
}
