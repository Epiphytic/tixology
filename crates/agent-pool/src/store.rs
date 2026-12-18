use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use tixology::execution_capabilities::WorkerSelection;
use tixology_agent_host::{Budget, Checkpoint, Registry, Signed};

use crate::{
    Anchor, Binding, Candidate, DurableAuthority, Error, Identity, Policy, Result, Ticket, digest,
    token,
};

const MAX_SNAPSHOT: usize = 3 * 1024 * 1024;
pub(crate) const MAX_QUEUE: usize = 128;
pub(crate) const MAX_NAMED: usize = 256;
pub(crate) const MAX_RATE: u16 = 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub(crate) policy: Policy,
    pub(crate) sequence: u64,
    pub(crate) observed: u64,
    pub(crate) nonce: String,
    pub(crate) serial: u64,
    pub(crate) slots: Vec<Slot>,
    pub(crate) names: BTreeSet<String>,
    pub(crate) queue: VecDeque<Ticket>,
    pub(crate) starts: VecDeque<Start>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Slot {
    pub(crate) installed: bool,
    pub(crate) ready_ms: u64,
    pub(crate) last_serial: u64,
    pub(crate) custody: Option<Lease>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    pub(crate) at: u64,
    pub(crate) model: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lease {
    pub(crate) binding: Binding,
    pub(crate) budget: Budget,
    pub(crate) phase: Phase,
    pub(crate) reserved_at: u64,
    pub(crate) observed_at: u64,
    pub(crate) lease_seconds: u16,
    pub(crate) selection: WorkerSelection,
    pub(crate) claim_token: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Pending,
    Busy,
    Held,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub(crate) schema: u8,
    pub(crate) state: State,
    pub(crate) checkpoint: Signed<Checkpoint>,
}

pub(crate) struct Store {
    root: PathBuf,
    directory: File,
    _lock: File,
    snapshot_id: Option<(u64, u64)>,
}

impl Store {
    pub(crate) fn lock(root: &Path) -> Result<Self> {
        if !root.is_absolute()
            || root.canonicalize().map_err(|_| Error::Invalid)?.as_os_str() != root.as_os_str()
        {
            return Err(Error::Invalid);
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(root)
            .map_err(|_| Error::Storage)?;
        let info = directory.metadata().map_err(|_| Error::Storage)?;
        if info.uid() != uid() || info.mode() & 0o7777 != 0o700 {
            return Err(Error::Invalid);
        }
        for ancestor in root.ancestors().skip(1) {
            let info = fs::symlink_metadata(ancestor).map_err(|_| Error::Invalid)?;
            if !info.is_dir()
                || (info.uid() != uid() && info.uid() != 0)
                || (info.mode() & 0o022 != 0 && (info.uid() != 0 || info.mode() & 0o1000 == 0))
            {
                return Err(Error::Invalid);
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(root.join("lock"))
            .map_err(|_| Error::Storage)?;
        if !private(&lock.metadata().map_err(|_| Error::Storage)?) {
            return Err(Error::Invalid);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(std::fs::TryLockError::Error(_)) => return Err(Error::Storage),
        }
        Ok(Self {
            root: root.to_owned(),
            directory,
            _lock: lock,
            snapshot_id: None,
        })
    }

    pub(crate) fn read(&mut self) -> Result<Option<Vec<u8>>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.root.join("state.json"))
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Storage),
        };
        let info = file.metadata().map_err(|_| Error::Storage)?;
        if !private(&info) || info.len() > MAX_SNAPSHOT as u64 {
            return Err(Error::Integrity);
        }
        let mut bytes = Vec::new();
        file.take(MAX_SNAPSHOT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        if bytes.len() > MAX_SNAPSHOT {
            return Err(Error::Integrity);
        }
        self.snapshot_id = Some(file_id(&info));
        Ok(Some(bytes))
    }

    pub(crate) fn persist(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_SNAPSHOT {
            return Err(Error::Capacity);
        }
        let directory = self.directory.metadata().map_err(|_| Error::Storage)?;
        let named = fs::symlink_metadata(&self.root).map_err(|_| Error::Storage)?;
        if !named.is_dir() || file_id(&directory) != file_id(&named) {
            return Err(Error::Integrity);
        }
        let path = self.root.join("state.json");
        let prior = match fs::symlink_metadata(&path) {
            Ok(info) if private(&info) => Some(file_id(&info)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            _ => return Err(Error::Integrity),
        };
        if prior != self.snapshot_id {
            return Err(Error::Integrity);
        }
        let mut file = tempfile::Builder::new()
            .prefix(".pool-")
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(&self.root)
            .map_err(|_| Error::Storage)?;
        file.write_all(bytes).map_err(|_| Error::Storage)?;
        file.as_file().sync_all().map_err(|_| Error::Storage)?;
        let identity = file_id(&file.as_file().metadata().map_err(|_| Error::Storage)?);
        if prior.is_some() {
            file.persist(&path).map_err(|_| Error::Storage)?;
        } else {
            file.persist_noclobber(&path).map_err(|_| Error::Storage)?;
        }
        self.directory.sync_all().map_err(|_| Error::Storage)?;
        self.snapshot_id = Some(identity);
        Ok(())
    }
}

pub(crate) fn encode(snapshot: &Snapshot) -> Result<(Vec<u8>, Anchor)> {
    let bytes = serde_json::to_vec(snapshot).map_err(|_| Error::Storage)?;
    let anchor = anchor(snapshot, &bytes)?;
    Ok((bytes, anchor))
}

pub(crate) fn anchor(snapshot: &Snapshot, bytes: &[u8]) -> Result<Anchor> {
    Ok(Anchor {
        sequence: snapshot.state.sequence,
        snapshot_digest: digest(b"tixology/agent-pool/snapshot/v1\0", bytes),
        registry: snapshot
            .checkpoint
            .value
            .anchor()
            .map_err(|_| Error::Registry)?,
    })
}

pub(crate) fn verified_registry(
    policy: &Policy,
    checkpoint: &Signed<Checkpoint>,
    anchor: &Anchor,
    now: u64,
) -> Result<Registry> {
    let bytes = serde_json::to_vec(checkpoint).map_err(|_| Error::Integrity)?;
    Registry::restore(
        &policy.project,
        &policy.operator,
        &anchor.registry,
        Some(&bytes),
        now,
    )
    .map_err(|_| Error::Integrity)
}

pub(crate) fn sign(
    authority: &mut impl DurableAuthority,
    registry: &Registry,
    policy: &Policy,
    now: u64,
) -> Result<Signed<Checkpoint>> {
    let checkpoint = registry.checkpoint();
    let expected = checkpoint.anchor().map_err(|_| Error::Registry)?;
    let signed = authority.sign_checkpoint(checkpoint)?;
    let bytes = serde_json::to_vec(&signed).map_err(|_| Error::Integrity)?;
    Registry::restore(
        &policy.project,
        &policy.operator,
        &expected,
        Some(&bytes),
        now,
    )
    .map_err(|_| Error::Integrity)?;
    Ok(signed)
}

pub(crate) fn check_state(state: &State, registry: &Registry) -> Result<()> {
    let host = registry.host(&state.policy.host).ok_or(Error::Integrity)?;
    if state.sequence == 0
        || state.slots.len() != usize::from(state.policy.max_slots)
        || state.policy.max_slots > host.spec().maximum.slots
        || state.queue.len() > MAX_QUEUE
        || state.names.len() > MAX_NAMED
        || state.starts.len() > usize::from(state.policy.max_starts)
        || state.names.iter().any(|name| !token(name))
        || !crate::hex_id(&state.nonce, 32)
    {
        return Err(Error::Integrity);
    }
    let installed = state.slots.iter().filter(|slot| slot.installed).count();
    if installed < usize::from(state.policy.min_slots) {
        return Err(Error::Integrity);
    }

    let mut pool_work = BTreeMap::new();
    let mut tasks = BTreeSet::new();
    let mut named = BTreeSet::new();
    let mut count_by_model = BTreeMap::<&str, usize>::new();
    for (index, slot) in state.slots.iter().enumerate() {
        if slot.last_serial > state.serial || (slot.custody.is_some() && !slot.installed) {
            return Err(Error::Integrity);
        }
        let Some(lease) = &slot.custody else { continue };
        let binding = &lease.binding;
        let model = state
            .policy
            .models
            .get(&binding.model)
            .ok_or(Error::Integrity)?;
        let count = count_by_model.entry(&binding.model).or_default();
        *count += 1;
        let slot_id = index as u16 + 1;
        let identity_ok = match &binding.identity {
            Identity::Named(name) => state.names.contains(name) && named.insert(name),
            Identity::Pooled(id) => *id == slot_id,
            Identity::Ephemeral(id) => id == &binding.work_id,
        };
        if binding.project != state.policy.project
            || binding.host != state.policy.host
            || binding.host_generation != host.generation()
            || binding.slot != slot_id
            || binding.work_id != crate::operation_id(state, slot.last_serial, &binding.task)?
            || binding.work_id != binding.exact.operation_id
            || !identity_ok
            || *count > usize::from(model.max_active)
            || !tasks.insert(&binding.task)
            || lease.reserved_at > lease.observed_at
            || lease.observed_at > state.observed
            || (lease.phase == Phase::Busy && binding.claim.is_none())
            || (lease.phase == Phase::Pending && binding.claim.is_some())
            || lease.claim_token.is_some() != binding.claim.is_some()
            || lease
                .claim_token
                .as_ref()
                .zip(binding.claim.as_ref())
                .is_some_and(|(token, pin)| {
                    !crate::hex_id(token, 64)
                        || pin.id != crate::token_hash(token)
                        || !crate::hex_id(&pin.generation, 64)
                        || pin.expires_ms <= lease.reserved_at
                })
            || pool_work
                .insert(
                    binding.work_id.clone(),
                    Reservation {
                        revision: binding.admission,
                        budget: lease.budget,
                    },
                )
                .is_some()
        {
            return Err(Error::Integrity);
        }
    }
    let mut serial = 0;
    for ticket in &state.queue {
        if ticket.serial <= serial
            || ticket.serial > state.serial
            || ticket.operation_id
                != crate::operation_id(state, ticket.serial, &ticket.candidate.task)?
            || !tasks.insert(&ticket.candidate.task)
            || !valid_candidate(&ticket.candidate, state)
        {
            return Err(Error::Integrity);
        }
        serial = ticket.serial;
    }
    let mut previous = 0;
    for start in &state.starts {
        if start.at < previous
            || start.at > state.observed
            || !state.policy.models.contains_key(&start.model)
        {
            return Err(Error::Integrity);
        }
        previous = start.at;
    }
    // Read the host registry's documented checkpoint representation rather
    // than trusting an independent, potentially stale copy of its work map.
    let view: HostWork =
        serde_json::from_value(serde_json::to_value(host).map_err(|_| Error::Integrity)?)
            .map_err(|_| Error::Integrity)?;
    if view.work != pool_work {
        return Err(Error::Integrity);
    }
    Ok(())
}

pub(crate) fn valid_candidate(candidate: &Candidate, state: &State) -> bool {
    token(&candidate.task)
        && state.policy.models.contains_key(&candidate.model)
        && match &candidate.identity {
            crate::IdentityMode::Named(name) => state.names.contains(name),
            crate::IdentityMode::Pooled | crate::IdentityMode::Ephemeral => true,
        }
}

#[derive(Deserialize)]
struct HostWork {
    work: BTreeMap<String, Reservation>,
}

#[derive(Deserialize, Eq, PartialEq)]
struct Reservation {
    revision: u64,
    budget: Budget,
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

fn private(info: &Metadata) -> bool {
    info.is_file() && info.uid() == uid() && info.mode() & 0o7777 == 0o600 && info.nlink() == 1
}

fn file_id(info: &Metadata) -> (u64, u64) {
    (info.dev(), info.ino())
}
