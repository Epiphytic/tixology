//! Host-side CI assignment admission. The guest receives neither signing keys
//! nor access to the daemon's same-user control socket.

use std::collections::BTreeMap;

use bech32::{Bech32, primitives::decode::CheckedHrpstring};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest};

use crate::{Result, files::valid_id};

pub(crate) const RECOVERY_FORMAT: u32 = 2;

pub const MAX_CAPACITY: usize = 32;
pub const MAX_LISTENERS: usize = 32;
const MAX_LEASE_MS: u64 = 15 * 60 * 1000;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub project: String,
    pub policy_sha256: String,
    pub check: String,
    pub platform: String,
    pub image: String,
}

impl Binding {
    fn valid(&self) -> bool {
        let valid_token = |value: &str| {
            (1..=128).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"./_-:".contains(&byte))
        };
        valid_token(&self.project)
            && valid_token(&self.check)
            && valid_token(&self.platform)
            && hex_digest(&self.policy_sha256)
            && self.image.strip_prefix("sha256:").is_some_and(hex_digest)
    }
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn principal(npub: &str) -> Result<String> {
    if npub.len() != 63
        || !npub.starts_with("npub1")
        || npub.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Err("expected a canonical npub".into());
    }
    let code = CheckedHrpstring::new::<Bech32>(npub)?;
    let key: Vec<u8> = code.byte_iter().collect();
    if key.len() != 32 {
        return Err("invalid npub key length".into());
    }
    Ok(key.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub npub: String,
    pub issuer_npub: String,
    pub audience: String,
    pub capacity: usize,
    pub bindings: Vec<Binding>,
}

impl Listener {
    pub fn validate(&self) -> Result<()> {
        if principal(&self.npub)? == principal(&self.issuer_npub)?
            || !valid_id(&self.audience)
            || !(1..=MAX_CAPACITY).contains(&self.capacity)
            || !(1..=64).contains(&self.bindings.len())
            || !self.bindings.iter().all(Binding::valid)
        {
            return Err("invalid CI listener enrollment".into());
        }
        if self.bindings[1..]
            .iter()
            .any(|binding| binding.project != self.bindings[0].project)
        {
            return Err("CI listener bindings must use one project".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub listener: String,
    pub actor: String,
    pub audience: String,
    pub generation: u64,
    pub sequence: u64,
    pub run: String,
    pub binding: Binding,
    pub request_sha256: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Assignment {
    /// Both trusted participants sign the same assignment with their own actor.
    pub fn signing_request(&self, actor: &str) -> Result<Request> {
        let mut hash = Sha256::new();
        hash.update(b"tixology/agentd/ci-assignment/v1\0");
        hash.update(serde_json::to_vec(self)?);
        Ok(Request {
            actor: actor.into(),
            permission: Permission::Execute,
            grant_digest: Sha256::digest(self.binding.project.as_bytes()).into(),
            envelope_digest: hash.finalize().into(),
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAssignment {
    pub assignment: Assignment,
    pub issuer: SignedRequest,
    pub listener: SignedRequest,
}

fn verify_signature(signed: &SignedRequest, assignment: &Assignment, npub: &str) -> Result<()> {
    if signed.request != assignment.signing_request(&principal(npub)?)? {
        return Err("CI assignment signature scope differs".into());
    }
    signed
        .verify()
        .map_err(|_| "invalid CI assignment signature")?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Recovering,
    Paused,
    Draining,
    Ready,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Status {},
    Resume {},
    Pause {},
    Drain {},
    Restart {},
    Revoke {},
    Reconcile { run: String },
    Reserve { signed: Box<SignedAssignment> },
    Finish { assignment: Box<Assignment> },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    generation: u64,
    mode: Mode,
    sequence: u64,
    operations: BTreeMap<String, Assignment>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub id: String,
    pub generation: u64,
    pub mode: Mode,
    pub capacity: usize,
    pub in_flight: usize,
    pub accepts_assignments: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<Binding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<String>,
}

impl Status {
    pub(crate) fn apply_daemon_pause(&mut self, paused: bool) {
        if paused && self.mode == Mode::Ready {
            self.mode = Mode::Paused;
            self.accepts_assignments = false;
        }
    }
}

impl State {
    fn status(&self, id: String, listener: &Listener) -> Status {
        Status {
            id,
            generation: self.generation,
            mode: self.mode,
            capacity: listener.capacity,
            in_flight: self.operations.len(),
            accepts_assignments: self.mode == Mode::Ready
                && self.operations.len() < listener.capacity,
            bindings: listener.bindings.clone(),
            operations: self.operations.keys().cloned().collect(),
        }
    }

    fn empty(&self) -> bool {
        self.operations.is_empty()
    }

    fn start(&mut self) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("CI listener generation exhausted")?;
        self.mode = if self.empty() {
            Mode::Paused
        } else {
            Mode::Recovering
        };
        self.sequence = 0;
        Ok(())
    }

    fn apply(
        &mut self,
        id: &str,
        listener: &Listener,
        operation: &Operation,
        now: u64,
    ) -> Result<()> {
        match operation {
            Operation::Status {} => Ok(()),
            Operation::Resume {} if self.mode != Mode::Recovering => {
                self.mode = Mode::Ready;
                Ok(())
            }
            Operation::Resume {} => Err("CI listener requires reconciliation".into()),
            Operation::Pause {} | Operation::Drain {} if self.mode == Mode::Recovering => {
                Err("CI listener requires reconciliation".into())
            }
            Operation::Pause {} => {
                self.mode = Mode::Paused;
                Ok(())
            }
            Operation::Drain {} => {
                self.mode = Mode::Draining;
                Ok(())
            }
            Operation::Restart {} | Operation::Revoke {} => self.start(),
            Operation::Reconcile { run } => self.reconcile(run),
            Operation::Reserve { signed } => self.reserve(id, listener, signed, now),
            Operation::Finish { assignment } => self.finish(assignment, now),
        }
    }

    fn reserve(
        &mut self,
        id: &str,
        listener: &Listener,
        signed: &SignedAssignment,
        now: u64,
    ) -> Result<()> {
        let assignment = &signed.assignment;
        self.check(id, listener, assignment, now)?;
        verify_signature(&signed.issuer, assignment, &listener.issuer_npub)?;
        verify_signature(&signed.listener, assignment, &listener.npub)?;
        self.sequence = assignment.sequence;
        self.operations
            .insert(assignment.run.clone(), assignment.clone());
        Ok(())
    }

    fn check(
        &self,
        id: &str,
        listener: &Listener,
        assignment: &Assignment,
        now: u64,
    ) -> Result<()> {
        if assignment.listener != id
            || assignment.actor != listener.npub
            || assignment.audience != listener.audience
            || !listener.bindings.contains(&assignment.binding)
            || !hex_digest(&assignment.request_sha256)
            || !valid_id(&assignment.run)
        {
            return Err("CI assignment scope differs".into());
        }
        if self.mode != Mode::Ready
            || assignment.generation != self.generation
            || assignment.sequence <= self.sequence
        {
            return Err("CI assignment is stale or listener is unavailable".into());
        }
        if assignment.issued_at > now
            || now >= assignment.expires_at
            || assignment.expires_at.saturating_sub(assignment.issued_at) > MAX_LEASE_MS
        {
            return Err("CI assignment lease is outside its validity window".into());
        }
        if self.operations.len() >= listener.capacity
            || self.operations.contains_key(&assignment.run)
        {
            return Err("CI listener capacity is unavailable".into());
        }
        Ok(())
    }

    fn finish(&mut self, assignment: &Assignment, now: u64) -> Result<()> {
        // Expiry ends authorization to execute, but the stopped guest still needs cleanup.
        if assignment.generation != self.generation
            || now < assignment.issued_at
            || self.operations.get(&assignment.run) != Some(assignment)
        {
            return Err("CI execution is stale or unknown".into());
        }
        self.operations.remove(&assignment.run);
        Ok(())
    }

    fn reconcile(&mut self, run: &str) -> Result<()> {
        if self.mode == Mode::Ready {
            return Err("pause or drain the CI listener before reconciliation".into());
        }
        if self.operations.remove(run).is_none() {
            return Err("unknown CI execution".into());
        }
        if self.empty() && self.mode == Mode::Recovering {
            self.mode = Mode::Paused;
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    listener: Listener,
    state: State,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registry {
    generation: u64,
    listeners: BTreeMap<String, Entry>,
}

impl Registry {
    pub(crate) fn recover(
        root: &crate::files::Root,
        desired: &crate::files::Desired,
        accepted: bool,
    ) -> Result<Self> {
        let requires_checkpoint = accepted
            && (desired.ci_generation != 0
                || desired.config.agents.iter().any(|agent| agent.ci.is_some()));
        let registry: Self = match root.ci_checkpoint()? {
            Some(bytes) => serde_json::from_slice(&bytes)?,
            None if requires_checkpoint => return Err("CI listener checkpoint is missing".into()),
            None => Self::default(),
        };
        if registry.generation < desired.ci_generation
            || (requires_checkpoint && registry.generation == 0)
        {
            return Err("CI listener checkpoint generation is stale".into());
        }
        registry.configured(&desired.config, true)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn persist(&self, root: &crate::files::Root) -> Result<()> {
        if self.generation != 0 {
            root.persist_ci(&serde_json::to_vec(self)?)?;
        }
        Ok(())
    }

    pub(crate) fn configured(
        &self,
        config: &crate::files::Config,
        restarting: bool,
    ) -> Result<Self> {
        let mut next = self.clone();
        for (id, entry) in &self.listeners {
            let current = config.agents.iter().find(|agent| &agent.id == id);
            if current.and_then(|agent| agent.ci.as_ref()) != Some(&entry.listener) {
                if !entry.state.empty() || entry.state.mode == Mode::Ready {
                    return Err(
                        "drain and reconcile the CI listener before changing its enrollment".into(),
                    );
                }
                next.listeners.remove(id);
            }
        }
        for agent in &config.agents {
            if let Some(listener) = &agent.ci {
                let entry = next
                    .listeners
                    .entry(agent.id.clone())
                    .or_insert_with(|| Entry {
                        listener: listener.clone(),
                        state: State::default(),
                    });
                if restarting || entry.state.generation == 0 {
                    entry.state.generation = next.generation;
                    entry.state.start()?;
                    next.generation = entry.state.generation;
                }
            }
        }
        Ok(next)
    }

    pub(crate) fn status(&self, id: &str) -> Option<Status> {
        self.listeners
            .get(id)
            .map(|entry| entry.state.status(id.into(), &entry.listener))
    }

    pub(crate) fn apply(&mut self, id: &str, operation: &Operation, now: u64) -> Result<Status> {
        let entry = self.listeners.get_mut(id).ok_or("unknown CI listener")?;
        if matches!(operation, Operation::Restart {} | Operation::Revoke {}) {
            entry.state.generation = self.generation;
        }
        entry.state.apply(id, &entry.listener, operation, now)?;
        self.generation = self.generation.max(entry.state.generation);
        Ok(entry.state.status(id.into(), &entry.listener))
    }
}

/// Verify both signatures against the listener enrollment on the trusted host.
pub(crate) fn verify_review_assignment(
    root: &crate::files::Root,
    signed: &SignedAssignment,
) -> Result<()> {
    let assignment = &signed.assignment;
    let config = root.config()?;
    let listener = config
        .agents
        .iter()
        .find(|agent| agent.id == assignment.listener)
        .and_then(|agent| agent.ci.as_ref())
        .ok_or("unknown CI listener")?;
    if assignment.actor != listener.npub
        || assignment.audience != listener.audience
        || !listener.bindings.contains(&assignment.binding)
        || !reservation_is_current(root.path(), assignment)?
    {
        return Err("CI review reservation is stale or differs".into());
    }
    verify_signature(&signed.issuer, assignment, &listener.issuer_npub)?;
    verify_signature(&signed.listener, assignment, &listener.npub)
}

/// Check the exact reserved assignment in the daemon's private durable checkpoint.
/// Supervisors must also check current issuer authorization and source refs.
pub fn reservation_is_current(root: &std::path::Path, assignment: &Assignment) -> Result<bool> {
    let root = crate::files::Root::open(root)?;
    let Some(bytes) = root.ci_checkpoint()? else {
        return Ok(false);
    };
    let registry: Registry = serde_json::from_slice(&bytes)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis();
    Ok(registry
        .listeners
        .get(&assignment.listener)
        .is_some_and(|entry| {
            entry.state.mode != Mode::Recovering
                && entry.state.generation == assignment.generation
                && entry.state.operations.get(&assignment.run) == Some(assignment)
                && now >= u128::from(assignment.issued_at)
                && now < u128::from(assignment.expires_at)
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_releases_only_the_exact_expired_assignment() {
        let expired = Assignment {
            listener: "listener".into(),
            actor: "actor".into(),
            audience: "host".into(),
            generation: 2,
            sequence: 1,
            run: "expired".into(),
            binding: Binding {
                project: "project".into(),
                policy_sha256: "policy".into(),
                check: "check".into(),
                platform: "platform".into(),
                image: "image".into(),
            },
            request_sha256: "request".into(),
            issued_at: 100,
            expires_at: 200,
        };
        let active = Assignment {
            run: "active".into(),
            sequence: 2,
            expires_at: 300,
            ..expired.clone()
        };
        let mut state = State {
            generation: 2,
            sequence: 2,
            operations: [
                (expired.run.clone(), expired.clone()),
                (active.run.clone(), active.clone()),
            ]
            .into(),
            ..State::default()
        };
        let mismatched = Assignment {
            expires_at: 201,
            ..expired.clone()
        };
        assert!(state.finish(&mismatched, 200).is_err());
        assert!(state.finish(&expired, 99).is_err());
        assert_eq!(state.operations.len(), 2);
        state.finish(&expired, 200).unwrap();
        assert!(state.finish(&expired, 200).is_err());
        assert_eq!(
            state.operations,
            BTreeMap::from([(active.run.clone(), active)])
        );
        assert_eq!(state.sequence, 2);
    }
}
