pub enum Affinity<'a> {
    Any,
    Sticky(&'a str),
    Preferred(&'a str),
    Required(&'a str),
    SameHost(&'a str),
    Dedicated(&'a str),
    IndependentReviewer { builder: &'a str },
}

impl Affinity<'_> {
    fn allows(&self, host: &str) -> bool {
        match self {
            Self::Required(id) | Self::SameHost(id) | Self::Dedicated(id) => *id == host,
            Self::IndependentReviewer { builder } => *builder != host,
            Self::Any | Self::Sticky(_) | Self::Preferred(_) => true,
        }
    }

    fn prefers(&self, host: &str) -> bool {
        matches!(self, Self::Sticky(id) | Self::Preferred(id) if *id == host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_affinity_and_independence_are_never_preferences() {
        assert!(Affinity::Required("mac").allows("mac"));
        assert!(!Affinity::SameHost("mac").allows("linux"));
        assert!(!Affinity::Dedicated("mac").allows("linux"));
        assert!(!Affinity::IndependentReviewer { builder: "mac" }.allows("mac"));
        assert!(Affinity::IndependentReviewer { builder: "mac" }.allows("linux"));
        assert!(Affinity::Sticky("mac").allows("linux"));
    }
}

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology::execution_capabilities::{
    ExecutionRequirements, WorkerCapabilities, WorkerSelection,
    eligibility::{Mode, Policy, Verdict},
};
use tixology_identity::managed_authority::valid_principal;

use crate::{Checkpoint, Error, Registry, Requirement};

const HOST_LABEL: &str = "project.host";

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactClaim {
    pub operation_id: String,
    pub path: String,
    pub signer: String,
    pub grant: String,
    pub version: u64,
    pub previous_generation: Option<String>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    #[serde(skip)]
    pub task: String,
    pub lease_seconds: u16,
    pub exact: ExactClaim,
    pub worker_selection: WorkerSelection,
}

impl ClaimRequest {
    pub fn route(&self) -> String {
        format!("/tasks/{}/claim", self.task)
    }
}

#[derive(Deserialize, Serialize)]
pub struct ClaimedTask {
    pub id: String,
    pub path: String,
}

/// Parse only the authenticated response to the exact request. Keep the token private.
#[derive(Deserialize, Serialize)]
pub struct ClaimReceipt {
    pub task: ClaimedTask,
    pub generation: String,
    pub token: String,
    pub claim_id: String,
    pub claim_grant_id: String,
    pub expires_at: u64,
}

pub enum ClaimOutcome {
    Accepted(ClaimReceipt),
    /// The adapter established that the request definitely did not acquire a lease.
    Rejected,
    Uncertain,
}

/// Trusted Tix claim-session attestation and dispatch eligibility evidence.
/// Callers must verify the broker responses before building this view.
pub struct ReadyView<'a> {
    pub project: &'a str,
    pub task: &'a str,
    pub host: &'a str,
    pub worker: &'a str,
    pub session: &'a str,
    pub host_generation: u64,
    pub branch: &'a str,
    /// Earliest expiry of the confirmed readiness and the session attestation.
    pub expires_ms: u64,
    pub policy_revision: u64,
    pub eligible: bool,
    pub capabilities: &'a WorkerCapabilities,
    pub exact: &'a ExactClaim,
}

#[derive(Clone, Copy)]
pub struct LiveView {
    pub now_ms: u64,
    pub connected: bool,
    pub quarantined: bool,
}

pub struct Placement<'a> {
    pub project: &'a str,
    pub task: &'a str,
    pub requirement: &'a Requirement,
    pub requirements: &'a ExecutionRequirements,
    pub eligibility: &'a Policy,
    /// Immutable operator-approved host alternatives for this task.
    pub allowed_hosts: &'a BTreeSet<String>,
    pub affinity: Affinity<'a>,
    pub lease_seconds: u16,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidPin,
    HostNotAllowed,
    Disconnected,
    Quarantined,
    Ineligible,
    Registry(Error),
    Persistence,
    BrokerRejected,
    Uncertain,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Registry(error)
    }
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "StoredReservation")]
pub struct Reservation {
    pub project: String,
    pub task: String,
    pub host: String,
    pub admission: u64,
    pub work_id: String,
    pub host_generation: u64,
    pub requirement_digest: [u8; 32],
    pub request: ClaimRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReservation {
    project: String,
    task: String,
    host: String,
    admission: u64,
    work_id: String,
    host_generation: u64,
    requirement_digest: [u8; 32],
    request: ClaimRequest,
}

impl From<StoredReservation> for Reservation {
    fn from(mut stored: StoredReservation) -> Self {
        stored.request.task = stored.task.clone();
        Self {
            project: stored.project,
            task: stored.task,
            host: stored.host,
            admission: stored.admission,
            work_id: stored.work_id,
            host_generation: stored.host_generation,
            requirement_digest: stored.requirement_digest,
            request: stored.request,
        }
    }
}

pub enum JournalEntry<'a> {
    Pending(&'a Reservation),
    Accepted(&'a Reservation, &'a ClaimReceipt),
    Released(&'a Reservation),
}

/// The adapter owns transport authentication and durable storage. Persistence
/// must atomically commit the checkpoint and corresponding journal entry.
/// An ambiguous storage result requires quarantining the adapter until reconciliation.
pub trait ClaimAdapter {
    fn live(&mut self, host: &str) -> LiveView;
    fn persist(&mut self, checkpoint: &Checkpoint, entry: JournalEntry<'_>) -> bool;
    fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome;
    /// Confirm the exact journal entry remains pending, under the same exclusive
    /// caller ownership used for persistence. An accepted entry cannot replay.
    fn is_pending(&mut self, _reservation: &Reservation) -> bool {
        false
    }
}

pub struct WakePermit {
    reservation: Reservation,
    receipt: ClaimReceipt,
}

impl WakePermit {
    pub fn reservation(&self) -> &Reservation {
        &self.reservation
    }

    pub fn receipt(&self) -> &ClaimReceipt {
        &self.receipt
    }
}

fn digest_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn labels(value: &impl Serialize) -> Option<BTreeSet<String>> {
    let value = serde_json::to_value(value).ok()?;
    match value.get(HOST_LABEL)? {
        serde_json::Value::String(value) => Some(BTreeSet::from([value.clone()])),
        serde_json::Value::Array(values) => values
            .iter()
            .map(|value| value.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

impl Placement<'_> {
    fn validate(&self, registry: &Registry) -> Result<(), Refusal> {
        if self.project != registry.state.project
            || tixology::validate_id(self.task).is_err()
            || self.allowed_hosts.is_empty()
            || !self
                .eligibility
                .fields()
                .get(HOST_LABEL)
                .is_some_and(|field| field.mode == Mode::Mandatory)
            || labels(self.requirements).as_ref() != Some(self.allowed_hosts)
            || self
                .allowed_hosts
                .iter()
                .any(|host| registry.host(host).is_none() || !self.affinity.allows(host))
            || self
                .eligibility
                .validate_requirements(self.requirements)
                .is_err()
            || !self.requirement.budget.valid_request()
            || !(1..=3600).contains(&self.lease_seconds)
        {
            return Err(Refusal::InvalidPin);
        }
        Ok(())
    }

    fn check(
        &self,
        registry: &Registry,
        view: &ReadyView<'_>,
        live: LiveView,
    ) -> Result<Requirement, Refusal> {
        if !live.connected {
            return Err(Refusal::Disconnected);
        }
        if live.quarantined {
            return Err(Refusal::Quarantined);
        }
        if !self.allowed_hosts.contains(view.host) {
            return Err(Refusal::HostNotAllowed);
        }
        let host = registry.host(view.host).ok_or(Error::MissingHost)?;
        let exact = view.exact;
        if view.project != self.project
            || view.task != self.task
            || tixology::validate_id(&exact.grant).is_err()
            || !exact.path.starts_with("/task/")
            || tixology::validate_path(&exact.path).is_err()
            || !view.branch.starts_with("/task/")
            || tixology::validate_path(view.branch).is_err()
            || !exact.path.starts_with(view.branch)
            || !digest_hex(&exact.operation_id)
            || exact
                .previous_generation
                .as_deref()
                .is_some_and(|generation| !digest_hex(generation))
            || !valid_principal(&exact.signer)
            || exact.signer != view.session
            || exact.signer == view.worker
            || exact.signer == registry.state.operator
            || !(1..=9_007_199_254_740_991).contains(&exact.version)
        {
            return Err(Refusal::InvalidPin);
        }
        if !view.eligible
            || view.expires_ms <= live.now_ms
            || view.worker != host.spec().public_key
            || view.host_generation != host.generation()
            || labels(view.capabilities) != Some(BTreeSet::from([view.host.to_owned()]))
            || self
                .eligibility
                .validate_capabilities(view.capabilities)
                .is_err()
            || Policy::evaluate(
                Some(self.eligibility),
                view.policy_revision,
                self.requirements,
                Some(view.capabilities),
            ) != Verdict::Eligible
        {
            return Err(Refusal::Ineligible);
        }
        if host.spec().os != self.requirement.os
            || host.spec().arch != self.requirement.arch
            || !host.spec().sandboxes.contains(&self.requirement.sandbox)
            || !host.spec().runtimes.contains_key(&self.requirement.runtime)
            || !self
                .requirement
                .capabilities
                .is_subset(&host.spec().capabilities)
        {
            return Err(Error::Unsupported.into());
        }
        let mut requirement = self.requirement.clone();
        if matches!(self.affinity, Affinity::Dedicated(_)) {
            // Reserve the enrolled maximum so later capacity increases cannot
            // open this host to another assignment during dedicated work.
            requirement.budget = host.spec().maximum;
        }
        Ok(requirement)
    }

    pub fn assess(
        &self,
        registry: &Registry,
        view: &ReadyView<'_>,
        live: LiveView,
    ) -> Result<(), Refusal> {
        self.validate(registry)?;
        let requirement = self.check(registry, view, live)?;
        if !registry
            .available(view.host, live.now_ms)?
            .contains(requirement.budget)
        {
            return Err(Error::Capacity.into());
        }
        Ok(())
    }

    /// Order eligible hosts by soft affinity, then by stable ID.
    pub fn choose_host<'a>(
        &self,
        registry: &Registry,
        candidates: impl IntoIterator<Item = (&'a ReadyView<'a>, LiveView)>,
    ) -> Option<&'a ReadyView<'a>> {
        candidates
            .into_iter()
            .filter_map(|(candidate, live)| {
                self.assess(registry, candidate, live)
                    .ok()
                    .map(|()| candidate)
            })
            .min_by_key(|candidate| (!self.affinity.prefers(candidate.host), candidate.host))
    }

    /// Replay the exact broker request for a durable pending admission.
    /// A rejection of a replay cannot prove the earlier attempt never acquired.
    pub fn replay_pending(
        &self,
        registry: &mut Registry,
        view: &ReadyView<'_>,
        reservation: Reservation,
        adapter: &mut impl ClaimAdapter,
    ) -> Result<WakePermit, Refusal> {
        self.validate(registry)?;
        let before = adapter.live(view.host);
        let requirement = self.check(registry, view, before)?;
        self.check_reservation(registry, view, &reservation, &requirement)?;
        registry.available(view.host, before.now_ms)?;
        if !adapter.is_pending(&reservation) {
            return Err(Refusal::Persistence);
        }
        match adapter.claim(&reservation.request) {
            ClaimOutcome::Accepted(receipt) => {
                self.complete(registry, view, reservation, receipt, before, adapter)
            }
            ClaimOutcome::Rejected | ClaimOutcome::Uncertain => Err(Refusal::Uncertain),
        }
    }

    fn request(&self, view: &ReadyView<'_>) -> ClaimRequest {
        ClaimRequest {
            task: self.task.into(),
            lease_seconds: self.lease_seconds,
            exact: view.exact.clone(),
            worker_selection: WorkerSelection {
                policy_revision: Some(view.policy_revision),
                capabilities: view.capabilities.clone(),
                ..WorkerSelection::default()
            },
        }
    }

    fn work_id(&self) -> String {
        format!("{:x}", Sha256::digest(self.task.as_bytes()))
    }

    fn requirement_digest(&self, requirement: &Requirement) -> Result<[u8; 32], Refusal> {
        let bytes = serde_json::to_vec(&(
            &self.requirements,
            &requirement.os,
            &requirement.arch,
            &requirement.sandbox,
            &requirement.runtime,
            &requirement.capabilities,
            &requirement.budget,
        ))
        .map_err(|_| Refusal::InvalidPin)?;
        Ok(Sha256::new()
            .chain_update(b"tix-placement-requirement-v1\0")
            .chain_update(bytes)
            .finalize()
            .into())
    }

    fn check_reservation(
        &self,
        registry: &Registry,
        view: &ReadyView<'_>,
        reservation: &Reservation,
        requirement: &Requirement,
    ) -> Result<(), Refusal> {
        if reservation.project != self.project
            || reservation.task != self.task
            || reservation.host != view.host
            || reservation.host_generation != view.host_generation
            || reservation.work_id != self.work_id()
            || reservation.requirement_digest != self.requirement_digest(requirement)?
            || reservation.request != self.request(view)
        {
            return Err(Refusal::InvalidPin);
        }
        let host = registry.host(view.host).ok_or(Error::MissingHost)?;
        let work = host.work.get(&reservation.work_id).ok_or(Error::Conflict)?;
        if work.revision != reservation.admission || work.budget != requirement.budget {
            return Err(Error::Conflict.into());
        }
        Ok(())
    }

    pub fn acquire(
        &self,
        registry: &mut Registry,
        view: &ReadyView<'_>,
        adapter: &mut impl ClaimAdapter,
    ) -> Result<WakePermit, Refusal> {
        self.validate(registry)?;
        let initial = adapter.live(view.host);
        let requirement = self.check(registry, view, initial)?;
        let work_id = self.work_id();
        let requirement_digest = self.requirement_digest(&requirement)?;
        let admission = registry.admit(view.host, &work_id, &requirement, initial.now_ms)?;
        let reservation = Reservation {
            project: self.project.into(),
            task: self.task.into(),
            host: view.host.into(),
            admission,
            work_id,
            host_generation: view.host_generation,
            requirement_digest,
            request: self.request(view),
        };
        if !adapter.persist(&registry.checkpoint(), JournalEntry::Pending(&reservation)) {
            return Err(Refusal::Persistence);
        }
        let before = adapter.live(view.host);
        self.check(registry, view, before)?;
        registry.available(view.host, before.now_ms)?;
        match adapter.claim(&reservation.request) {
            ClaimOutcome::Uncertain => Err(Refusal::Uncertain),
            ClaimOutcome::Rejected => {
                let retained = registry.checkpoint();
                registry.release(
                    view.host,
                    &reservation.work_id,
                    admission,
                    adapter.live(view.host).now_ms.max(before.now_ms),
                )?;
                if !adapter.persist(&registry.checkpoint(), JournalEntry::Released(&reservation)) {
                    registry.state = retained;
                    return Err(Refusal::Persistence);
                }
                Err(Refusal::BrokerRejected)
            }
            ClaimOutcome::Accepted(receipt) => {
                self.complete(registry, view, reservation, receipt, before, adapter)
            }
        }
    }

    fn complete(
        &self,
        registry: &Registry,
        view: &ReadyView<'_>,
        reservation: Reservation,
        receipt: ClaimReceipt,
        before: LiveView,
        adapter: &mut impl ClaimAdapter,
    ) -> Result<WakePermit, Refusal> {
        let after = adapter.live(view.host);
        if after.now_ms < before.now_ms || !receipt.matches(&reservation.request, after.now_ms) {
            return Err(Refusal::Uncertain);
        }
        if !adapter.persist(
            &registry.checkpoint(),
            JournalEntry::Accepted(&reservation, &receipt),
        ) {
            return Err(Refusal::Persistence);
        }
        let wake = adapter.live(view.host);
        if wake.now_ms < after.now_ms || !receipt.matches(&reservation.request, wake.now_ms) {
            return Err(Refusal::Uncertain);
        }
        let requirement = self.check(registry, view, wake)?;
        self.check_reservation(registry, view, &reservation, &requirement)?;
        registry.available(view.host, wake.now_ms)?;
        Ok(WakePermit {
            reservation,
            receipt,
        })
    }
}

impl ClaimReceipt {
    fn matches(&self, request: &ClaimRequest, now_ms: u64) -> bool {
        self.task.id == request.task
            && self.task.path == request.exact.path
            && self.claim_grant_id == request.exact.grant
            && digest_hex(&self.generation)
            && request.exact.previous_generation.as_ref() != Some(&self.generation)
            && digest_hex(&self.token)
            && self.claim_id == format!("{:x}", Sha256::digest(self.token.as_bytes()))
            && self.expires_at.checked_mul(1000).is_some_and(|expiration| {
                expiration > now_ms
                    && expiration <= now_ms.saturating_add(u64::from(request.lease_seconds) * 1000)
            })
    }
}
