//! Closed, bounded workflow packages. Evaluation consumes facts supplied by the caller.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use oxrdf::{
    NamedOrBlankNode, Term,
    vocab::{rdf, xsd},
};
use oxttl::TurtleParser;
use sha2::{Digest, Sha256};

pub mod budget;

#[cfg(feature = "workflow-role-preview")]
pub mod composition;

pub mod governance;
#[cfg(feature = "managed-authority")]
pub mod managed_authority;
#[cfg(feature = "managed-events")]
pub mod managed_events;
#[cfg(feature = "managed-templates")]
pub mod managed_templates;
#[cfg(feature = "managed-workflows")]
pub mod managed_workflows;
pub mod quality;
pub mod ratchet;

pub const WORKFLOW_ENGINE_VERSION: u32 = 1;
pub const WORKFLOW_VOCABULARY: &str = "https://tixology.dev/workflow/v1#";
pub const MAX_SOURCE_BYTES: usize = 128 * 1024;

/// Turtle sources for the immutable official workflow packages.
pub const OFFICIAL_PACKAGE_SOURCES: [&str; 2] = [
    include_str!("../packages/predetermined-tree.ttl"),
    include_str!("../packages/suggestion-pool.ttl"),
];

const MAX_TRIPLES: usize = 2048;
const MAX_GRAPH_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationError {
    Turtle,
    Limit,
    Schema,
    Ambiguous,
    Reachability,
    AutomaticCycle,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Turtle => "invalid workflow Turtle",
            Self::Limit => "workflow package exceeds a size limit",
            Self::Schema => "workflow package violates the closed schema",
            Self::Ambiguous => "workflow has overlapping transition guards",
            Self::Reachability => {
                "every state must be reachable and have a path to a terminal state"
            }
            Self::AutomaticCycle => "workflow has an automatic transition cycle",
        })
    }
}

impl std::error::Error for ValidationError {}

#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    pub phase_ready: bool,
    pub current_revision: bool,
    pub independent_reviewer: bool,
    /// A live role lease verified by the caller for this transition.
    #[cfg(feature = "workflow-role-preview")]
    pub active_role_lease: bool,
    /// The caller verified that another attempt is available at the approved revision.
    #[cfg(feature = "workflow-role-preview")]
    pub rework_available: bool,
    /// The caller verified that the integrator is independent.
    #[cfg(feature = "workflow-role-preview")]
    pub independent_integrator: bool,
    /// The caller verified a separate authorization for this integration.
    #[cfg(feature = "workflow-role-preview")]
    pub integration_authorized: bool,
    /// The caller verified that the hold controller is independent.
    #[cfg(feature = "workflow-role-preview")]
    pub independent_hold_controller: bool,
    /// The caller verified that the maintainer is independent for this action.
    #[cfg(feature = "workflow-role-preview")]
    pub independent_maintainer: bool,
    /// The caller configured the approval gate for this workflow instance.
    #[cfg(feature = "workflow-role-preview")]
    pub approval_gate_enabled: bool,
}

impl Facts {
    pub const fn new(
        phase_ready: bool,
        current_revision: bool,
        independent_reviewer: bool,
    ) -> Self {
        Self {
            phase_ready,
            current_revision,
            independent_reviewer,
            #[cfg(feature = "workflow-role-preview")]
            active_role_lease: false,
            #[cfg(feature = "workflow-role-preview")]
            rework_available: false,
            #[cfg(feature = "workflow-role-preview")]
            independent_integrator: false,
            #[cfg(feature = "workflow-role-preview")]
            integration_authorized: false,
            #[cfg(feature = "workflow-role-preview")]
            independent_hold_controller: false,
            #[cfg(feature = "workflow-role-preview")]
            independent_maintainer: false,
            #[cfg(feature = "workflow-role-preview")]
            approval_gate_enabled: false,
        }
    }

    fn mask(self) -> GuardMask {
        let mask = (GuardMask::from(self.phase_ready) * Guard::PhaseReady.bit())
            | (GuardMask::from(self.current_revision) * Guard::CurrentRevision.bit())
            | (GuardMask::from(self.independent_reviewer) * Guard::IndependentReviewer.bit());
        #[cfg(feature = "workflow-role-preview")]
        let mask = mask
            | (GuardMask::from(self.active_role_lease) * Guard::ActiveRoleLease.bit())
            | (GuardMask::from(self.rework_available) * Guard::ReworkAvailable.bit())
            | (GuardMask::from(self.independent_integrator) * Guard::IndependentIntegrator.bit())
            | (GuardMask::from(self.integration_authorized) * Guard::IntegrationAuthorized.bit())
            | (GuardMask::from(self.independent_hold_controller)
                * Guard::IndependentHoldController.bit())
            | (GuardMask::from(self.independent_maintainer) * Guard::IndependentMaintainer.bit())
            | (GuardMask::from(self.approval_gate_enabled) * Guard::ApprovalGateEnabled.bit());
        mask
    }
}

/// The lease window for the work affected by a transition.
///
/// The caller verifies the lease and separately verifies the actor's role.
/// A hold controller or maintainer can act on work leased to another role.
#[cfg(feature = "workflow-role-preview")]
#[derive(Clone, Copy, Debug)]
pub struct LeaseWindow<'a> {
    pub generation: &'a str,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// Trusted workflow inputs at the time of selection.
///
/// Time values use the same caller-supplied clock. The request identities are
/// those already accepted for this workflow instance.
#[cfg(feature = "workflow-role-preview")]
#[derive(Clone, Copy, Debug)]
pub struct SelectionState<'a> {
    pub stage: &'a str,
    pub revision: u64,
    pub now: u64,
    pub last_event_at: u64,
    pub last_sequence: u64,
    pub lease: Option<LeaseWindow<'a>>,
    pub accepted_requests: &'a BTreeSet<String>,
}

/// Typed event from a caller that verified the actor, role and evidence.
#[cfg(feature = "workflow-role-preview")]
#[derive(Clone, Copy, Debug)]
pub struct SelectionEvent<'a> {
    pub role: &'a str,
    pub event: &'a str,
    pub kind: EventKind,
    pub revision: u64,
    pub sequence: u64,
    pub request_id: &'a str,
    pub lease_generation: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Evidence {
    Artifact,
    PhaseReview,
    OntologyReview,
    #[cfg(feature = "workflow-role-preview")]
    TechnicalReview,
    #[cfg(feature = "workflow-role-preview")]
    RejectedAttempt,
    WorktreeEnrollment,
    TixReview,
    Integration,
    #[cfg(feature = "workflow-role-preview")]
    VerifiedTaskIntegration,
    #[cfg(feature = "workflow-role-preview")]
    HoldRequest,
    #[cfg(feature = "workflow-role-preview")]
    HoldCheckpoint,
    #[cfg(feature = "workflow-role-preview")]
    ResolvedHold,
    #[cfg(feature = "workflow-role-preview")]
    TaskAuthorizationRequest,
    #[cfg(feature = "workflow-role-preview")]
    TaskAuthorizationDecision,
    #[cfg(feature = "workflow-role-preview")]
    ApprovedTaskAuthorization,
    #[cfg(feature = "workflow-role-preview")]
    BuilderStart,
    #[cfg(feature = "workflow-role-preview")]
    CommittedArtifact,
    #[cfg(feature = "workflow-role-preview")]
    VerifiedTaskSingleParentIntegration,
    #[cfg(feature = "workflow-role-preview")]
    VerifiedTaskReplayedIntegration,
    #[cfg(feature = "workflow-role-preview")]
    VerifiedTaskCloseout,
    #[cfg(feature = "workflow-role-preview")]
    ObservedIntegrationHeadChange,
    #[cfg(feature = "workflow-role-preview")]
    ReworkBasis,
}

impl Evidence {
    pub fn name(self) -> &'static str {
        match self {
            Self::Artifact => "artifact",
            Self::PhaseReview => "phaseReview",
            Self::OntologyReview => "ontologyReview",
            #[cfg(feature = "workflow-role-preview")]
            Self::TechnicalReview => "technicalReview",
            #[cfg(feature = "workflow-role-preview")]
            Self::RejectedAttempt => "rejectedAttempt",
            Self::WorktreeEnrollment => "worktreeEnrollment",
            Self::TixReview => "tixReview",
            Self::Integration => "integration",
            #[cfg(feature = "workflow-role-preview")]
            Self::VerifiedTaskIntegration => "verifiedTaskIntegration",
            #[cfg(feature = "workflow-role-preview")]
            Self::HoldRequest => "holdRequest",
            #[cfg(feature = "workflow-role-preview")]
            Self::HoldCheckpoint => "holdCheckpoint",
            #[cfg(feature = "workflow-role-preview")]
            Self::ResolvedHold => "resolvedHold",
            #[cfg(feature = "workflow-role-preview")]
            Self::TaskAuthorizationRequest => "taskAuthorizationRequest",
            #[cfg(feature = "workflow-role-preview")]
            Self::TaskAuthorizationDecision => "taskAuthorizationDecision",
            #[cfg(feature = "workflow-role-preview")]
            Self::ApprovedTaskAuthorization => "approvedTaskAuthorization",
            #[cfg(feature = "workflow-role-preview")]
            Self::BuilderStart => "builderStart",
            #[cfg(feature = "workflow-role-preview")]
            Self::CommittedArtifact => "committedArtifact",
            #[cfg(feature = "workflow-role-preview")]
            Self::VerifiedTaskSingleParentIntegration => "verifiedTaskSingleParentIntegration",
            #[cfg(feature = "workflow-role-preview")]
            Self::VerifiedTaskReplayedIntegration => "verifiedTaskReplayedIntegration",
            #[cfg(feature = "workflow-role-preview")]
            Self::VerifiedTaskCloseout => "verifiedTaskCloseout",
            #[cfg(feature = "workflow-role-preview")]
            Self::ObservedIntegrationHeadChange => "observedIntegrationHeadChange",
            #[cfg(feature = "workflow-role-preview")]
            Self::ReworkBasis => "reworkBasis",
        }
    }

    fn parse(iri: &str) -> Result<Self, ValidationError> {
        match iri.strip_prefix(WORKFLOW_VOCABULARY) {
            Some("artifact") => Ok(Self::Artifact),
            Some("phaseReview") => Ok(Self::PhaseReview),
            Some("ontologyReview") => Ok(Self::OntologyReview),
            #[cfg(feature = "workflow-role-preview")]
            Some("technicalReview") => Ok(Self::TechnicalReview),
            #[cfg(feature = "workflow-role-preview")]
            Some("rejectedAttempt") => Ok(Self::RejectedAttempt),
            Some("worktreeEnrollment") => Ok(Self::WorktreeEnrollment),
            Some("tixReview") => Ok(Self::TixReview),
            Some("integration") => Ok(Self::Integration),
            #[cfg(feature = "workflow-role-preview")]
            Some("verifiedTaskIntegration") => Ok(Self::VerifiedTaskIntegration),
            #[cfg(feature = "workflow-role-preview")]
            Some("verifiedTaskReplayedIntegration") => Ok(Self::VerifiedTaskReplayedIntegration),
            #[cfg(feature = "workflow-role-preview")]
            Some("holdRequest") => Ok(Self::HoldRequest),
            #[cfg(feature = "workflow-role-preview")]
            Some("holdCheckpoint") => Ok(Self::HoldCheckpoint),
            #[cfg(feature = "workflow-role-preview")]
            Some("resolvedHold") => Ok(Self::ResolvedHold),
            #[cfg(feature = "workflow-role-preview")]
            Some("taskAuthorizationRequest") => Ok(Self::TaskAuthorizationRequest),
            #[cfg(feature = "workflow-role-preview")]
            Some("taskAuthorizationDecision") => Ok(Self::TaskAuthorizationDecision),
            #[cfg(feature = "workflow-role-preview")]
            Some("approvedTaskAuthorization") => Ok(Self::ApprovedTaskAuthorization),
            #[cfg(feature = "workflow-role-preview")]
            Some("builderStart") => Ok(Self::BuilderStart),
            #[cfg(feature = "workflow-role-preview")]
            Some("committedArtifact") => Ok(Self::CommittedArtifact),
            #[cfg(feature = "workflow-role-preview")]
            Some("verifiedTaskSingleParentIntegration") => {
                Ok(Self::VerifiedTaskSingleParentIntegration)
            }
            #[cfg(feature = "workflow-role-preview")]
            Some("verifiedTaskCloseout") => Ok(Self::VerifiedTaskCloseout),
            #[cfg(feature = "workflow-role-preview")]
            Some("observedIntegrationHeadChange") => Ok(Self::ObservedIntegrationHeadChange),
            #[cfg(feature = "workflow-role-preview")]
            Some("reworkBasis") => Ok(Self::ReworkBasis),
            _ => Err(ValidationError::Schema),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterOperation {
    SubmitArtifact,
    ReviewPhaseDependencies,
    ReviewOntology,
    #[cfg(feature = "workflow-role-preview")]
    ReviewTechnical,
    #[cfg(feature = "workflow-role-preview")]
    RequestReviewChanges,
    #[cfg(feature = "workflow-role-preview")]
    EnrollRework,
    EnrollWorktree,
    ReviewTix,
    Integrate,
    #[cfg(feature = "workflow-role-preview")]
    RecordTaskIntegration,
    #[cfg(feature = "workflow-role-preview")]
    RequestBuilderHold,
    #[cfg(feature = "workflow-role-preview")]
    AcknowledgeBuilderHold,
    #[cfg(feature = "workflow-role-preview")]
    ResumeBuilderHold,
    #[cfg(feature = "workflow-role-preview")]
    RequestTaskAuthorization,
    #[cfg(feature = "workflow-role-preview")]
    ApproveTaskAuthorization,
    #[cfg(feature = "workflow-role-preview")]
    RejectTaskAuthorization,
    #[cfg(feature = "workflow-role-preview")]
    StartBuildExecution,
    #[cfg(feature = "workflow-role-preview")]
    DispatchCommittedArtifact,
    #[cfg(feature = "workflow-role-preview")]
    InvalidateIntegrationHead,
    Closeout,
}

impl AdapterOperation {
    pub fn name(self) -> &'static str {
        match self {
            Self::SubmitArtifact => "submitArtifact",
            Self::ReviewPhaseDependencies => "reviewPhaseDependencies",
            Self::ReviewOntology => "reviewOntology",
            #[cfg(feature = "workflow-role-preview")]
            Self::ReviewTechnical => "reviewTechnical",
            #[cfg(feature = "workflow-role-preview")]
            Self::RequestReviewChanges => "requestReviewChanges",
            #[cfg(feature = "workflow-role-preview")]
            Self::EnrollRework => "enrollRework",
            Self::EnrollWorktree => "enrollWorktree",
            Self::ReviewTix => "reviewTix",
            Self::Integrate => "integrate",
            #[cfg(feature = "workflow-role-preview")]
            Self::RecordTaskIntegration => "recordTaskIntegration",
            #[cfg(feature = "workflow-role-preview")]
            Self::RequestBuilderHold => "requestBuilderHold",
            #[cfg(feature = "workflow-role-preview")]
            Self::AcknowledgeBuilderHold => "acknowledgeBuilderHold",
            #[cfg(feature = "workflow-role-preview")]
            Self::ResumeBuilderHold => "resumeBuilderHold",
            #[cfg(feature = "workflow-role-preview")]
            Self::RequestTaskAuthorization => "requestTaskAuthorization",
            #[cfg(feature = "workflow-role-preview")]
            Self::ApproveTaskAuthorization => "approveTaskAuthorization",
            #[cfg(feature = "workflow-role-preview")]
            Self::RejectTaskAuthorization => "rejectTaskAuthorization",
            #[cfg(feature = "workflow-role-preview")]
            Self::StartBuildExecution => "startBuildExecution",
            #[cfg(feature = "workflow-role-preview")]
            Self::DispatchCommittedArtifact => "dispatchCommittedArtifact",
            #[cfg(feature = "workflow-role-preview")]
            Self::InvalidateIntegrationHead => "invalidateIntegrationHead",
            Self::Closeout => "closeout",
        }
    }

    fn parse(iri: &str) -> Result<Self, ValidationError> {
        match iri.strip_prefix(WORKFLOW_VOCABULARY) {
            Some("submitArtifact") => Ok(Self::SubmitArtifact),
            Some("reviewPhaseDependencies") => Ok(Self::ReviewPhaseDependencies),
            Some("reviewOntology") => Ok(Self::ReviewOntology),
            #[cfg(feature = "workflow-role-preview")]
            Some("reviewTechnical") => Ok(Self::ReviewTechnical),
            #[cfg(feature = "workflow-role-preview")]
            Some("requestReviewChanges") => Ok(Self::RequestReviewChanges),
            #[cfg(feature = "workflow-role-preview")]
            Some("enrollRework") => Ok(Self::EnrollRework),
            Some("enrollWorktree") => Ok(Self::EnrollWorktree),
            Some("reviewTix") => Ok(Self::ReviewTix),
            Some("integrate") => Ok(Self::Integrate),
            #[cfg(feature = "workflow-role-preview")]
            Some("recordTaskIntegration") => Ok(Self::RecordTaskIntegration),
            #[cfg(feature = "workflow-role-preview")]
            Some("requestBuilderHold") => Ok(Self::RequestBuilderHold),
            #[cfg(feature = "workflow-role-preview")]
            Some("acknowledgeBuilderHold") => Ok(Self::AcknowledgeBuilderHold),
            #[cfg(feature = "workflow-role-preview")]
            Some("resumeBuilderHold") => Ok(Self::ResumeBuilderHold),
            #[cfg(feature = "workflow-role-preview")]
            Some("requestTaskAuthorization") => Ok(Self::RequestTaskAuthorization),
            #[cfg(feature = "workflow-role-preview")]
            Some("approveTaskAuthorization") => Ok(Self::ApproveTaskAuthorization),
            #[cfg(feature = "workflow-role-preview")]
            Some("rejectTaskAuthorization") => Ok(Self::RejectTaskAuthorization),
            #[cfg(feature = "workflow-role-preview")]
            Some("startBuildExecution") => Ok(Self::StartBuildExecution),
            #[cfg(feature = "workflow-role-preview")]
            Some("dispatchCommittedArtifact") => Ok(Self::DispatchCommittedArtifact),
            #[cfg(feature = "workflow-role-preview")]
            Some("invalidateIntegrationHead") => Ok(Self::InvalidateIntegrationHead),
            Some("closeout") => Ok(Self::Closeout),
            _ => Err(ValidationError::Schema),
        }
    }
}

/// An input supplied by the caller from the current task context.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AdapterArgument {
    /// The task identifier from the scoped request.
    TaskId,
    /// The unsigned work revision checked by the adapter.
    WorkRevision,
}

impl AdapterArgument {
    fn parse(iri: &str) -> Result<Self, ValidationError> {
        match iri.strip_prefix(WORKFLOW_VOCABULARY) {
            Some("taskId") => Ok(Self::TaskId),
            Some("workRevision") => Ok(Self::WorkRevision),
            _ => Err(ValidationError::Schema),
        }
    }
}

/// A binding to a known operation and its typed context arguments.
#[derive(Debug)]
pub struct AdapterBinding {
    pub operation: AdapterOperation,
    pub arguments: BTreeSet<AdapterArgument>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    Unavailable,
    EventKind,
    Guard,
    Evidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Signed,
    Automatic,
}

/// A package-declared test scenario for a transition's handoff.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BoundaryFixture {
    HandoffSuccess,
    WorkerDeathBeforeCommit,
    WorkerDeathAfterCommitBeforeReply,
    WorkerDeathAfterNotificationBeforeClaim,
    DisconnectAndReplay,
    DuplicateDelivery,
    StaleRevision,
    ExpiredLease,
    ApprovalGateEnabled,
    ApprovalGateDisabled,
}

impl BoundaryFixture {
    #[cfg(any(feature = "lean-model", feature = "workflow-role-preview"))]
    pub fn name(self) -> &'static str {
        match self {
            Self::HandoffSuccess => "handoffSuccess",
            Self::WorkerDeathBeforeCommit => "workerDeathBeforeCommit",
            Self::WorkerDeathAfterCommitBeforeReply => "workerDeathAfterCommitBeforeReply",
            Self::WorkerDeathAfterNotificationBeforeClaim => {
                "workerDeathAfterNotificationBeforeClaim"
            }
            Self::DisconnectAndReplay => "disconnectAndReplay",
            Self::DuplicateDelivery => "duplicateDelivery",
            Self::StaleRevision => "staleRevision",
            Self::ExpiredLease => "expiredLease",
            Self::ApprovalGateEnabled => "approvalGateEnabled",
            Self::ApprovalGateDisabled => "approvalGateDisabled",
        }
    }

    fn parse(iri: &str) -> Result<Self, ValidationError> {
        match iri.strip_prefix(WORKFLOW_VOCABULARY) {
            Some("handoffSuccess") => Ok(Self::HandoffSuccess),
            Some("workerDeathBeforeCommit") => Ok(Self::WorkerDeathBeforeCommit),
            Some("workerDeathAfterCommitBeforeReply") => {
                Ok(Self::WorkerDeathAfterCommitBeforeReply)
            }
            Some("workerDeathAfterNotificationBeforeClaim") => {
                Ok(Self::WorkerDeathAfterNotificationBeforeClaim)
            }
            Some("disconnectAndReplay") => Ok(Self::DisconnectAndReplay),
            Some("duplicateDelivery") => Ok(Self::DuplicateDelivery),
            Some("staleRevision") => Ok(Self::StaleRevision),
            Some("expiredLease") => Ok(Self::ExpiredLease),
            Some("approvalGateEnabled") => Ok(Self::ApprovalGateEnabled),
            Some("approvalGateDisabled") => Ok(Self::ApprovalGateDisabled),
            _ => Err(ValidationError::Schema),
        }
    }
}

type GuardMask = u16;

pub const GUARD_REGISTRY_VERSION: u32 = 1;

/// A validated workflow fact. Discriminants are the existing runtime mask bits.
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Guard {
    PhaseReady = 1,
    CurrentRevision = 2,
    IndependentReviewer = 4,
    #[cfg(feature = "workflow-role-preview")]
    ActiveRoleLease = 8,
    #[cfg(feature = "workflow-role-preview")]
    ReworkAvailable = 16,
    #[cfg(feature = "workflow-role-preview")]
    IndependentIntegrator = 32,
    #[cfg(feature = "workflow-role-preview")]
    IntegrationAuthorized = 64,
    #[cfg(feature = "workflow-role-preview")]
    IndependentHoldController = 128,
    #[cfg(feature = "workflow-role-preview")]
    IndependentMaintainer = 256,
    #[cfg(feature = "workflow-role-preview")]
    FreshEvent = 512,
    #[cfg(feature = "workflow-role-preview")]
    ApprovalGateEnabled = 1024,
}

const GUARD_REGISTRY: &[(Guard, &str)] = &[
    (Guard::PhaseReady, "phaseReady"),
    (Guard::CurrentRevision, "currentRevision"),
    (Guard::IndependentReviewer, "independentReviewer"),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::ActiveRoleLease, "activeRoleLease"),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::ReworkAvailable, "reworkAvailable"),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::IndependentIntegrator, "independentIntegrator"),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::IntegrationAuthorized, "integrationAuthorized"),
    #[cfg(feature = "workflow-role-preview")]
    (
        Guard::IndependentHoldController,
        "independentHoldController",
    ),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::IndependentMaintainer, "independentMaintainer"),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::FreshEvent, "freshEvent"),
    #[cfg(feature = "workflow-role-preview")]
    (Guard::ApprovalGateEnabled, "approvalGateEnabled"),
];

impl Guard {
    fn bit(self) -> GuardMask {
        self as GuardMask
    }

    #[cfg(any(feature = "lean-model", feature = "workflow-role-preview"))]
    pub fn name(self) -> &'static str {
        GUARD_REGISTRY
            .iter()
            .find_map(|&(guard, name)| (guard == self).then_some(name))
            .expect("every guard has a registry name")
    }

    #[cfg(any(feature = "lean-model", feature = "workflow-role-preview"))]
    fn from_mask(mask: GuardMask) -> Result<Vec<Self>, ValidationError> {
        let mut guards = Vec::new();
        let mut remaining = mask;
        for &(guard, _) in GUARD_REGISTRY {
            if remaining & guard.bit() != 0 {
                remaining &= !guard.bit();
                guards.push(guard);
            }
        }
        if remaining != 0 {
            return Err(ValidationError::Schema);
        }
        Ok(guards)
    }
}

fn guard(iri: &str) -> Result<GuardMask, ValidationError> {
    let name = iri
        .strip_prefix(WORKFLOW_VOCABULARY)
        .ok_or(ValidationError::Schema)?;
    GUARD_REGISTRY
        .iter()
        .find_map(|&(guard, candidate)| (candidate == name).then_some(guard.bit()))
        .ok_or(ValidationError::Schema)
}

#[cfg(test)]
#[test]
fn workflow_guard_registry_bits_are_unique_and_complete() {
    let mut bits = 0;
    for &(guard, _) in GUARD_REGISTRY {
        let bit = guard.bit();
        assert!(bit.is_power_of_two());
        assert_eq!(bits & bit, 0);
        bits |= bit;
    }
    #[cfg(feature = "workflow-role-preview")]
    assert_eq!(bits, 2047);
    #[cfg(not(feature = "workflow-role-preview"))]
    assert_eq!(bits, 7);
}

fn guards_overlap(
    first_true: GuardMask,
    first_false: GuardMask,
    second_true: GuardMask,
    second_false: GuardMask,
) -> bool {
    (first_true & second_false) | (first_false & second_true) == 0
}

#[derive(Debug)]
pub struct Transition {
    id: String,
    next: String,
    event_kind: EventKind,
    evidence: BTreeSet<Evidence>,
    boundary_fixtures: BTreeSet<BoundaryFixture>,
    adapter: Option<AdapterBinding>,
    require_true: GuardMask,
    require_false: GuardMask,
}

impl Transition {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn next_state(&self) -> &str {
        &self.next
    }

    pub fn event_kind(&self) -> EventKind {
        self.event_kind
    }

    pub fn evidence(&self) -> &BTreeSet<Evidence> {
        &self.evidence
    }

    pub fn boundary_fixtures(&self) -> &BTreeSet<BoundaryFixture> {
        &self.boundary_fixtures
    }

    pub fn operation(&self) -> Option<AdapterOperation> {
        self.adapter().map(|binding| binding.operation)
    }

    pub fn adapter(&self) -> Option<&AdapterBinding> {
        self.adapter.as_ref()
    }

    #[cfg(feature = "lean-model")]
    pub fn required_true(&self) -> Result<Vec<Guard>, ValidationError> {
        Guard::from_mask(self.require_true)
    }

    #[cfg(feature = "lean-model")]
    pub fn required_false(&self) -> Result<Vec<Guard>, ValidationError> {
        Guard::from_mask(self.require_false)
    }
}

type Transitions = BTreeMap<(String, String, String), Vec<Transition>>;

#[derive(Debug)]
pub struct Package {
    id: String,
    version: String,
    initial: String,
    terminal: BTreeSet<String>,
    transitions: Transitions,
    #[cfg(feature = "lean-model")]
    declarations: Declarations,
    digest: [u8; 32],
    contract_digest: [u8; 32],
}

/// Full declarations from the validated graph, including unused roles and events.
#[cfg(feature = "lean-model")]
#[derive(Debug)]
pub struct Declarations {
    pub states: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub signed_events: BTreeSet<String>,
    pub automatic_events: BTreeSet<String>,
}

/// Display metadata for a stored workflow graph. This type cannot evaluate a
/// transition and deliberately does not extend the executable workflow grammar.
#[derive(Debug)]
pub struct ArchivedPackage {
    pub id: String,
    pub version: String,
    pub digest: [u8; 32],
    pub steps: Vec<ArchivedStep>,
}

/// An edge as declared by an archived graph, without interpreted guards.
#[derive(Debug)]
pub struct ArchivedStep {
    pub id: String,
    pub from: String,
    pub role: String,
    pub event: String,
    pub operation: Option<String>,
    pub evidence: Vec<String>,
}

impl ArchivedPackage {
    /// Canonicalise using the same source, triple and graph bounds as the live parser.
    /// Callers must compare the digest and identity with the immutable stored record.
    pub fn parse_turtle(source: &str) -> Result<Self, ValidationError> {
        let ParsedGraph {
            mut nodes, digest, ..
        } = parse_turtle(source)?;
        let mut roots = nodes
            .iter_mut()
            .filter(|(_, node)| node.kind == Kind::Workflow);
        let (id, root) = roots.next().ok_or(ValidationError::Schema)?;
        if roots.next().is_some() {
            return Err(ValidationError::Schema);
        }
        let id = id.clone();
        let version = root.version()?;
        let steps = nodes
            .into_iter()
            .filter(|(_, node)| node.kind == Kind::Transition)
            .map(|(id, mut node)| {
                let operation = match node.iris("operation")?.as_slice() {
                    [] => None,
                    [iri] => Some(iri.clone()),
                    _ => return Err(ValidationError::Schema),
                };
                Ok(ArchivedStep {
                    id,
                    from: node.one("from")?,
                    role: node.one("role")?,
                    event: node.one("event")?,
                    operation,
                    evidence: node.iris("requireEvidence")?,
                })
            })
            .collect::<Result<_, ValidationError>>()?;
        Ok(Self {
            id,
            version,
            digest,
            steps,
        })
    }
}

impl Package {
    pub fn parse_turtle(source: &str) -> Result<Self, ValidationError> {
        let ParsedGraph {
            mut nodes,
            digest,
            contract_digest,
        } = parse_turtle(source)?;
        let roots: Vec<_> = nodes
            .iter()
            .filter(|(_, node)| node.kind == Kind::Workflow)
            .map(|(id, _)| id.clone())
            .collect();
        let [id] = roots.as_slice() else {
            return Err(ValidationError::Schema);
        };
        let mut root = nodes.remove(id).ok_or(ValidationError::Schema)?;
        let version = root.version()?;
        let initial = root.one("initial")?;
        let terminal: BTreeSet<_> = root.iris("terminal")?.into_iter().collect();
        if terminal.is_empty() || terminal.contains(&initial) || !root.properties.is_empty() {
            return Err(ValidationError::Schema);
        }
        let states = declarations(&nodes, Kind::State)?;
        let roles = declarations(&nodes, Kind::Role)?;
        let signed = declarations(&nodes, Kind::SignedEvent)?;
        let automatic = declarations(&nodes, Kind::AutomaticEvent)?;
        if !states.contains(&initial) || !terminal.is_subset(&states) {
            return Err(ValidationError::Schema);
        }

        let mut transitions = Transitions::new();
        let mut automatic_guards = BTreeMap::<String, Vec<(GuardMask, GuardMask)>>::new();
        for (transition_id, mut node) in nodes
            .into_iter()
            .filter(|(_, node)| node.kind == Kind::Transition)
        {
            let from = node.one("from")?;
            let role = node.one("role")?;
            let event = node.one("event")?;
            let next = node.one("to")?;
            let event_kind = if signed.contains(&event) {
                EventKind::Signed
            } else if automatic.contains(&event) {
                EventKind::Automatic
            } else {
                return Err(ValidationError::Schema);
            };
            let evidence = node
                .iris("requireEvidence")?
                .iter()
                .map(|iri| Evidence::parse(iri))
                .collect::<Result<_, _>>()?;
            let boundary_fixtures = node
                .iris("boundaryFixture")?
                .iter()
                .map(|iri| BoundaryFixture::parse(iri))
                .collect::<Result<_, _>>()?;
            let arguments = node
                .iris("argument")?
                .iter()
                .map(|iri| AdapterArgument::parse(iri))
                .collect::<Result<BTreeSet<_>, _>>()?;
            let adapter = match node.iris("operation")?.as_slice() {
                [] if arguments.is_empty() => None,
                [iri] if event_kind == EventKind::Signed => Some(AdapterBinding {
                    operation: AdapterOperation::parse(iri)?,
                    arguments,
                }),
                _ => return Err(ValidationError::Schema),
            };
            let require_true = node.guards("requireTrue")?;
            let require_false = node.guards("requireFalse")?;
            #[cfg(feature = "workflow-role-preview")]
            if require_false & Guard::FreshEvent.bit() != 0 {
                return Err(ValidationError::Schema);
            }
            if !states.contains(&from)
                || terminal.contains(&from)
                || !states.contains(&next)
                || !roles.contains(&role)
                || !node.properties.is_empty()
                || require_true & require_false != 0
            {
                return Err(ValidationError::Schema);
            }

            if event_kind == EventKind::Automatic {
                let guards = automatic_guards.entry(from.clone()).or_default();
                if guards.iter().any(|&(other_true, other_false)| {
                    guards_overlap(require_true, require_false, other_true, other_false)
                }) {
                    return Err(ValidationError::Ambiguous);
                }
                guards.push((require_true, require_false));
            }
            let rules = transitions.entry((from, role, event)).or_default();
            if rules.iter().any(|rule| {
                guards_overlap(
                    require_true,
                    require_false,
                    rule.require_true,
                    rule.require_false,
                )
            }) {
                return Err(ValidationError::Ambiguous);
            }
            rules.push(Transition {
                id: transition_id,
                next,
                event_kind,
                evidence,
                boundary_fixtures,
                adapter,
                require_true,
                require_false,
            });
        }
        validate_paths(&states, &initial, &terminal, &transitions)?;
        Ok(Self {
            id: id.clone(),
            version,
            initial,
            terminal,
            transitions,
            #[cfg(feature = "lean-model")]
            declarations: Declarations {
                states,
                roles,
                signed_events: signed,
                automatic_events: automatic,
            },
            digest,
            contract_digest,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// Digest of the canonical package graph with the workflow version removed.
    pub fn contract_digest(&self) -> &[u8; 32] {
        &self.contract_digest
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn initial(&self) -> &str {
        &self.initial
    }

    #[cfg(feature = "lean-model")]
    pub fn declarations(&self) -> &Declarations {
        &self.declarations
    }

    #[cfg(feature = "lean-model")]
    pub fn terminal_states(&self) -> &BTreeSet<String> {
        &self.terminal
    }

    /// Iterate over complete transition rows in selector order.
    #[cfg(feature = "lean-model")]
    pub fn transition_rows(&self) -> impl Iterator<Item = (&str, &str, &str, &Transition)> {
        self.transitions
            .iter()
            .flat_map(|((state, role, event), rules)| {
                rules
                    .iter()
                    .map(|rule| (state.as_str(), role.as_str(), event.as_str(), rule))
            })
    }

    pub fn is_terminal(&self, state: &str) -> bool {
        self.terminal.contains(state)
    }

    /// Iterate over the transitions in the validated package.
    pub fn transitions(&self) -> impl Iterator<Item = &Transition> {
        self.transitions.values().flatten()
    }

    pub fn steps_at<'a>(
        &'a self,
        state: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a str, &'a Transition)> {
        self.transitions
            .iter()
            .filter(move |((from, _, _), _)| from == state)
            .flat_map(|((_, role, event), rules)| {
                rules
                    .iter()
                    .map(|rule| (role.as_str(), event.as_str(), rule))
            })
    }

    pub fn evaluate(
        &self,
        state: &str,
        role: &str,
        event: &str,
        event_kind: EventKind,
        facts: Facts,
        evidence: &BTreeSet<Evidence>,
    ) -> Result<&Transition, Denied> {
        self.evaluate_with_mask(state, role, event, event_kind, facts.mask(), evidence)
    }

    /// Select a transition with explicit revision, clock, sequence and lease inputs.
    ///
    /// Rules opt in to the sequence, clock and unused request checks through the
    /// freshEvent guard. Selection has no side effects and does not look up receipts.
    #[cfg(feature = "workflow-role-preview")]
    pub fn evaluate_event(
        &self,
        state: SelectionState<'_>,
        event: SelectionEvent<'_>,
        mut facts: Facts,
        evidence: &BTreeSet<Evidence>,
    ) -> Result<&Transition, Denied> {
        facts.current_revision = event.revision == state.revision;
        let active_lease = state
            .lease
            .filter(|lease| (lease.issued_at..lease.expires_at).contains(&state.now));
        if active_lease.is_some_and(|lease| lease.generation.is_empty())
            || active_lease.map(|lease| lease.generation) != event.lease_generation
        {
            return Err(Denied::Guard);
        }
        facts.active_role_lease = active_lease.is_some();
        let fresh_event = state.now >= state.last_event_at
            && state.last_sequence.checked_add(1) == Some(event.sequence)
            && !event.request_id.is_empty()
            && !state.accepted_requests.contains(event.request_id);
        self.evaluate_with_mask(
            state.stage,
            event.role,
            event.event,
            event.kind,
            facts.mask() | (GuardMask::from(fresh_event) * Guard::FreshEvent.bit()),
            evidence,
        )
    }

    fn evaluate_with_mask(
        &self,
        state: &str,
        role: &str,
        event: &str,
        event_kind: EventKind,
        fact_mask: GuardMask,
        evidence: &BTreeSet<Evidence>,
    ) -> Result<&Transition, Denied> {
        let rules = self
            .transitions
            .get(&(state.to_owned(), role.to_owned(), event.to_owned()))
            .ok_or(Denied::Unavailable)?;
        if rules[0].event_kind != event_kind {
            return Err(Denied::EventKind);
        }
        let rule = rules
            .iter()
            .find(|rule| {
                fact_mask & rule.require_true == rule.require_true
                    && fact_mask & rule.require_false == 0
            })
            .ok_or(Denied::Guard)?;
        if !rule.evidence.is_subset(evidence) {
            return Err(Denied::Evidence);
        }
        Ok(rule)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Workflow,
    State,
    Role,
    SignedEvent,
    AutomaticEvent,
    Transition,
}

impl Kind {
    fn parse(term: &Term) -> Result<Self, ValidationError> {
        match named(term)?.strip_prefix(WORKFLOW_VOCABULARY) {
            Some("Workflow") => Ok(Self::Workflow),
            Some("State") => Ok(Self::State),
            Some("Role") => Ok(Self::Role),
            Some("SignedEvent") => Ok(Self::SignedEvent),
            Some("AutomaticEvent") => Ok(Self::AutomaticEvent),
            Some("Transition") => Ok(Self::Transition),
            _ => Err(ValidationError::Schema),
        }
    }
}

type Properties = BTreeMap<String, Vec<Term>>;

struct Node {
    kind: Kind,
    properties: Properties,
}

impl Node {
    fn version(&mut self) -> Result<String, ValidationError> {
        let values = self.properties.remove("version").unwrap_or_default();
        let [Term::Literal(literal)] = values.as_slice() else {
            return Err(ValidationError::Schema);
        };
        let value = literal.value();
        if literal.datatype() != xsd::STRING || !valid_version(value) {
            return Err(ValidationError::Schema);
        }
        Ok(value.to_owned())
    }

    fn one(&mut self, property: &str) -> Result<String, ValidationError> {
        let mut values = self.iris(property)?;
        if values.len() != 1 {
            return Err(ValidationError::Schema);
        }
        values.pop().ok_or(ValidationError::Schema)
    }

    fn iris(&mut self, property: &str) -> Result<Vec<String>, ValidationError> {
        self.properties
            .remove(property)
            .unwrap_or_default()
            .iter()
            .map(|term| named(term).map(str::to_owned))
            .collect()
    }

    fn guards(&mut self, property: &str) -> Result<GuardMask, ValidationError> {
        self.iris(property)?
            .iter()
            .try_fold(0, |mask, iri| Ok(mask | guard(iri)?))
    }
}

fn valid_version(value: &str) -> bool {
    value.len() <= 64
        && value.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
}

fn named(term: &Term) -> Result<&str, ValidationError> {
    match term {
        Term::NamedNode(name) => Ok(name.as_str()),
        _ => Err(ValidationError::Schema),
    }
}

struct ParsedGraph {
    nodes: BTreeMap<String, Node>,
    digest: [u8; 32],
    contract_digest: [u8; 32],
}

fn parse_turtle(source: &str) -> Result<ParsedGraph, ValidationError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(ValidationError::Limit);
    }
    let mut statements = BTreeMap::new();
    let mut expanded_bytes = 0;
    for (index, triple) in TurtleParser::new().for_slice(source.as_bytes()).enumerate() {
        if index == MAX_TRIPLES {
            return Err(ValidationError::Limit);
        }
        let triple = triple.map_err(|_| ValidationError::Turtle)?;
        let NamedOrBlankNode::NamedNode(subject) = &triple.subject else {
            return Err(ValidationError::Schema);
        };
        let object = match &triple.object {
            Term::NamedNode(iri) => format!("<{}>", iri.as_str()),
            Term::Literal(value)
                if value.datatype() == xsd::STRING && valid_version(value.value()) =>
            {
                format!("\"{}\"", value.value())
            }
            _ => return Err(ValidationError::Schema),
        };
        let line = format!(
            "<{}> <{}> {object} .\n",
            subject.as_str(),
            triple.predicate.as_str()
        );
        expanded_bytes += line.len();
        if expanded_bytes > MAX_GRAPH_BYTES {
            return Err(ValidationError::Limit);
        }
        statements.insert(line, triple);
    }
    let mut digest = Sha256::new();
    digest.update(b"tixology-workflow-turtle-v1\0");
    let mut contract_digest = Sha256::new();
    contract_digest.update(b"tixology-workflow-contract-v1\0");
    let mut subjects = BTreeMap::<String, Properties>::new();
    for (line, triple) in statements {
        digest.update(line.as_bytes());
        let NamedOrBlankNode::NamedNode(subject) = triple.subject else {
            return Err(ValidationError::Schema);
        };
        let property = if triple.predicate == rdf::TYPE {
            "type"
        } else {
            triple
                .predicate
                .as_str()
                .strip_prefix(WORKFLOW_VOCABULARY)
                .ok_or(ValidationError::Schema)?
        };
        if triple.predicate != rdf::TYPE && property == "type" {
            return Err(ValidationError::Schema);
        }
        // Package validation permits this property only on the workflow root.
        if property != "version" {
            contract_digest.update(line.as_bytes());
        }
        subjects
            .entry(subject.into_string())
            .or_default()
            .entry(property.to_owned())
            .or_default()
            .push(triple.object);
    }
    let mut nodes = BTreeMap::new();
    for (id, mut properties) in subjects {
        let types = properties.remove("type").unwrap_or_default();
        let [kind] = types.as_slice() else {
            return Err(ValidationError::Schema);
        };
        nodes.insert(
            id,
            Node {
                kind: Kind::parse(kind)?,
                properties,
            },
        );
    }
    Ok(ParsedGraph {
        nodes,
        digest: digest.finalize().into(),
        contract_digest: contract_digest.finalize().into(),
    })
}

fn declarations(
    nodes: &BTreeMap<String, Node>,
    kind: Kind,
) -> Result<BTreeSet<String>, ValidationError> {
    nodes
        .iter()
        .filter(|(_, node)| node.kind == kind)
        .map(|(id, node)| {
            if !node.properties.is_empty() {
                return Err(ValidationError::Schema);
            }
            Ok(id.clone())
        })
        .collect()
}

fn reachable<'a>(
    start: impl IntoIterator<Item = &'a str>,
    edges: &BTreeMap<&'a str, Vec<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut queue: Vec<_> = start.into_iter().collect();
    let mut seen = BTreeSet::new();
    while let Some(state) = queue.pop() {
        if seen.insert(state) {
            queue.extend(edges.get(state).into_iter().flatten().copied());
        }
    }
    seen
}

fn validate_paths(
    states: &BTreeSet<String>,
    initial: &str,
    terminal: &BTreeSet<String>,
    transitions: &Transitions,
) -> Result<(), ValidationError> {
    let mut forward = BTreeMap::<&str, Vec<&str>>::new();
    let mut backward = BTreeMap::<&str, Vec<&str>>::new();
    let mut automatic = BTreeMap::<&str, Vec<&str>>::new();
    let mut incoming: BTreeMap<_, usize> = states.iter().map(|state| (state.as_str(), 0)).collect();
    for ((from, _, _), rules) in transitions {
        for rule in rules {
            forward.entry(from).or_default().push(&rule.next);
            backward.entry(&rule.next).or_default().push(from);
            if rule.event_kind == EventKind::Automatic {
                automatic.entry(from).or_default().push(&rule.next);
                *incoming
                    .get_mut(rule.next.as_str())
                    .ok_or(ValidationError::Schema)? += 1;
            }
        }
    }
    if reachable([initial], &forward).len() != states.len()
        || reachable(terminal.iter().map(String::as_str), &backward).len() != states.len()
    {
        return Err(ValidationError::Reachability);
    }
    let mut queue: Vec<_> = incoming
        .iter()
        .filter_map(|(&state, &count)| (count == 0).then_some(state))
        .collect();
    let mut visited = 0;
    while let Some(state) = queue.pop() {
        visited += 1;
        for &next in automatic.get(state).into_iter().flatten() {
            let remaining = incoming.get_mut(next).ok_or(ValidationError::Schema)?;
            *remaining -= 1;
            if *remaining == 0 {
                queue.push(next);
            }
        }
    }
    if visited != states.len() {
        return Err(ValidationError::AutomaticCycle);
    }
    Ok(())
}
