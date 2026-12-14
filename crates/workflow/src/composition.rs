//! Discovery of the two bundled preview contracts for composing development and review.

pub mod qualification;
pub mod resolution;

use sha2::{Digest, Sha256};

use crate::{
    AdapterOperation, BoundaryFixture, EventKind, Evidence, Guard, Package, ValidationError,
    WORKFLOW_ENGINE_VERSION,
};

const DEVELOPMENT: &str =
    include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");
const REVIEW: &str = include_str!("../packages/suggestion-pool-lifecycle-preview.ttl");
const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortShape {
    StartedBuildV1,
    DispatchedArtifactV1,
    TechnicalReviewApprovalV1,
}

impl PortShape {
    pub fn name(self) -> &'static str {
        match self {
            Self::StartedBuildV1 => "started-build/v1",
            Self::DispatchedArtifactV1 => "dispatched-artifact/v1",
            Self::TechnicalReviewApprovalV1 => "technical-review-approval/v1",
        }
    }

    /// Required coordinates in the existing evidence and receipt records for this port.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            Self::StartedBuildV1 => &[
                "task_id",
                "workflow_digest",
                "work_revision",
                "attempt",
                "start_event_id",
                "lease_event_id",
                "lease_generation",
            ],
            Self::DispatchedArtifactV1 => &[
                "task_id",
                "workflow_digest",
                "work_revision",
                "attempt",
                "artifact_event_id",
                "artifact_sha256",
                "base",
                "head",
                "dispatch_event_id",
            ],
            Self::TechnicalReviewApprovalV1 => &[
                "task_id",
                "workflow_digest",
                "work_revision",
                "attempt",
                "artifact_event_id",
                "artifact_sha256",
                "base",
                "head",
                "ontology_event_id",
                "review_event_id",
            ],
        }
    }
}

impl TryFrom<&str> for PortShape {
    type Error = DiscoveryError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        [
            Self::StartedBuildV1,
            Self::DispatchedArtifactV1,
            Self::TechnicalReviewApprovalV1,
        ]
        .into_iter()
        .find(|shape| shape.name() == name)
        .ok_or(DiscoveryError::UnsupportedPort)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Port {
    pub shape: PortShape,
    pub state: String,
    pub evidence: Evidence,
}

impl Port {
    /// Check the declared boundary only. Evidence and authority are verified by the host.
    pub fn check_handoff(&self, input: &Self) -> Result<(), DiscoveryError> {
        if self == input {
            Ok(())
        } else {
            Err(DiscoveryError::IncompatiblePort)
        }
    }
}

/// Capabilities provided by existing scoped Tix adapters. These are requirements for discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provider {
    Builder,
    ArtifactDispatch,
    OntologyReview,
    TechnicalReview,
}

impl Provider {
    pub fn capability(self) -> &'static str {
        match self {
            Self::Builder => "tix.workflow.artifact.submit",
            Self::ArtifactDispatch => "tix.workflow.artifact.dispatch",
            Self::OntologyReview => "tix.workflow.review.ontology",
            Self::TechnicalReview => "tix.workflow.review.technical",
        }
    }

    pub fn required_actions(self) -> &'static [&'static str] {
        match self {
            Self::Builder => &["claim"],
            Self::ArtifactDispatch => &["approve"],
            Self::OntologyReview | Self::TechnicalReview => &["read", "approve"],
        }
    }

    pub fn authority(self) -> &'static str {
        match self {
            Self::Builder => "current-enrollment-and-builder-lease",
            Self::ArtifactDispatch => "independent-scoped-workflow-approval",
            Self::OntologyReview => "designated-independent-ontology-review-and-lease",
            Self::TechnicalReview => "designated-independent-technical-review-and-lease",
        }
    }
}

#[derive(Debug)]
pub struct Step {
    pub transition: String,
    pub from: String,
    pub to: String,
    pub role: String,
    pub event: String,
    pub operation: Option<AdapterOperation>,
    pub evidence: Vec<Evidence>,
    pub required_true: Vec<Guard>,
    pub required_false: Vec<Guard>,
    pub fixtures: Vec<BoundaryFixture>,
    pub provider: Provider,
}

#[derive(Debug)]
pub struct Contract {
    pub id: String,
    pub version: String,
    pub package_digest: [u8; 32],
    pub contract_digest: [u8; 32],
    pub source_sha256: [u8; 32],
    pub source_path: &'static str,
    pub inputs: Vec<Port>,
    pub outputs: Vec<Port>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    UnsupportedPackage,
    UnsupportedEngine,
    InvalidCatalog(ValidationError),
    IncompatiblePort,
    UnsupportedPort,
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPackage => formatter.write_str("unsupported composition package"),
            Self::UnsupportedEngine => formatter.write_str("unsupported composition engine"),
            Self::InvalidCatalog(error) => {
                write!(formatter, "invalid bundled composition: {error}")
            }
            Self::IncompatiblePort => formatter.write_str("incompatible composition port"),
            Self::UnsupportedPort => formatter.write_str("unsupported composition port shape"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

#[derive(Clone, Copy)]
struct StepSpec {
    from: &'static str,
    name: &'static str,
    operation: Option<AdapterOperation>,
    provider: Provider,
}

fn step(package: &Package, spec: StepSpec) -> Result<Step, DiscoveryError> {
    let from = format!("{BUILD}{}", spec.from);
    let transition = format!("{BUILD}{}-transition", spec.name);
    let (role, event, rule) = package
        .steps_at(&from)
        .find(|(_, _, rule)| rule.id() == transition)
        .filter(|(_, _, rule)| {
            rule.event_kind() == EventKind::Signed && rule.operation() == spec.operation
        })
        .ok_or(DiscoveryError::InvalidCatalog(ValidationError::Schema))?;
    let guards = |mask| Guard::from_mask(mask).map_err(DiscoveryError::InvalidCatalog);
    Ok(Step {
        transition,
        from: from.clone(),
        to: rule.next_state().to_owned(),
        role: role.to_owned(),
        event: event.to_owned(),
        operation: rule.operation(),
        evidence: rule.evidence().iter().copied().collect(),
        required_true: guards(rule.require_true)?,
        required_false: guards(rule.require_false)?,
        fixtures: rule.boundary_fixtures().iter().copied().collect(),
        provider: spec.provider,
    })
}

const SUBMIT: StepSpec = StepSpec {
    from: "in-progress",
    name: "submit",
    operation: Some(AdapterOperation::SubmitArtifact),
    provider: Provider::Builder,
};
const DISPATCH: StepSpec = StepSpec {
    from: "committed",
    name: "dispatch-artifact",
    operation: Some(AdapterOperation::DispatchCommittedArtifact),
    provider: Provider::ArtifactDispatch,
};
const CLAIM_ONTOLOGY: StepSpec = StepSpec {
    from: "ontology-ready",
    name: "claim-ontology-review",
    operation: None,
    provider: Provider::OntologyReview,
};
const APPROVE_ONTOLOGY: StepSpec = StepSpec {
    from: "ontology-in-review",
    name: "approve-ontology",
    operation: Some(AdapterOperation::ReviewOntology),
    provider: Provider::OntologyReview,
};
const CLAIM_TECHNICAL: StepSpec = StepSpec {
    from: "technical-review-ready",
    name: "claim-technical-review",
    operation: None,
    provider: Provider::TechnicalReview,
};
const APPROVE_TECHNICAL: StepSpec = StepSpec {
    from: "technical-in-review",
    name: "approve-technical",
    operation: Some(AdapterOperation::ReviewTechnical),
    provider: Provider::TechnicalReview,
};
const APPROVE_TECHNICAL_WITH_GATE: StepSpec = StepSpec {
    name: "approve-technical-with-gate",
    ..APPROVE_TECHNICAL
};

fn port(state: &str, shape: PortShape, evidence: Evidence) -> Port {
    Port {
        shape,
        state: state.to_owned(),
        evidence,
    }
}

fn discover(
    source: &str,
    source_path: &'static str,
    development: bool,
) -> Result<Contract, DiscoveryError> {
    let package = Package::parse_turtle(source).map_err(DiscoveryError::InvalidCatalog)?;
    let (steps, inputs, outputs) = if development {
        let submit = step(&package, SUBMIT)?;
        let dispatch = step(&package, DISPATCH)?;
        let input = port(
            &submit.from,
            PortShape::StartedBuildV1,
            Evidence::BuilderStart,
        );
        let output = port(
            &dispatch.to,
            PortShape::DispatchedArtifactV1,
            Evidence::CommittedArtifact,
        );
        (vec![submit, dispatch], vec![input], vec![output])
    } else {
        let claim_ontology = step(&package, CLAIM_ONTOLOGY)?;
        let approve_ontology = step(&package, APPROVE_ONTOLOGY)?;
        let claim_technical = step(&package, CLAIM_TECHNICAL)?;
        let approve_technical = step(&package, APPROVE_TECHNICAL)?;
        let approve_with_gate = step(&package, APPROVE_TECHNICAL_WITH_GATE)?;
        let input = port(
            &claim_ontology.from,
            PortShape::DispatchedArtifactV1,
            Evidence::CommittedArtifact,
        );
        let outputs = [&approve_technical, &approve_with_gate].map(|step| {
            port(
                &step.to,
                PortShape::TechnicalReviewApprovalV1,
                Evidence::TechnicalReview,
            )
        });
        (
            vec![
                claim_ontology,
                approve_ontology,
                claim_technical,
                approve_technical,
                approve_with_gate,
            ],
            vec![input],
            outputs.into(),
        )
    };
    Ok(Contract {
        id: package.id().to_owned(),
        version: package.version().to_owned(),
        package_digest: *package.digest(),
        contract_digest: *package.contract_digest(),
        source_sha256: Sha256::digest(source).into(),
        source_path,
        inputs,
        outputs,
        steps,
    })
}

/// Discover the bundled preview declarations. No callbacks or I/O are used.
pub fn catalog_contracts() -> Result<[Contract; 2], DiscoveryError> {
    let development = discover(
        DEVELOPMENT,
        "crates/workflow/packages/predetermined-tree-lifecycle-working-preview.ttl",
        true,
    )?;
    let review = discover(
        REVIEW,
        "crates/workflow/packages/suggestion-pool-lifecycle-preview.ttl",
        false,
    )?;
    development.outputs[0].check_handoff(&review.inputs[0])?;
    Ok([development, review])
}

/// Look up an exact, supported package source for the requested engine.
pub fn contract_for(source: &str, engine: u32) -> Result<Contract, DiscoveryError> {
    if engine != WORKFLOW_ENGINE_VERSION {
        return Err(DiscoveryError::UnsupportedEngine);
    }
    let [development, review] = catalog_contracts()?;
    match source {
        DEVELOPMENT => Ok(development),
        REVIEW => Ok(review),
        _ => Err(DiscoveryError::UnsupportedPackage),
    }
}
