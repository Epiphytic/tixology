use std::fmt::Write;

use tixology_workflow::Package;

use crate::workflow_reviews::{ONTOLOGY_APPROVE, TECHNICAL_APPROVE};

pub(super) const ENROLL_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#enroll-transition";
pub(super) const SUBMIT_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#submit-transition";
const PHASE_INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const SUGGESTION_INTAKE: &str =
    "https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdapterFamily {
    Phase,
    Suggestion,
}

#[derive(Clone, Copy)]
pub(super) enum WorkflowAdapter {
    Phase,
    Suggestion,
    Enrollment,
    Artifact,
    OntologyReview,
    TechnicalReview,
}

impl WorkflowAdapter {
    pub(super) fn is_artifact_review(self) -> bool {
        matches!(self, Self::OntologyReview | Self::TechnicalReview)
    }
}

impl AdapterFamily {
    pub(super) fn intake_transition(self) -> &'static str {
        match self {
            Self::Phase => PHASE_INTAKE,
            Self::Suggestion => SUGGESTION_INTAKE,
        }
    }

    pub(super) fn adapter(self, transition: &str) -> Option<WorkflowAdapter> {
        match (self, transition) {
            (Self::Phase, PHASE_INTAKE) => Some(WorkflowAdapter::Phase),
            (Self::Suggestion, SUGGESTION_INTAKE) => Some(WorkflowAdapter::Suggestion),
            (_, ENROLL_TRANSITION) => Some(WorkflowAdapter::Enrollment),
            (_, SUBMIT_TRANSITION) => Some(WorkflowAdapter::Artifact),
            (_, ONTOLOGY_APPROVE) => Some(WorkflowAdapter::OntologyReview),
            (_, TECHNICAL_APPROVE) => Some(WorkflowAdapter::TechnicalReview),
            _ => None,
        }
    }
}

struct HistoricalPackage {
    iri: &'static str,
    version: &'static str,
    digest: &'static str,
    contract: &'static str,
    family: AdapterFamily,
}

// These identities qualify the released adapter contracts independently of the current bundle.
const HISTORICAL: &[HistoricalPackage] = &[
    HistoricalPackage {
        iri: "https://tixology.dev/workflows/predetermined-tree",
        version: "1.0.0",
        digest: "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
        contract: "5fe4fc4550931d9ea05fc587e1eab62af1660895f397816fa59b4991379d63f5",
        family: AdapterFamily::Phase,
    },
    HistoricalPackage {
        iri: "https://tixology.dev/workflows/suggestion-pool",
        version: "1.0.0",
        digest: "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36",
        contract: "40e98f610a11dd075aa787999357b6b3bfb8a37a0718803e13c46f67259c8a8c",
        family: AdapterFamily::Suggestion,
    },
];

pub(super) fn family_for_digest(digest: &str) -> Option<AdapterFamily> {
    HISTORICAL
        .iter()
        .find(|entry| entry.digest == digest)
        .map(|entry| entry.family)
}

pub(super) fn qualified_family(package: &Package) -> Option<AdapterFamily> {
    let contract = hex_digest(package.contract_digest());
    let project = project_version(package.version());
    HISTORICAL.iter().find_map(|entry| {
        (entry.iri == package.id()
            && entry.contract == contract
            && (project
                || (entry.version == package.version()
                    && entry.digest == hex_digest(package.digest()))))
        .then_some(entry.family)
    })
}

pub(super) fn project_version(version: &str) -> bool {
    version
        .split_once("+project.")
        .is_some_and(|(base, label)| {
            base.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && !base.contains('+')
                && !label.is_empty()
                && !label.contains('+')
        })
}

pub(super) fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
#[path = "workflow_registry_tests.rs"]
mod tests;
