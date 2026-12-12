#![cfg(feature = "workflow-role-preview")]

use tixology_workflow::{AdapterOperation, Evidence, Package};

const PACKAGE_ID: &str = "https://tixology.dev/workflows/phased-coordinator";

#[test]
fn validates_phased_coordinator_as_its_own_versioned_contract() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("packages/phased-coordinator.ttl");
    let source = std::fs::read_to_string(path).expect("the phased coordinator Turtle package");
    let package = Package::parse_turtle(&source).expect("valid phased coordinator package");
    assert_eq!(package.id(), PACKAGE_ID);
    assert_eq!(package.version(), "0.1.0-preview");
    for source in tixology_workflow::OFFICIAL_PACKAGE_SOURCES {
        let other = Package::parse_turtle(source).unwrap();
        assert_ne!(package.id(), other.id());
        assert_ne!(package.digest(), other.digest());
    }
    let intake = package
        .transitions()
        .find(|step| step.operation() == Some(AdapterOperation::ReviewPhaseDependencies))
        .expect("the package requires independent phase intake");
    assert!(intake.evidence().contains(&Evidence::PhaseReview));
}

#[test]
fn dispatch_names_the_phase_coordinator() {
    let source = include_str!("../packages/phased-coordinator.ttl");
    let parsed = tixology_workflow::ArchivedPackage::parse_turtle(source).unwrap();
    let dispatch = parsed
        .steps
        .iter()
        .find(|step| {
            step.operation.as_deref()
                == Some("https://tixology.dev/workflow/v1#dispatchCommittedArtifact")
        })
        .unwrap();
    assert_eq!(dispatch.role, format!("{PACKAGE_ID}#coordinator"));
}
