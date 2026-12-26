//! Multi-role fleet workflow transition boundary fixtures (AAF-07).
//! Exercises official packages (`predetermined-tree`, `suggestion-pool`) and
//! the approval-enabled preview package for independent review, independent
//! integration, revision freshness, lease fencing, and integration authorization.

use tixology_workflow::{Denied, EventKind, Evidence, Facts, OFFICIAL_PACKAGE_SOURCES, Package};

const REVIEWED_BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";

#[test]
fn official_packages_enforce_independent_reviewer_and_current_revision() {
    let cases = [
        (
            OFFICIAL_PACKAGE_SOURCES[0],
            "predetermined-tree",
            "ontology-ready",
            "ontology-reviewer",
            "approve-ontology",
            Evidence::OntologyReview,
        ),
        (
            OFFICIAL_PACKAGE_SOURCES[1],
            "suggestion-pool",
            "ontology-ready",
            "ontology-reviewer",
            "approve-ontology",
            Evidence::OntologyReview,
        ),
    ];

    for (source, name, state, role, event, ev) in cases {
        let pkg = Package::parse_turtle(source).expect("parse official package");
        let state_iri = format!("{REVIEWED_BUILD}{state}");
        let role_iri = format!("{REVIEWED_BUILD}{role}");
        let event_iri = format!("{REVIEWED_BUILD}{event}");
        let evidence = [ev].into_iter().collect();

        // Happy path: current revision + independent reviewer + required evidence.
        assert!(
            pkg.evaluate(
                &state_iri,
                &role_iri,
                &event_iri,
                EventKind::Signed,
                Facts::new(true, true, true),
                &evidence,
            )
            .is_ok(),
            "expected happy path ok for {name}"
        );

        // Self-review (independent_reviewer = false) denied with Guard.
        assert_eq!(
            pkg.evaluate(
                &state_iri,
                &role_iri,
                &event_iri,
                EventKind::Signed,
                Facts::new(true, true, false),
                &evidence,
            )
            .unwrap_err(),
            Denied::Guard,
            "self-review must be denied for {name}"
        );

        // Stale revision (current_revision = false) denied with Guard.
        assert_eq!(
            pkg.evaluate(
                &state_iri,
                &role_iri,
                &event_iri,
                EventKind::Signed,
                Facts::new(true, false, true),
                &evidence,
            )
            .unwrap_err(),
            Denied::Guard,
            "stale revision must be denied for {name}"
        );

        // Missing review evidence denied with Evidence.
        assert_eq!(
            pkg.evaluate(
                &state_iri,
                &role_iri,
                &event_iri,
                EventKind::Signed,
                Facts::new(true, true, true),
                &Default::default(),
            )
            .unwrap_err(),
            Denied::Evidence,
            "missing evidence must be denied for {name}"
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use std::collections::BTreeSet;
    use tixology_workflow::{
        Denied, EventKind, Evidence, Facts, LeaseWindow, Package, SelectionEvent, SelectionState,
    };

    const APPROVAL_ENABLED: &str =
        include_str!("fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl");
    const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";

    fn iri(local: &str) -> String {
        format!("{BUILD}{local}")
    }

    fn eval_step(
        pkg: &Package,
        step: (&str, &str, &str),
        facts: Facts,
        active_lease: bool,
        event_revision: u64,
        evidence: &[Evidence],
    ) -> Result<String, Denied> {
        let (stage, role, event) = step;
        let lease = active_lease.then_some(LeaseWindow {
            generation: "gen-1",
            issued_at: 100,
            expires_at: 200,
        });
        pkg.evaluate_event(
            SelectionState {
                stage: &iri(stage),
                revision: 1,
                now: 150,
                last_event_at: 110,
                last_sequence: 4,
                lease,
                accepted_requests: &BTreeSet::new(),
            },
            SelectionEvent {
                role: &iri(role),
                event: &iri(event),
                kind: EventKind::Signed,
                revision: event_revision,
                sequence: 5,
                request_id: "fleet-boundary-req",
                lease_generation: lease.map(|l| l.generation),
            },
            facts,
            &evidence.iter().copied().collect(),
        )
        .map(|t| t.next_state().to_owned())
    }

    #[test]
    fn fleet_boundaries_enforce_independent_reviewer_integrator_auth_and_lease() {
        let pkg = Package::parse_turtle(APPROVAL_ENABLED).expect("parse approval-enabled fixture");

        // 1. Technical review requires IndependentReviewer, CurrentRevision, and ActiveRoleLease.
        let mut rev_facts = Facts::new(true, true, true);
        rev_facts.active_role_lease = true;
        let rev_step = (
            "technical-in-review",
            "technical-reviewer",
            "approve-technical",
        );
        assert_eq!(
            eval_step(
                &pkg,
                rev_step,
                rev_facts,
                true,
                1,
                &[Evidence::TechnicalReview]
            ),
            Ok(iri("approval-request-ready"))
        );

        let mut self_rev = rev_facts;
        self_rev.independent_reviewer = false;
        assert_eq!(
            eval_step(
                &pkg,
                rev_step,
                self_rev,
                true,
                1,
                &[Evidence::TechnicalReview]
            ),
            Err(Denied::Guard)
        );

        assert_eq!(
            eval_step(
                &pkg,
                rev_step,
                Facts {
                    active_role_lease: false,
                    ..rev_facts
                },
                false,
                1,
                &[Evidence::TechnicalReview],
            ),
            Err(Denied::Guard)
        );

        // 2. Integration requires IndependentIntegrator AND IntegrationAuthorized.
        let int_facts = Facts {
            phase_ready: true,
            current_revision: true,
            independent_reviewer: true,
            active_role_lease: true,
            rework_available: false,
            independent_integrator: true,
            integration_authorized: true,
            independent_hold_controller: false,
            independent_maintainer: false,
            approval_gate_enabled: true,
        };
        let int_step = ("integrating", "integrator", "integrate");
        let int_evidence = &[Evidence::VerifiedTaskSingleParentIntegration];
        assert!(eval_step(&pkg, int_step, int_facts, true, 1, int_evidence).is_ok());

        // Self-integration denied.
        assert_eq!(
            eval_step(
                &pkg,
                int_step,
                Facts {
                    independent_integrator: false,
                    ..int_facts
                },
                true,
                1,
                int_evidence,
            ),
            Err(Denied::Guard)
        );

        // Missing integration authorization denied.
        assert_eq!(
            eval_step(
                &pkg,
                int_step,
                Facts {
                    integration_authorized: false,
                    ..int_facts
                },
                true,
                1,
                int_evidence,
            ),
            Err(Denied::Guard)
        );

        // Stale revision (event revision != state revision) denied.
        assert_eq!(
            eval_step(&pkg, int_step, int_facts, true, 2, int_evidence),
            Err(Denied::Guard)
        );
    }
}
