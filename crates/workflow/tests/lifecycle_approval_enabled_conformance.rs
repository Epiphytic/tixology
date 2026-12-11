const APPROVAL_ENABLED: &str =
    include_str!("fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_the_approval_enabled_fixture() {
    use tixology_workflow::{Package, ValidationError};
    assert_eq!(
        Package::parse_turtle(APPROVAL_ENABLED).unwrap_err(),
        ValidationError::Schema,
    );
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::APPROVAL_ENABLED;
    use std::collections::BTreeSet;
    use tixology_workflow::{
        Denied, EventKind, Evidence, Facts, LeaseWindow, Package, SelectionEvent, SelectionState,
        Transition,
    };

    const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
    const TECHNICAL_EVIDENCE: &[Evidence] = &[Evidence::TechnicalReview];

    const FIXTURE_VERSION: &str = "0.5.0-approval-enabled-preview";
    const FIXTURE_SOURCE_SHA256: &str =
        "910f2445b6820f901fda880c4461a2eab65b5b1dc40c8e451bff141cd8230207";
    const FIXTURE_DIGEST: &str = "03353a92c47e6507251edd4fc3a47919b7951cf00cab5382a1df188a998e077b";
    const RELABELED_DIGEST: &str =
        "e6fa4810c7e3008dc84be5bb83e72facd004d8e619354bc5b31b62e6e49743ab";
    const WORKING_PREVIEW: &str =
        include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");

    fn hex_digest(digest: &[u8]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn approval_enabled_and_working_preview_have_exact_separate_identities() {
        use sha2::{Digest, Sha256};

        let fixture = Package::parse_turtle(APPROVAL_ENABLED).unwrap();
        assert_eq!(fixture.version(), FIXTURE_VERSION);
        assert_eq!(
            hex_digest(&Sha256::digest(APPROVAL_ENABLED)),
            FIXTURE_SOURCE_SHA256
        );
        assert_eq!(hex_digest(fixture.digest()), FIXTURE_DIGEST);

        let relabeled =
            APPROVAL_ENABLED.replace(FIXTURE_VERSION, "0.5.0-approval-enabled-preview+project.p");
        let relabeled = Package::parse_turtle(&relabeled).unwrap();
        assert_eq!(hex_digest(relabeled.digest()), RELABELED_DIGEST);
        assert_eq!(relabeled.contract_digest(), fixture.contract_digest());

        let working = Package::parse_turtle(WORKING_PREVIEW).unwrap();
        assert_eq!(fixture.id(), working.id());
        assert_ne!(fixture.contract_digest(), working.contract_digest());
        assert_eq!(
            hex_digest(working.digest()),
            "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91",
        );
        assert_eq!(
            hex_digest(&Sha256::digest(WORKING_PREVIEW)),
            "16e1240f186c25346a048a4c3c0fa0858da0ec67e1df060d96ca4898873195c2",
        );
    }

    fn iri(local: &str) -> String {
        format!("{BUILD}{local}")
    }

    fn select<'a>(
        package: &'a Package,
        step: (&str, &str, &str, EventKind),
        facts: Facts,
        active_lease: bool,
        evidence: &[Evidence],
    ) -> Result<&'a Transition, Denied> {
        let (stage, role, event, kind) = step;
        let lease = active_lease.then_some(LeaseWindow {
            generation: "technical-lease",
            issued_at: 100,
            expires_at: 120,
        });
        package.evaluate_event(
            SelectionState {
                stage,
                revision: 1,
                now: 110,
                last_event_at: 105,
                last_sequence: 9,
                lease,
                accepted_requests: &BTreeSet::new(),
            },
            SelectionEvent {
                role,
                event,
                kind,
                revision: 1,
                sequence: 10,
                request_id: "next-event",
                lease_generation: lease.map(|lease| lease.generation),
            },
            facts,
            &evidence.iter().copied().collect(),
        )
    }

    #[test]
    fn technical_approval_always_requires_task_authorization() {
        let package = Package::parse_turtle(APPROVAL_ENABLED).unwrap();
        let step = (
            iri("technical-in-review"),
            iri("technical-reviewer"),
            iri("approve-technical"),
            EventKind::Signed,
        );
        let step = (step.0.as_str(), step.1.as_str(), step.2.as_str(), step.3);
        for facts in [
            Facts::new(true, true, true),
            Facts {
                approval_gate_enabled: true,
                ..Facts::new(true, true, true)
            },
        ] {
            let transition = select(&package, step, facts, true, TECHNICAL_EVIDENCE).unwrap();
            assert_eq!(
                transition.id(),
                iri("approve-technical-with-gate-transition")
            );
            assert_eq!(transition.next_state(), iri("approval-request-ready"));
            assert_eq!(
                select(&package, step, facts, true, &[]).unwrap_err(),
                Denied::Evidence,
            );
        }
    }

    #[test]
    fn every_path_to_ready_to_push_visits_waiting_for_approval() {
        let package = Package::parse_turtle(APPROVAL_ENABLED).unwrap();
        let bypass = iri("approve-technical-transition");
        let ready = iri("ready-to-push");
        let waiting = iri("waiting-for-approval");
        assert!(package.transitions().all(|step| step.id() != bypass));
        assert!(
            package
                .steps_at(&iri("technical-in-review"))
                .all(|(_, _, step)| step.next_state() != ready)
        );

        let mut pending = vec![package.initial()];
        let mut visited = BTreeSet::new();
        while let Some(state) = pending.pop() {
            if state != waiting && visited.insert(state) {
                pending.extend(
                    package
                        .steps_at(state)
                        .map(|(_, _, step)| step.next_state()),
                );
            }
        }
        assert!(!visited.contains(ready.as_str()));
    }

    #[test]
    fn caller_approval_fact_does_not_change_any_transition_result() {
        let package = Package::parse_turtle(APPROVAL_ENABLED).unwrap();
        let mut pending = vec![package.initial()];
        let mut visited = BTreeSet::new();
        let facts = Facts {
            rework_available: true,
            independent_integrator: true,
            integration_authorized: true,
            independent_hold_controller: true,
            independent_maintainer: true,
            ..Facts::new(true, true, true)
        };
        while let Some(state) = pending.pop() {
            if !visited.insert(state) {
                continue;
            }
            for (role, event, transition) in package.steps_at(state) {
                pending.push(transition.next_state());
                let step = (state, role, event, transition.event_kind());
                let evidence = transition.evidence().iter().copied().collect::<Vec<_>>();
                for active_lease in [false, true] {
                    let disabled = select(&package, step, facts, active_lease, &evidence);
                    let enabled = select(
                        &package,
                        step,
                        Facts {
                            approval_gate_enabled: true,
                            ..facts
                        },
                        active_lease,
                        &evidence,
                    );
                    assert_eq!(
                        disabled.map(Transition::id),
                        enabled.map(Transition::id),
                        "{} with active lease {active_lease}",
                        transition.id(),
                    );
                }
            }
        }
        assert!(!APPROVAL_ENABLED.contains("approvalGateEnabled"));
    }

    #[test]
    fn downstream_decisions_require_signed_roles_and_evidence() {
        let package = Package::parse_turtle(APPROVAL_ENABLED).unwrap();
        let facts = Facts::new(true, true, true);
        let request_ready = iri("approval-request-ready");
        let waiting = iri("waiting-for-approval");
        for state in [&request_ready, &waiting] {
            for (_, _, step) in package.steps_at(state) {
                assert_eq!(step.event_kind(), EventKind::Signed);
            }
        }

        let requester = iri("phase-reviewer");
        let approver = iri("approver");
        let request = iri("request-approval");
        let approve = iri("approve-task");
        let reject = iri("reject-task");
        let select_step = |step: (&str, &str, &str, EventKind), facts, evidence: &[Evidence]| {
            select(&package, step, facts, false, evidence).map(Transition::next_state)
        };
        let signed = EventKind::Signed;
        let request_step = (
            request_ready.as_str(),
            requester.as_str(),
            request.as_str(),
            signed,
        );
        let approve_step = (
            waiting.as_str(),
            approver.as_str(),
            approve.as_str(),
            signed,
        );
        let reject_step = (waiting.as_str(), approver.as_str(), reject.as_str(), signed);
        let request_evidence = &[Evidence::TaskAuthorizationRequest];
        let decision_evidence = &[
            Evidence::TaskAuthorizationDecision,
            Evidence::ApprovedTaskAuthorization,
        ];
        assert_eq!(
            select_step(request_step, facts, request_evidence),
            Ok(waiting.as_str()),
        );
        assert_eq!(select_step(request_step, facts, &[]), Err(Denied::Evidence));
        assert_eq!(
            select_step(
                (request_step.0, &approver, &request, signed),
                facts,
                request_evidence
            ),
            Err(Denied::Unavailable),
        );
        assert_eq!(
            select_step(
                (approve_step.0, &approver, &request, signed),
                facts,
                request_evidence
            ),
            Err(Denied::Unavailable),
        );
        assert_eq!(
            select_step(
                (approve_step.0, &approver, &approve, EventKind::Automatic),
                facts,
                decision_evidence,
            ),
            Err(Denied::EventKind),
        );
        assert_eq!(
            select_step(approve_step, facts, decision_evidence),
            Ok(iri("ready-to-push").as_str()),
        );
        for item in decision_evidence {
            assert_eq!(
                select_step(approve_step, facts, &[*item]),
                Err(Denied::Evidence),
            );
        }
        let rejection_evidence = &[Evidence::TaskAuthorizationDecision];
        assert_eq!(
            select_step(reject_step, facts, rejection_evidence),
            Err(Denied::Guard),
        );
        let rework = Facts {
            rework_available: true,
            ..facts
        };
        assert_eq!(
            select_step(reject_step, rework, rejection_evidence),
            Ok(iri("rework-enrollment").as_str()),
        );
        assert_eq!(select_step(reject_step, rework, &[]), Err(Denied::Evidence));
    }
}
