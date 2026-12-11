const PREDETERMINED_SUCCESSOR: &str =
    include_str!("fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl");
const SUGGESTION_SUCCESSOR: &str =
    include_str!("fixtures/suggestion-pool-lifecycle-working-hold-rework-preview.ttl");

#[cfg(not(feature = "workflow-role-preview"))]
#[test]
fn default_grammar_rejects_both_working_successors() {
    use tixology_workflow::{Package, ValidationError};

    for source in [PREDETERMINED_SUCCESSOR, SUGGESTION_SUCCESSOR] {
        assert_eq!(
            Package::parse_turtle(source).unwrap_err(),
            ValidationError::Schema
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::{PREDETERMINED_SUCCESSOR, SUGGESTION_SUCCESSOR};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use tixology_workflow::{
        AdapterOperation, Denied, EventKind, Evidence, Facts, LeaseWindow, Package, SelectionEvent,
        SelectionState, Transition,
    };

    const PREDETERMINED: &str =
        include_str!("../packages/predetermined-tree-lifecycle-working-preview.ttl");
    const SUGGESTION: &str = include_str!("fixtures/suggestion-pool-lifecycle-working-preview.ttl");
    const ENABLED_SUCCESSOR: &str = include_str!(
        "fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
    );
    const INVALIDATE: &str = "integration-head-changed";
    const HELD_CASES: [(&str, &str); 2] = [
        (
            "integrating-hold-confirmed",
            "invalidate-confirmed-integration-hold-head-transition",
        ),
        (
            "integrating-hold-unconfirmed",
            "invalidate-unconfirmed-integration-hold-head-transition",
        ),
    ];

    fn iri(local: &str) -> String {
        format!("https://tixology.dev/workflows/reviewed-build#{local}")
    }

    fn identity(source: &str, package: &Package) -> [String; 3] {
        [
            &Sha256::digest(source)[..],
            package.digest(),
            package.contract_digest(),
        ]
        .map(|bytes| bytes.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    #[test]
    fn successors_preserve_each_parent_contract_outside_the_two_exact_edges() {
        let enabled_marker = format!("\n\nbuild:{} a w:Transition", HELD_CASES[0].1);
        let (enabled_parent, _) = ENABLED_SUCCESSOR.split_once(&enabled_marker).unwrap();
        let held_rules = &ENABLED_SUCCESSOR[enabled_parent.len()..];
        for (old, new, old_version, version) in [
            (
                PREDETERMINED,
                PREDETERMINED_SUCCESSOR,
                "0.5.0-preview",
                "0.6.0-working-preview",
            ),
            (
                SUGGESTION,
                SUGGESTION_SUCCESSOR,
                "0.4.0-working-preview",
                "0.5.0-working-preview",
            ),
        ] {
            let parent = Package::parse_turtle(old).unwrap();
            let successor = Package::parse_turtle(new).unwrap();
            assert_eq!(parent.version(), old_version);
            assert_eq!(successor.version(), version);
            assert_eq!(successor.id(), parent.id());
            assert_eq!(successor.initial(), parent.initial());
            let versioned_parent = old.replacen(
                &format!("w:version \"{old_version}\""),
                &format!("w:version \"{version}\""),
                1,
            );
            assert!(
                new.strip_prefix(&versioned_parent) == Some(held_rules),
                "{version}: only the version and two held rules may change"
            );
            assert_eq!(
                successor.transitions().count(),
                parent.transitions().count() + 2
            );
            for (stage, transition) in HELD_CASES {
                let stage = iri(stage);
                let [(role, event, resume)] = parent.steps_at(&stage).collect::<Vec<_>>()[..]
                else {
                    panic!("legacy held state must have exactly one exit: {stage}");
                };
                assert_eq!(role, iri("hold-controller"));
                assert_eq!(event, iri("resume-role-hold"));
                assert_eq!(resume.next_state(), iri("ready-to-push"));
                let transitions: BTreeSet<_> = successor
                    .steps_at(&stage)
                    .map(|(_, _, edge)| edge.id())
                    .collect();
                let transition = iri(transition);
                assert_eq!(
                    transitions,
                    BTreeSet::from([resume.id(), transition.as_str()])
                );
            }
            let rework = iri("rework-enrollment");
            let [(_, _, enrollment)] = successor.steps_at(&rework).collect::<Vec<_>>()[..] else {
                panic!("rework must require enrollment before another claim");
            };
            assert_eq!(enrollment.operation(), Some(AdapterOperation::EnrollRework));
        }
    }

    #[test]
    fn working_package_identities_are_pinned() {
        // Source SHA-256, semantic digest, then contract digest.
        for (source, expected) in [
            (
                PREDETERMINED,
                [
                    "16e1240f186c25346a048a4c3c0fa0858da0ec67e1df060d96ca4898873195c2",
                    "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91",
                    "0b3833c64768a6806029f42328bf21616710bdbe752eb284e78da43aecedd215",
                ],
            ),
            (
                PREDETERMINED_SUCCESSOR,
                [
                    "cfbb0fcad82f1d2e20bbf39e8a786b49dac42452492dc31c5c5442071f464490",
                    "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805",
                    "0e15bd0ef63e2c9d9ac4816798711aabe16f3738413363e5d5060028ed51ca78",
                ],
            ),
            (
                SUGGESTION,
                [
                    "02ed8d5f5c8b0e00a1ecf9d9e17d0945eedd49d4a6b536ea59d1bfd2747d4b75",
                    "38eb8535e770c7983321d8a00b6d6e4abf3957c93cb7cb7e8a444b81f571be6f",
                    "5756d8df04be62caded40e1b9cd8d3f2a249c681bfe885c4722e01978c9c659b",
                ],
            ),
            (
                SUGGESTION_SUCCESSOR,
                [
                    "381fee69fa83e3a53850efe72f8869cd79e29f17f3f9588763d9fca66d52b2f1",
                    "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73",
                    "b1dedc07a5e03f2296957d761433f01b1f0f7f9befa4360276bf66294ab3e230",
                ],
            ),
        ] {
            let package = Package::parse_turtle(source).unwrap();
            assert_eq!(
                identity(source, &package),
                expected,
                "{}",
                package.version()
            );
        }
    }

    struct Witness<'a> {
        role: &'a str,
        event: &'a str,
        kind: EventKind,
        facts: Facts,
        evidence: &'a [Evidence],
        revision: u64,
        sequence: u64,
        lease: Option<LeaseWindow<'a>>,
        duplicate: bool,
    }

    impl Default for Witness<'_> {
        fn default() -> Self {
            Self {
                role: "maintainer",
                event: INVALIDATE,
                kind: EventKind::Signed,
                facts: Facts {
                    phase_ready: true,
                    independent_hold_controller: true,
                    independent_maintainer: true,
                    rework_available: true,
                    ..Facts::default()
                },
                evidence: &[Evidence::ObservedIntegrationHeadChange],
                revision: 2,
                sequence: 10,
                lease: None,
                duplicate: false,
            }
        }
    }

    fn select<'a>(
        package: &'a Package,
        stage: &str,
        case: Witness<'_>,
    ) -> Result<&'a Transition, Denied> {
        let request_id = "changed-head";
        let mut accepted_requests = BTreeSet::new();
        if case.duplicate {
            accepted_requests.insert(request_id.to_owned());
        }
        package.evaluate_event(
            SelectionState {
                stage: &iri(stage),
                revision: 2,
                now: 100,
                last_event_at: 90,
                last_sequence: 9,
                lease: case.lease,
                accepted_requests: &accepted_requests,
            },
            SelectionEvent {
                role: &iri(case.role),
                event: &iri(case.event),
                kind: case.kind,
                revision: case.revision,
                sequence: case.sequence,
                request_id,
                lease_generation: case.lease.map(|lease| lease.generation),
            },
            case.facts,
            &case.evidence.iter().copied().collect(),
        )
    }

    #[test]
    fn legacy_holds_cannot_select_direct_rework_on_changed_head() {
        for source in [PREDETERMINED, SUGGESTION] {
            let package = Package::parse_turtle(source).unwrap();
            for (stage, _) in HELD_CASES {
                assert_eq!(
                    select(&package, stage, Witness::default()).unwrap_err(),
                    Denied::Unavailable,
                    "{} {stage}",
                    package.version(),
                );
            }
        }
    }

    #[test]
    fn successors_select_signed_direct_rework_symmetrically_without_live_approval() {
        for source in [PREDETERMINED_SUCCESSOR, SUGGESTION_SUCCESSOR] {
            let package = Package::parse_turtle(source).unwrap();
            for (stage, transition) in HELD_CASES {
                let edge = select(&package, stage, Witness::default()).unwrap();
                assert_eq!(edge.id(), iri(transition));
                assert_eq!(edge.next_state(), iri("rework-enrollment"));
                assert_eq!(
                    edge.operation(),
                    Some(AdapterOperation::InvalidateIntegrationHead)
                );
                assert_eq!(
                    edge.evidence(),
                    &BTreeSet::from([Evidence::ObservedIntegrationHeadChange])
                );

                assert_eq!(
                    select(
                        &package,
                        stage,
                        Witness {
                            role: "hold-controller",
                            event: "resume-role-hold",
                            ..Witness::default()
                        }
                    )
                    .unwrap_err(),
                    Denied::Evidence,
                );
                assert_eq!(
                    select(
                        &package,
                        "rework-enrollment",
                        Witness {
                            role: "integrator",
                            event: "claim-integration",
                            ..Witness::default()
                        }
                    )
                    .unwrap_err(),
                    Denied::Unavailable,
                );
            }
        }
    }

    #[test]
    fn successors_require_a_fresh_scoped_changed_head_witness_and_a_retired_lease() {
        for source in [PREDETERMINED_SUCCESSOR, SUGGESTION_SUCCESSOR] {
            let package = Package::parse_turtle(source).unwrap();
            for (stage, _) in HELD_CASES {
                for (label, witness, denial) in [
                    (
                        "wrong role",
                        Witness {
                            role: "integrator",
                            ..Witness::default()
                        },
                        Denied::Unavailable,
                    ),
                    (
                        "unsigned",
                        Witness {
                            kind: EventKind::Automatic,
                            ..Witness::default()
                        },
                        Denied::EventKind,
                    ),
                    (
                        "wrong revision",
                        Witness {
                            revision: 1,
                            ..Witness::default()
                        },
                        Denied::Guard,
                    ),
                    (
                        "stale sequence",
                        Witness {
                            sequence: 9,
                            ..Witness::default()
                        },
                        Denied::Guard,
                    ),
                    (
                        "duplicate",
                        Witness {
                            duplicate: true,
                            ..Witness::default()
                        },
                        Denied::Guard,
                    ),
                    // The selector consumes typed evidence. The provider adapter owns
                    // the validity, scope and time checks that produce this marker.
                    (
                        "no observed change",
                        Witness {
                            evidence: &[],
                            ..Witness::default()
                        },
                        Denied::Evidence,
                    ),
                    (
                        "hold evidence only",
                        Witness {
                            evidence: &[Evidence::ResolvedHold],
                            ..Witness::default()
                        },
                        Denied::Evidence,
                    ),
                    (
                        "active lease",
                        Witness {
                            lease: Some(LeaseWindow {
                                generation: "active-integrator",
                                issued_at: 50,
                                expires_at: 150,
                            }),
                            ..Witness::default()
                        },
                        Denied::Guard,
                    ),
                    (
                        "dependent maintainer",
                        Witness {
                            facts: Facts {
                                independent_maintainer: false,
                                ..Witness::default().facts
                            },
                            ..Witness::default()
                        },
                        Denied::Guard,
                    ),
                    (
                        "rework unavailable",
                        Witness {
                            facts: Facts {
                                rework_available: false,
                                ..Witness::default().facts
                            },
                            ..Witness::default()
                        },
                        Denied::Guard,
                    ),
                ] {
                    assert_eq!(
                        select(&package, stage, witness).unwrap_err(),
                        denial,
                        "{} {stage} {label}",
                        package.version()
                    );
                }
            }
        }
    }
}
