use serde_json::json;

use super::*;

const EPOCH: ApprovalEpoch<'static> = ApprovalEpoch {
    task: "task",
    digest: "disabled-until-qualified",
    revision: 4,
    round: 2,
    enrollment_event: "enroll",
    artifact_event: "artifact",
    technical_review_event: "technical-approve",
    technical_review_sequence: 13,
    verified_head: "abcdef",
};
const REQUEST_LINEAGE: &str = r#"[{"id":"phase-grant","parent_id":"root","issuer":"root-holder","recipient":"phase-reviewer"},{"id":"root","parent_id":null,"issuer":"root-holder","recipient":"root-holder"}]"#;
const APPROVER_LINEAGE: &str = r#"[{"id":"approve-grant","parent_id":"root","issuer":"root-holder","recipient":"approver"},{"id":"root","parent_id":null,"issuer":"root-holder","recipient":"root-holder"}]"#;
const MAINTAINER_LINEAGE: &str = r#"[{"id":"maintainer-grant","parent_id":"root","issuer":"root-holder","recipient":"maintainer"},{"id":"root","parent_id":null,"issuer":"root-holder","recipient":"root-holder"}]"#;

fn maintainer_grant() -> Grant {
    Grant {
        id: "maintainer-grant".into(),
        parent_id: Some("root".into()),
        issuer: "root-holder".into(),
        recipient: "maintainer".into(),
        tree: "task".into(),
        branch: "/task/t/".into(),
        actions: APPROVE | READ,
        expires_at: Some(21),
        delegable: 0,
        depth: 2,
        deployment_depth: None,
        revoked_at: None,
    }
}

fn provider_authority<'a>(grant: &'a Grant, lineage: &'a Value) -> LiveProviderAuthority<'a> {
    LiveProviderAuthority {
        grant,
        lineage,
        task_path: "/task/t/",
        designated: true,
        now_micros: 20_000_000,
    }
}

const ACTIVE_REQUEST: ApprovalRequest<'static> = ApprovalRequest {
    epoch: EPOCH,
    event: "request",
    body_digest: "canonical-request-digest",
    sequence: 14,
    actor: "phase-reviewer",
    grant_id: "phase-grant",
    lineage: REQUEST_LINEAGE,
    recorded_at: 17_000_000,
};
const APPROVED: ApprovalDecision<'static> = ApprovalDecision {
    epoch: EPOCH,
    request_event: ACTIVE_REQUEST.event,
    request_digest: ACTIVE_REQUEST.body_digest,
    event: "decision",
    digest: "canonical-decision-digest",
    sequence: 15,
    actor: "approver",
    grant_id: "approve-grant",
    lineage: APPROVER_LINEAGE,
    recorded_at: 18_000_000,
    outcome: Outcome::Approve,
};
const MAINTAINER: MaintainerApproval<'static> = MaintainerApproval {
    epoch: EPOCH,
    event: "provider-authorization",
    decision_event: APPROVED.event,
    decision_digest: APPROVED.digest,
    expected_head: EPOCH.verified_head,
    actor: "maintainer",
    grant_id: "maintainer-grant",
    lineage: MAINTAINER_LINEAGE,
    recorded_at: 19_000_000,
};

#[test]
fn gate_off_does_not_require_an_approval_or_provider_witness() {
    assert!(approval_for_use(ApprovalGate::Disabled, EPOCH, None).is_ok());
}

#[test]
fn gate_on_requires_independent_decision_and_maintainer_for_current_verified_head() {
    let grant = maintainer_grant();
    let lineage = serde_json::from_str(MAINTAINER_LINEAGE).unwrap();
    let current_authority = provider_authority(&grant, &lineage);
    let evidence = ApprovalUse {
        request: ACTIVE_REQUEST,
        decision: APPROVED,
        maintainer: MAINTAINER,
        observed_head: EPOCH.verified_head,
        provider_authority: Some(current_authority),
    };
    assert!(approval_for_use(ApprovalGate::Required, EPOCH, Some(evidence)).is_ok());
    assert_stale(approval_for_use(ApprovalGate::Required, EPOCH, None));
    let expired = Grant {
        expires_at: Some(20),
        ..maintainer_grant()
    };
    let revoked = Grant {
        revoked_at: Some(19),
        ..maintainer_grant()
    };
    for authority in [
        None,
        Some(provider_authority(&expired, &lineage)),
        Some(provider_authority(&revoked, &lineage)),
        Some(LiveProviderAuthority {
            designated: false,
            ..current_authority
        }),
        Some(LiveProviderAuthority {
            task_path: "/task/elsewhere/",
            ..current_authority
        }),
    ] {
        assert!(
            approval_for_use(
                ApprovalGate::Required,
                EPOCH,
                Some(ApprovalUse {
                    provider_authority: authority,
                    ..evidence
                })
            )
            .is_err()
        );
    }
    let alias_lineage = r#"[{"id":"maintainer-grant","parent_id":"phase-grant","issuer":"phase-reviewer","recipient":"maintainer"},{"id":"phase-grant","parent_id":"root","issuer":"root-holder","recipient":"phase-reviewer"},{"id":"root","parent_id":null,"issuer":"root-holder","recipient":"root-holder"}]"#;
    let alias = serde_json::from_str(alias_lineage).unwrap();
    let delegated = Grant {
        parent_id: Some("phase-grant".to_owned()),
        issuer: "phase-reviewer".to_owned(),
        ..maintainer_grant()
    };
    assert!(
        approval_for_use(
            ApprovalGate::Required,
            EPOCH,
            Some(ApprovalUse {
                maintainer: MaintainerApproval {
                    lineage: alias_lineage,
                    ..MAINTAINER
                },
                provider_authority: Some(provider_authority(&delegated, &alias)),
                ..evidence
            })
        )
        .is_err()
    );
    for bad in [
        ApprovalUse {
            observed_head: "moved-head",
            ..evidence
        },
        ApprovalUse {
            request: ApprovalRequest {
                event: "other-request",
                ..ACTIVE_REQUEST
            },
            ..evidence
        },
        ApprovalUse {
            decision: ApprovalDecision {
                request_digest: "different-request-digest",
                ..APPROVED
            },
            ..evidence
        },
        ApprovalUse {
            decision: ApprovalDecision {
                outcome: Outcome::Reject,
                ..APPROVED
            },
            ..evidence
        },
        ApprovalUse {
            decision: ApprovalDecision {
                sequence: 16,
                ..APPROVED
            },
            ..evidence
        },
        ApprovalUse {
            maintainer: MaintainerApproval {
                decision_event: "other-approval",
                ..MAINTAINER
            },
            ..evidence
        },
        ApprovalUse {
            maintainer: MaintainerApproval {
                decision_digest: "other-digest",
                ..MAINTAINER
            },
            ..evidence
        },
        ApprovalUse {
            maintainer: MaintainerApproval {
                expected_head: "moved-head",
                ..MAINTAINER
            },
            ..evidence
        },
        ApprovalUse {
            maintainer: MaintainerApproval {
                actor: APPROVED.actor,
                ..MAINTAINER
            },
            ..evidence
        },
        ApprovalUse {
            maintainer: MaintainerApproval {
                event: APPROVED.event,
                ..MAINTAINER
            },
            ..evidence
        },
    ] {
        assert_stale(approval_for_use(ApprovalGate::Required, EPOCH, Some(bad)));
    }
}

#[test]
fn a_rejected_round_requires_new_enrollment_artifact_and_decision_even_in_same_revision() {
    let replacement = ApprovalEpoch {
        round: EPOCH.round + 1,
        enrollment_event: "new-enrollment",
        artifact_event: "new-artifact",
        technical_review_event: "new-review",
        technical_review_sequence: 31,
        ..EPOCH
    };
    assert!(replacement.follows_rejection(EPOCH));
    for stale in [
        ApprovalEpoch {
            round: EPOCH.round,
            ..replacement
        },
        ApprovalEpoch {
            enrollment_event: EPOCH.enrollment_event,
            ..replacement
        },
        ApprovalEpoch {
            artifact_event: EPOCH.artifact_event,
            ..replacement
        },
        ApprovalEpoch {
            technical_review_event: EPOCH.technical_review_event,
            ..replacement
        },
        ApprovalEpoch {
            technical_review_sequence: EPOCH.technical_review_sequence,
            ..replacement
        },
        ApprovalEpoch {
            revision: EPOCH.revision - 1,
            ..replacement
        },
    ] {
        assert!(!stale.follows_rejection(EPOCH));
    }
    let grant = maintainer_grant();
    let lineage = serde_json::from_str(MAINTAINER_LINEAGE).unwrap();
    let current_authority = provider_authority(&grant, &lineage);
    let old = ApprovalUse {
        request: ACTIVE_REQUEST,
        decision: APPROVED,
        maintainer: MAINTAINER,
        observed_head: replacement.verified_head,
        provider_authority: Some(current_authority),
    };
    assert_stale(approval_for_use(
        ApprovalGate::Required,
        replacement,
        Some(old),
    ));
    let request = ApprovalRequest {
        epoch: replacement,
        event: "fresh-request",
        body_digest: "fresh-request-digest",
        sequence: 32,
        ..ACTIVE_REQUEST
    };
    let decision = ApprovalDecision {
        epoch: replacement,
        event: "fresh-approval",
        request_event: request.event,
        request_digest: request.body_digest,
        digest: "fresh-digest",
        sequence: 33,
        ..APPROVED
    };
    let maintainer = MaintainerApproval {
        epoch: replacement,
        event: "fresh-authorization",
        decision_event: decision.event,
        decision_digest: decision.digest,
        ..MAINTAINER
    };
    let fresh = ApprovalUse {
        request,
        decision,
        maintainer,
        ..old
    };
    assert!(approval_for_use(ApprovalGate::Required, replacement, Some(fresh)).is_ok());
    for mutation in [
        ApprovalEpoch {
            task: "other-task",
            ..replacement
        },
        ApprovalEpoch {
            digest: "other-digest",
            ..replacement
        },
        ApprovalEpoch {
            revision: 5,
            ..replacement
        },
        ApprovalEpoch {
            enrollment_event: EPOCH.enrollment_event,
            ..replacement
        },
        ApprovalEpoch {
            artifact_event: EPOCH.artifact_event,
            ..replacement
        },
        ApprovalEpoch {
            technical_review_event: EPOCH.technical_review_event,
            ..replacement
        },
        ApprovalEpoch {
            verified_head: "moved-head",
            ..replacement
        },
    ] {
        assert_stale(approval_for_use(
            ApprovalGate::Required,
            mutation,
            Some(fresh),
        ));
    }
}

#[test]
fn common_root_issues_independent_roles_but_aliases_and_shared_delegation_are_refused() {
    let root =
        json!({"id": "root", "parent_id": null, "issuer": "bootstrap", "recipient": "bootstrap"});
    let direct = |leaf, recipient| {
        json!([
            {"id": leaf, "parent_id": "root", "issuer": "bootstrap", "recipient": recipient},
            root,
        ])
    };
    let builder = direct("builder-grant", "builder");
    let requester = direct("requester-grant", "phase-reviewer");
    assert!(independent_authority("phase-reviewer", &requester, "builder", Some(&builder)).is_ok());
    assert_eq!(
        independent_authority("builder", &builder, "builder", Some(&builder))
            .unwrap_err()
            .status,
        403,
    );
    let delegated = |leaf, recipient| {
        json!([
            {"id": leaf, "parent_id": "delegate", "issuer": "delegate", "recipient": recipient},
            {"id": "delegate", "parent_id": "root", "issuer": "bootstrap", "recipient": "delegate"},
            root,
        ])
    };
    let delegated_approver = delegated("approve-leaf", "approver");
    let delegated_builder = delegated("build-leaf", "builder");
    assert_eq!(
        independent_authority(
            "approver",
            &delegated_approver,
            "builder",
            Some(&delegated_builder)
        )
        .unwrap_err()
        .status,
        403,
    );
    let aliased = json!([
        {"id": "approver-leaf", "parent_id": "builder-grant", "issuer": "builder", "recipient": "approver"},
        builder[0],
        root,
    ]);
    assert_eq!(
        independent_authority("approver", &aliased, "builder", Some(&builder))
            .unwrap_err()
            .status,
        403,
    );
}

fn assert_stale(result: Result<(), Failure>) {
    assert_eq!(result.unwrap_err().status, 409);
}

#[test]
fn requester_and_approver_require_live_designated_non_root_grants() {
    let leaf = || Grant {
        id: "role-grant".into(),
        parent_id: Some("root-task".into()),
        issuer: "operator".into(),
        recipient: "actor".into(),
        tree: "task".into(),
        branch: "/release/task/".into(),
        actions: APPROVE | READ,
        expires_at: Some(201),
        delegable: 0,
        depth: 1,
        deployment_depth: None,
        revoked_at: None,
    };
    let exact = "/release/task/";
    let now = 200;
    for role in [AuthorityRole::Requester, AuthorityRole::Approver] {
        assert!(require_designated_authority(role, &leaf(), true, "actor", exact, now).is_ok());
        assert_eq!(
            require_designated_authority(role, &leaf(), false, "actor", exact, now)
                .unwrap_err()
                .status,
            403,
        );
        for denied in [
            Grant {
                parent_id: None,
                ..leaf()
            },
            Grant {
                recipient: "someone-else".into(),
                ..leaf()
            },
            Grant {
                tree: "phase".into(),
                ..leaf()
            },
            Grant {
                revoked_at: Some(199),
                ..leaf()
            },
            Grant {
                expires_at: Some(now),
                ..leaf()
            },
            Grant {
                delegable: 1,
                ..leaf()
            },
            Grant {
                actions: READ,
                ..leaf()
            },
            Grant {
                actions: APPROVE | READ | crate::authority::WRITE,
                ..leaf()
            },
        ] {
            assert_eq!(
                require_designated_authority(role, &denied, true, "actor", exact, now)
                    .unwrap_err()
                    .status,
                403,
            );
        }
    }
    let phase_leaf = Grant {
        branch: "/release/".into(),
        ..leaf()
    };
    assert!(
        require_designated_authority(
            AuthorityRole::Requester,
            &phase_leaf,
            true,
            "actor",
            exact,
            now
        )
        .is_ok()
    );
    assert_eq!(
        require_designated_authority(
            AuthorityRole::Approver,
            &phase_leaf,
            true,
            "actor",
            exact,
            now
        )
        .unwrap_err()
        .status,
        403,
    );
    assert_eq!(
        require_designated_authority(
            AuthorityRole::Requester,
            &leaf(),
            true,
            "actor",
            "/release/task-related/",
            now
        )
        .unwrap_err()
        .status,
        403,
    );
}

#[test]
fn approval_participant_sets_exclude_reviewers_requester_issuer_and_dispatcher() {
    let actor = |principal| PriorActor {
        principal,
        lineage: None,
    };
    let subjects = ApprovalParticipants {
        enrollment_issuer: actor("issuer"),
        acceptance_actor: actor("acceptance"),
        builder: actor("builder"),
        ontology_reviewer: actor("ontology"),
        technical_reviewer: actor("technical"),
        dispatcher: actor("dispatcher"),
    };
    let lineage = |principal| {
        json!([
            {"id": "own-grant", "parent_id": "root", "issuer": "root-holder", "recipient": principal},
            {"id": "root", "parent_id": null, "issuer": "root-holder", "recipient": "root-holder"},
        ])
    };
    for prior in ["builder", "ontology", "technical", "dispatcher"] {
        assert_eq!(
            subjects
                .require_requester(prior, &lineage(prior))
                .unwrap_err()
                .status,
            403
        );
    }
    assert!(
        subjects
            .require_requester("requester", &lineage("requester"))
            .is_ok()
    );
    for prior in [
        "builder",
        "ontology",
        "technical",
        "dispatcher",
        "issuer",
        "acceptance",
        "requester",
    ] {
        assert_eq!(
            subjects
                .require_approver(prior, &lineage(prior), actor("requester"))
                .unwrap_err()
                .status,
            403,
        );
    }
    assert!(
        subjects
            .require_approver("approver", &lineage("approver"), actor("requester"))
            .is_ok()
    );
}

#[test]
fn integration_requires_an_independent_actor_after_task_approval() {
    let separate = json!([{"id":"integration","parent_id":"root","recipient":"integrator","issuer":"root-holder"},
                         {"id":"root","parent_id":null,"recipient":"root-holder","issuer":"root-holder"}]);
    assert!(independent_integrator("integrator", &separate, ACTIVE_REQUEST, APPROVED).is_ok());
    for (actor, raw) in [
        (ACTIVE_REQUEST.actor, REQUEST_LINEAGE),
        (APPROVED.actor, APPROVER_LINEAGE),
    ] {
        let lineage = serde_json::from_str(raw).unwrap();
        assert!(independent_integrator(actor, &lineage, ACTIVE_REQUEST, APPROVED).is_err());
    }
}
