//! Rust/Lean differential vector generator for AAF-07 FleetSeparation proofs.
use std::fmt::Write;

pub struct Cases {
    pub lean: String,
    pub count: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FleetRole {
    Builder,
    Reviewer,
    ReviewFixer,
    DetachedIntegrator,
    ReleaseAgent,
    FleetOrchestrator,
    AgentDoctor,
}

impl FleetRole {
    const ALL: [Self; 7] = [
        Self::Builder,
        Self::Reviewer,
        Self::ReviewFixer,
        Self::DetachedIntegrator,
        Self::ReleaseAgent,
        Self::FleetOrchestrator,
        Self::AgentDoctor,
    ];

    fn lean(self) -> &'static str {
        match self {
            Self::Builder => ".builder",
            Self::Reviewer => ".reviewer",
            Self::ReviewFixer => ".reviewFixer",
            Self::DetachedIntegrator => ".detachedIntegrator",
            Self::ReleaseAgent => ".releaseAgent",
            Self::FleetOrchestrator => ".fleetOrchestrator",
            Self::AgentDoctor => ".agentDoctor",
        }
    }

    fn has_delivery_approve(self) -> bool {
        matches!(self, Self::Reviewer)
    }

    fn has_delivery_write(self) -> bool {
        matches!(self, Self::DetachedIntegrator | Self::FleetOrchestrator)
    }

    fn has_delivery_claim(self) -> bool {
        matches!(
            self,
            Self::Builder | Self::ReviewFixer | Self::FleetOrchestrator
        )
    }

    fn doctor_may_mutate_delivery(self) -> bool {
        !matches!(self, Self::AgentDoctor)
    }
}

pub fn render() -> Cases {
    let mut lean = String::from(
        "import FleetSeparation\n\
         open Tixology.FleetSeparation\n\
         namespace Tixology.FleetSeparation.Cases\n\n",
    );
    let mut count = 0usize;

    let mut push_check = |expr: String| {
        count += 1;
        writeln!(lean, "theorem vector{count} : ({expr}) = true := by decide").unwrap();
    };

    // 1. Disjoint vs colliding signer vectors.
    let disjoint = FleetSignersDef {
        builder: "11",
        reviewer: "22",
        review_fixer: "33",
        detached_integrator: "44",
        release_agent: "55",
        release_tag_key: "66",
        fleet_orchestrator: "77",
        agent_doctor: "88",
    };
    push_check(format!("allSignersDisjoint ({})", disjoint.lean()));
    for collide_idx in 0..7 {
        let mut bad = disjoint;
        match collide_idx {
            0 => bad.reviewer = bad.builder,
            1 => bad.review_fixer = bad.builder,
            2 => bad.detached_integrator = bad.reviewer,
            3 => bad.release_agent = bad.detached_integrator,
            4 => bad.release_tag_key = bad.release_agent,
            5 => bad.fleet_orchestrator = bad.release_tag_key,
            _ => bad.agent_doctor = bad.fleet_orchestrator,
        }
        push_check(format!("allSignersDisjoint ({}) == false", bad.lean()));
    }

    // 2. Canonical grant separation checks across all 7 roles.
    for role in FleetRole::ALL {
        push_check(format!(
            "hasGrant (canonicalGrants {}) .deliveryTask .approve == {}",
            role.lean(),
            role.has_delivery_approve()
        ));
        push_check(format!(
            "hasGrant (canonicalGrants {}) .deliveryTask .write == {}",
            role.lean(),
            role.has_delivery_write()
        ));
        push_check(format!(
            "hasGrant (canonicalGrants {}) .deliveryTask .claim == {}",
            role.lean(),
            role.has_delivery_claim()
        ));
    }
    push_check(format!(
        "doctorMayMutateDelivery (canonicalGrants .agentDoctor) == {}",
        FleetRole::AgentDoctor.doctor_may_mutate_delivery()
    ));

    // 3. Detached-review approval, closeout, and invalidation vectors.
    push_check(
        r#"canApproveDetachedReview "b" "r" (canonicalGrants .reviewer) == true"#.to_owned(),
    );
    push_check(
        r#"canApproveDetachedReview "b" "b" (canonicalGrants .reviewer) == false"#.to_owned(),
    );
    push_check(
        r#"canApproveDetachedReview "b" "r" (canonicalGrants .reviewFixer) == false"#.to_owned(),
    );
    push_check(
        r#"canApproveDetachedReview "b" "r" (canonicalGrants .agentDoctor) == false"#.to_owned(),
    );
    push_check(
        r#"canCloseOutDetachedReview "b" "r" "i" "h1" "h1" (canonicalGrants .detachedIntegrator) == true"#
            .to_owned(),
    );
    push_check(
        r#"canCloseOutDetachedReview "b" "r" "b" "h1" "h1" (canonicalGrants .detachedIntegrator) == false"#
            .to_owned(),
    );
    push_check(
        r#"canCloseOutDetachedReview "b" "r" "r" "h1" "h1" (canonicalGrants .detachedIntegrator) == false"#
            .to_owned(),
    );
    push_check(
        r#"canCloseOutDetachedReview "b" "r" "i" "h1" "h2" (canonicalGrants .detachedIntegrator) == false"#
            .to_owned(),
    );
    push_check(
        r#"canCloseOutDetachedReview "b" "r" "i" "h1" "h1" (canonicalGrants .reviewFixer) == false"#
            .to_owned(),
    );
    push_check(
        r#"invalidateAcceptance "b" "r" "i" "h1" "h2" (canonicalGrants .detachedIntegrator) == some { taskOpen := true, reviewer := "r", requeueReason := .acceptanceInvalidated }"#
            .to_owned(),
    );
    push_check(
        r#"invalidateAcceptance "b" "r" "i" "h1" "h1" (canonicalGrants .detachedIntegrator) == none"#
            .to_owned(),
    );

    // 4. RequeueReason deterministic routing vectors.
    push_check("routeRequeued .changesRequested == .reviewFixer".to_owned());
    push_check("routeRequeued .acceptanceInvalidated == .reviewFixer".to_owned());
    push_check("routeRequeued .resumed == .builder".to_owned());

    // 5. Release Agent positive allowlist and isolation vectors.
    push_check(
        r#"canReleaseAgentExecute .releaseAgent (canonicalGrants .releaseAgent) "epiphytic/tixology" 1481722192 true false true == true"#
            .to_owned(),
    );
    push_check(
        r#"canReleaseAgentExecute .releaseAgent (canonicalGrants .releaseAgent) "other/fork" 1481722192 true false true == false"#
            .to_owned(),
    );
    push_check(
        r#"canReleaseAgentExecute .releaseAgent (canonicalGrants .releaseAgent) "epiphytic/tixology" 999 true false true == false"#
            .to_owned(),
    );
    push_check(
        r#"canReleaseAgentExecute .releaseAgent (canonicalGrants .releaseAgent) "epiphytic/tixology" 1481722192 true true true == false"#
            .to_owned(),
    );
    push_check(
        r#"canReleaseAgentExecute .releaseAgent (canonicalGrants .releaseAgent) "epiphytic/tixology" 1481722192 true false false == false"#
            .to_owned(),
    );
    push_check(
        r#"canReleaseAgentExecute .builder (canonicalGrants .builder) "epiphytic/tixology" 1481722192 true false true == false"#
            .to_owned(),
    );

    // 6. Agent Doctor classification vectors (all 8 boolean combinations).
    for ext in [false, true] {
        for hold in [false, true] {
            for sym in [false, true] {
                let expected = if ext || hold {
                    ".backoffOnly"
                } else if sym {
                    ".fileHarnessBug"
                } else {
                    ".noOpHealthy"
                };
                push_check(format!("classifyDoctor {ext} {hold} {sym} == {expected}"));
            }
        }
    }

    writeln!(lean, "\nend Tixology.FleetSeparation.Cases").unwrap();
    Cases { lean, count }
}

#[derive(Clone, Copy)]
struct FleetSignersDef {
    builder: &'static str,
    reviewer: &'static str,
    review_fixer: &'static str,
    detached_integrator: &'static str,
    release_agent: &'static str,
    release_tag_key: &'static str,
    fleet_orchestrator: &'static str,
    agent_doctor: &'static str,
}

impl FleetSignersDef {
    fn lean(self) -> String {
        format!(
            r#"{{ builder := "{}", reviewer := "{}", reviewFixer := "{}", detachedIntegrator := "{}", releaseAgent := "{}", releaseTagKey := "{}", fleetOrchestrator := "{}", agentDoctor := "{}" }}"#,
            self.builder,
            self.reviewer,
            self.review_fixer,
            self.detached_integrator,
            self.release_agent,
            self.release_tag_key,
            self.fleet_orchestrator,
            self.agent_doctor,
        )
    }
}
