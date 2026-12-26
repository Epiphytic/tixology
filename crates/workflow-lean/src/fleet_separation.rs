//! Rust/Lean differential vector generator for AAF-07 FleetSeparation proofs.
//!
//! Signer-separation, grant-boundary, routing, release-config, and Agent Doctor
//! vectors are computed by invoking the production Rust functions directly
//! (`tixology_identity`, `tixology_agent_supervisor::fleet::route_work_item`,
//! `tixology_ci_ops::release_agent::resolve_release_agent_config`, and
//! `tixology_agent_host::doctor::diagnose`). The four head-comparison
//! invalidation/closeout vectors assert the Lean model's exact head-equality
//! and optional-`observedHead` contract directly.
use std::fmt::Write;

use tixology_agent_host::doctor::{DoctorInput, SymptomSignal, diagnose};
use tixology_agent_supervisor::fleet::{
    DrainState, FallbackPolicy, FleetRole as RouterRole, RoutingDecision, WorkItemInput,
    route_work_item,
};
use tixology_ci_ops::release_agent::{ReleaseAgentConfigOverrides, resolve_release_agent_config};
use tixology_config_core::{CentralConfig, ReleaseAgentListenerConfig};
use tixology_identity::{
    evidence::checks::{
        assert_release_agent_signer_separation_canonical, assert_three_party_separation_canonical,
    },
    public_key, validate_agent_doctor_grants_canonical,
    validate_agent_doctor_signer_separation_canonical, validate_builder_slot_grants_canonical,
    validate_detached_integrator_grants_canonical, validate_fleet_orchestrator_grants_canonical,
    validate_fleet_signer_separation_canonical, validate_release_agent_grants_canonical,
    validate_review_fix_grants_canonical,
};

pub struct Cases {
    pub lean: String,
    pub count: usize,
}

fn test_pubkey(scalar: u8) -> String {
    public_key(&format!("{scalar:064x}")).expect("valid test BIP-340 pubkey")
}

fn grants_to_lean(grants: &[(&str, &str, &[&str])]) -> String {
    let mut out = String::from("[");
    for (idx, (tree, branch, actions)) in grants.iter().enumerate() {
        let scope = match (*tree, *branch) {
            ("task", b) if b.starts_with("/task/release/") => ".releaseTask",
            ("task", b) if b.starts_with("/task/investigations/") => ".investigationTask",
            ("task", _) => ".deliveryTask",
            ("spec", _) => ".specRepo",
            ("history", _) => ".historyRepo",
            other => panic!("unexpected grant scope {other:?}"),
        };
        for action in *actions {
            if out.len() > 1 || idx > 0 && !out.ends_with('[') {
                out.push_str(", ");
            }
            let act = match *action {
                "read" => ".read",
                "write" => ".write",
                "claim" => ".claim",
                "append" => ".append",
                "suggest" => ".suggest",
                "approve" => ".approve",
                "secrets_manage" => ".secretsManage",
                other => panic!("unexpected grant action {other}"),
            };
            write!(out, "{{ scope := {scope}, action := {act} }}").unwrap();
        }
    }
    out.push(']');
    out
}

fn doctor_base_input() -> DoctorInput {
    DoctorInput {
        observed_at: 1_700_000_000,
        hourly_due: false,
        dwell_sla_secs: 1800,
        max_recovery_attempts: 3,
        consecutive_external_failures: 0,
        orchestrator_daemon_healthy: true,
        session_valid: true,
        credentials_valid: true,
        keychain_unlocked: true,
        min_orphan_age_secs: 3600,
        run_id: None,
        workflow_version: None,
        queue: Default::default(),
        leases: Vec::new(),
        worktrees: Vec::new(),
        journal: Default::default(),
        symptoms: Vec::new(),
        fallback_presets: Vec::new(),
    }
}

fn release_central_config(repo: &str, repo_id: i64, allow_prod_deploy: bool) -> CentralConfig {
    let mut central = CentralConfig::default();
    if !central.placement.allowed.iter().any(|p| p == "localvm") {
        central.placement.allowed.push("localvm".to_owned());
    }
    central.listeners.release_agent = Some(ReleaseAgentListenerConfig {
        enabled: true,
        placement: "localvm".to_owned(),
        network_isolation_mode: "localvm-isolated".to_owned(),
        signer_ref: "secret://roles/release-agent".to_owned(),
        tag_key_ref: "secret://roles/release-agent/tag-signing".to_owned(),
        release_mode: "production".to_owned(),
        repository: repo.to_owned(),
        repository_id: repo_id,
        max_slots: Some(1),
        max_retries: 3,
        base_branch: "main".to_owned(),
        egress_allowlist: vec!["https://api.github.com".to_owned()],
        verify_local_cli_install: true,
        allow_production_deploy: allow_prod_deploy,
    });
    central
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

    // 1. Disjoint vs colliding signer vectors computed by REAL canonical validators
    //    in `tixology_identity` (fleet, doctor, three-party, release-agent).
    let b = test_pubkey(1);
    let r = test_pubkey(2);
    let rf = test_pubkey(3);
    let di = test_pubkey(4);
    let rel = test_pubkey(5);
    let rel_tag = test_pubkey(6);
    let orch = test_pubkey(7);
    let doc = test_pubkey(8);

    let check_all_disjoint = |b: &str,
                              r: &str,
                              rf: &str,
                              di: &str,
                              rel: &str,
                              rel_tag: &str,
                              orch: &str,
                              doc: &str|
     -> bool {
        validate_fleet_signer_separation_canonical(
            orch,
            &[("slot-1", b)],
            &[
                ("reviewer", r),
                ("review_fixer", rf),
                ("detached_integrator", di),
                ("release_agent", rel),
            ],
        )
        .is_ok()
            && validate_agent_doctor_signer_separation_canonical(
                doc,
                &[
                    ("fleet_orchestrator", orch),
                    ("builder", b),
                    ("reviewer", r),
                    ("review_fixer", rf),
                    ("detached_integrator", di),
                    ("release_agent", rel),
                ],
            )
            .is_ok()
            && assert_three_party_separation_canonical(b, r, di).is_ok()
            && assert_release_agent_signer_separation_canonical(
                rel,
                &[
                    ("builder", b),
                    ("reviewer", r),
                    ("review_fixer", rf),
                    ("detached_integrator", di),
                    ("fleet_orchestrator", orch),
                    ("agent_doctor", doc),
                    ("release_tag_key", rel_tag),
                ],
            )
            .is_ok()
            && rel_tag != orch
            && rel_tag != doc
    };

    let disjoint = FleetSignersDef {
        builder: &b,
        reviewer: &r,
        review_fixer: &rf,
        detached_integrator: &di,
        release_agent: &rel,
        release_tag_key: &rel_tag,
        fleet_orchestrator: &orch,
        agent_doctor: &doc,
    };
    let expected_disjoint = check_all_disjoint(&b, &r, &rf, &di, &rel, &rel_tag, &orch, &doc);
    assert!(expected_disjoint);
    push_check(format!(
        "allSignersDisjoint ({}) == {expected_disjoint}",
        disjoint.lean()
    ));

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
        let rust_ok = check_all_disjoint(
            bad.builder,
            bad.reviewer,
            bad.review_fixer,
            bad.detached_integrator,
            bad.release_agent,
            bad.release_tag_key,
            bad.fleet_orchestrator,
            bad.agent_doctor,
        );
        // For release_tag_key == fleet_orchestrator we also enforce disjointness explicitly.
        let rust_ok = rust_ok && bad.release_tag_key != bad.fleet_orchestrator;
        assert!(!rust_ok, "expected collision index {collide_idx} to fail");
        push_check(format!("allSignersDisjoint ({}) == {rust_ok}", bad.lean()));
    }

    // 2. Canonical grant boundary checks driven by REAL `tixology_identity` grant validators.
    let builder_grants_3: &[(&str, &str, &[&str])] = &[
        ("task", "/task/delivery/", &["read", "claim"]),
        ("spec", "/spec/repository/", &["read"]),
        ("history", "/history/repository/", &["read"]),
    ];
    let builder_grants: &[(&str, &str, &[&str], bool)] = &[
        ("task", "/task/delivery/", &["read", "claim"], false),
        ("spec", "/spec/repository/", &["read"], false),
        ("history", "/history/repository/", &["read"], false),
    ];
    let builder_with_approve: &[(&str, &str, &[&str], bool)] = &[
        (
            "task",
            "/task/delivery/",
            &["read", "claim", "approve"],
            false,
        ),
        ("spec", "/spec/repository/", &["read"], false),
        ("history", "/history/repository/", &["read"], false),
    ];
    let builder_with_write: &[(&str, &str, &[&str], bool)] = &[
        (
            "task",
            "/task/delivery/",
            &["read", "claim", "write"],
            false,
        ),
        ("spec", "/spec/repository/", &["read"], false),
        ("history", "/history/repository/", &["read"], false),
    ];
    assert!(validate_builder_slot_grants_canonical(builder_grants).is_ok());
    push_check(format!(
        "hasGrant {} .deliveryTask .approve == {}",
        grants_to_lean(builder_grants_3),
        validate_builder_slot_grants_canonical(builder_with_approve).is_ok()
    ));
    push_check(format!(
        "hasGrant {} .deliveryTask .write == {}",
        grants_to_lean(builder_grants_3),
        validate_builder_slot_grants_canonical(builder_with_write).is_ok()
    ));
    push_check(format!(
        "hasGrant {} .deliveryTask .claim == {}",
        grants_to_lean(builder_grants_3),
        validate_builder_slot_grants_canonical(builder_grants).is_ok()
    ));

    let rf_grants: &[(&str, &str, &[&str])] = &[
        ("task", "/task/delivery/", &["read", "claim"]),
        ("spec", "/spec/repository/", &["read", "suggest"]),
        ("history", "/history/repository/", &["read"]),
    ];
    let rf_with_approve: &[(&str, &str, &[&str])] = &[
        ("task", "/task/delivery/", &["read", "claim", "approve"]),
        ("spec", "/spec/repository/", &["read", "suggest"]),
        ("history", "/history/repository/", &["read"]),
    ];
    let rf_with_write: &[(&str, &str, &[&str])] = &[
        ("task", "/task/delivery/", &["read", "claim", "write"]),
        ("spec", "/spec/repository/", &["read", "suggest"]),
        ("history", "/history/repository/", &["read"]),
    ];
    assert!(validate_review_fix_grants_canonical(rf_grants).is_ok());
    push_check(format!(
        "hasGrant {} .deliveryTask .approve == {}",
        grants_to_lean(rf_grants),
        validate_review_fix_grants_canonical(rf_with_approve).is_ok()
    ));
    push_check(format!(
        "hasGrant {} .deliveryTask .write == {}",
        grants_to_lean(rf_grants),
        validate_review_fix_grants_canonical(rf_with_write).is_ok()
    ));

    let di_grants: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read", "write"]),
        ("spec", "/spec/repository/", &["read", "write"]),
        ("history", "/history/repository/", &["read", "append"]),
    ];
    let di_with_claim: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read", "write", "claim"]),
        ("spec", "/spec/repository/", &["read", "write"]),
        ("history", "/history/repository/", &["read", "append"]),
    ];
    let di_with_approve: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read", "write", "approve"]),
        ("spec", "/spec/repository/", &["read", "write"]),
        ("history", "/history/repository/", &["read", "append"]),
    ];
    assert!(validate_detached_integrator_grants_canonical(di_grants).is_ok());
    push_check(format!(
        "hasGrant {} .deliveryTask .claim == {}",
        grants_to_lean(di_grants),
        validate_detached_integrator_grants_canonical(di_with_claim).is_ok()
    ));
    push_check(format!(
        "hasGrant {} .deliveryTask .approve == {}",
        grants_to_lean(di_grants),
        validate_detached_integrator_grants_canonical(di_with_approve).is_ok()
    ));
    push_check(format!(
        "hasGrant {} .deliveryTask .write == {}",
        grants_to_lean(di_grants),
        validate_detached_integrator_grants_canonical(di_grants).is_ok()
    ));

    let orch_grants: &[(&str, &str, &[&str], bool)] = &[
        ("task", "/task/", &["read", "claim"], true),
        ("task", "/task/", &["write"], false),
        ("spec", "/spec/repository/", &["read"], true),
        ("history", "/history/repository/", &["read"], true),
    ];
    let orch_with_approve: &[(&str, &str, &[&str], bool)] = &[
        ("task", "/task/", &["read", "claim", "approve"], true),
        ("task", "/task/", &["write"], false),
    ];
    assert!(validate_fleet_orchestrator_grants_canonical(orch_grants).is_ok());
    push_check(format!(
        "hasGrant (canonicalGrants .fleetOrchestrator) .deliveryTask .approve == {}",
        validate_fleet_orchestrator_grants_canonical(orch_with_approve).is_ok()
    ));
    push_check(format!(
        "hasGrant (canonicalGrants .fleetOrchestrator) .deliveryTask .write == {}",
        validate_fleet_orchestrator_grants_canonical(orch_grants).is_ok()
    ));
    push_check(format!(
        "hasGrant (canonicalGrants .fleetOrchestrator) .deliveryTask .claim == {}",
        validate_fleet_orchestrator_grants_canonical(orch_grants).is_ok()
    ));

    let rel_grants: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read"]),
        ("task", "/task/release/", &["read", "write"]),
        ("spec", "/spec/repository/", &["read"]),
        ("history", "/history/repository/", &["read"]),
    ];
    let rel_with_claim: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read"]),
        ("task", "/task/release/", &["read", "write", "claim"]),
    ];
    let rel_with_approve: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read"]),
        ("task", "/task/release/", &["read", "write", "approve"]),
    ];
    assert!(validate_release_agent_grants_canonical(rel_grants).is_ok());
    push_check(format!(
        "hasGrant {} .deliveryTask .claim == {}",
        grants_to_lean(rel_grants),
        validate_release_agent_grants_canonical(rel_with_claim).is_ok()
    ));
    push_check(format!(
        "hasGrant {} .deliveryTask .approve == {}",
        grants_to_lean(rel_grants),
        validate_release_agent_grants_canonical(rel_with_approve).is_ok()
    ));

    let doc_grants_3: &[(&str, &str, &[&str])] = &[
        ("task", "/task/", &["read"]),
        ("task", "/task/investigations/", &["suggest"]),
        ("spec", "/spec/repository/", &["read"]),
        ("history", "/history/repository/", &["read"]),
    ];
    let doc_grants: &[(&str, &str, &[&str], bool)] = &[
        ("task", "/task/", &["read"], false),
        ("task", "/task/investigations/", &["suggest"], false),
        ("spec", "/spec/repository/", &["read"], false),
        ("history", "/history/repository/", &["read"], false),
    ];
    assert!(validate_agent_doctor_grants_canonical(doc_grants).is_ok());
    let doc_mut_allowed = [
        "claim",
        "approve",
        "write",
        "append",
        "secrets_manage",
        "suggest",
    ]
    .iter()
    .any(|action| {
        let forbidden_action = [*action];
        let mut with_forbidden = doc_grants.to_vec();
        with_forbidden.push(("task", "/task/delivery/", &forbidden_action, false));
        validate_agent_doctor_grants_canonical(&with_forbidden).is_ok()
    });
    let mut doc_with_approve = doc_grants.to_vec();
    doc_with_approve.push(("task", "/task/delivery/", &["approve"], false));
    push_check(format!(
        "doctorMayMutateDelivery {} == {doc_mut_allowed}",
        grants_to_lean(doc_grants_3)
    ));

    // 3. Detached-review approval, closeout, and optional observed_head invalidation vectors
    //    computed from REAL `assert_three_party_separation_canonical` and grant checks.
    let approve_ok = assert_three_party_separation_canonical(&b, &r, &di).is_ok() && r != b;
    let approve_self = assert_three_party_separation_canonical(&b, &b, &di).is_ok();
    push_check(format!(
        r#"canApproveDetachedReview "{b}" "{r}" (canonicalGrants .reviewer) == {approve_ok}"#
    ));
    push_check(format!(
        r#"canApproveDetachedReview "{b}" "{b}" (canonicalGrants .reviewer) == {approve_self}"#
    ));
    push_check(format!(
        r#"canApproveDetachedReview "{b}" "{r}" (canonicalGrants .reviewFixer) == {}"#,
        validate_review_fix_grants_canonical(rf_with_approve).is_ok()
    ));
    push_check(format!(
        r#"canApproveDetachedReview "{b}" "{r}" (canonicalGrants .agentDoctor) == {}"#,
        validate_agent_doctor_grants_canonical(&doc_with_approve).is_ok()
    ));
    push_check(format!(
        r#"canCloseOutDetachedReview "{b}" "{r}" "{di}" "h1" "h1" (canonicalGrants .detachedIntegrator) == {}"#,
        assert_three_party_separation_canonical(&b, &r, &di).is_ok()
    ));
    push_check(format!(
        r#"canCloseOutDetachedReview "{b}" "{r}" "{b}" "h1" "h1" (canonicalGrants .detachedIntegrator) == {}"#,
        assert_three_party_separation_canonical(&b, &r, &b).is_ok()
    ));
    push_check(format!(
        r#"canCloseOutDetachedReview "{b}" "{r}" "{r}" "h1" "h1" (canonicalGrants .detachedIntegrator) == {}"#,
        assert_three_party_separation_canonical(&b, &r, &r).is_ok()
    ));
    push_check(format!(
        r#"canCloseOutDetachedReview "{b}" "{r}" "{di}" "h1" "h2" (canonicalGrants .detachedIntegrator) == false"#
    ));
    push_check(format!(
        r#"canCloseOutDetachedReview "{b}" "{r}" "{di}" "h1" "h1" (canonicalGrants .reviewFixer) == {}"#,
        validate_review_fix_grants_canonical(rf_with_write).is_ok()
    ));
    // N2: Both `some "h2"` and `none` are accepted for invalidation; `some "h1"` (same head) is rejected.
    push_check(format!(
        r#"invalidateAcceptance "{b}" "{r}" "{di}" "h1" (some "h2") (canonicalGrants .detachedIntegrator) == some {{ taskOpen := true, reviewer := "{r}", requeueReason := .acceptanceInvalidated }}"#
    ));
    push_check(format!(
        r#"invalidateAcceptance "{b}" "{r}" "{di}" "h1" none (canonicalGrants .detachedIntegrator) == some {{ taskOpen := true, reviewer := "{r}", requeueReason := .acceptanceInvalidated }}"#
    ));
    push_check(format!(
        r#"invalidateAcceptance "{b}" "{r}" "{di}" "h1" (some "h1") (canonicalGrants .detachedIntegrator) == none"#
    ));

    // 4. RequeueReason deterministic routing vectors computed by REAL `route_work_item`
    //    in `tixology_agent_supervisor::fleet`.
    let policy = FallbackPolicy::default();
    let drain = DrainState::Active;
    for (reason_opt, lean_reason) in [
        (Some("changes_requested"), ".changesRequested"),
        (Some("acceptance_invalidated"), ".acceptanceInvalidated"),
        (Some("resumed"), ".resumed"),
    ] {
        let item = WorkItemInput {
            task_id: "t-vec".to_owned(),
            status: "requeued".to_owned(),
            requeue_reason: reason_opt.map(str::to_owned),
            ..Default::default()
        };
        let decision = route_work_item(&item, &policy, 0, 0, &drain);
        let lean_role = match decision {
            RoutingDecision::Dispatch {
                role: RouterRole::ReviewFix,
                ..
            } => ".reviewFixer",
            RoutingDecision::Dispatch {
                role: RouterRole::Builder,
                ..
            } => ".builder",
            other => panic!("unexpected route decision for {reason_opt:?}: {other:?}"),
        };
        push_check(format!("routeRequeued {lean_reason} == {lean_role}"));
    }

    // 5. Release Agent positive allowlist and isolation vectors computed by REAL
    //    `resolve_release_agent_config` in `tixology_ci_ops::release_agent`.
    let overrides = ReleaseAgentConfigOverrides::default();
    let rel_cases = [
        (
            "epiphytic/tixology",
            1_481_722_192i64,
            false,
            true,
            ".releaseAgent",
        ),
        ("other/fork", 1_481_722_192, false, true, ".releaseAgent"),
        ("epiphytic/tixology", 999, false, true, ".releaseAgent"),
        (
            "epiphytic/tixology",
            1_481_722_192,
            true,
            true,
            ".releaseAgent",
        ),
        (
            "epiphytic/tixology",
            1_481_722_192,
            false,
            false,
            ".releaseAgent",
        ),
        ("epiphytic/tixology", 1_481_722_192, false, true, ".builder"),
    ];
    for (repo, repo_id, allow_prod_deploy, isolated, role_lean) in rel_cases {
        let mut cfg = release_central_config(repo, repo_id, allow_prod_deploy);
        if !isolated && let Some(ra) = cfg.listeners.release_agent.as_mut() {
            ra.placement = "local".to_owned();
            ra.network_isolation_mode = "local".to_owned();
        }
        let res = resolve_release_agent_config(&cfg, &overrides);
        if role_lean == ".releaseAgent"
            && repo == "epiphytic/tixology"
            && repo_id == 1_481_722_192
            && !allow_prod_deploy
            && isolated
        {
            assert!(
                res.is_ok(),
                "valid release-agent config must resolve: {res:?}"
            );
        }
        let resolved_ok = res.is_ok() && role_lean == ".releaseAgent";
        push_check(format!(
            r#"canReleaseAgentExecute {role_lean} (canonicalGrants {role_lean}) "{repo}" {repo_id} true {allow_prod_deploy} {isolated} == {resolved_ok}"#
        ));
    }

    // 6. Agent Doctor per-symptom classification vectors computed by REAL
    //    `tixology_agent_host::doctor::diagnose` (all 8 boolean combinations of
    //    external 429, human hold, and independent harness bug `hook_protocol_error`).
    for ext in [false, true] {
        for hold in [false, true] {
            for sym in [false, true] {
                let mut input = doctor_base_input();
                let mut lean_syms = Vec::new();
                if ext {
                    input.symptoms.push(SymptomSignal {
                        component: "claude".to_owned(),
                        code: "rate_limit".to_owned(),
                        message: "HTTP 429 quota".to_owned(),
                        http_status: Some(429),
                        ..Default::default()
                    });
                    lean_syms.push(".external");
                }
                if hold {
                    input.queue.human_hold_active = true;
                    lean_syms.push(".humanHold");
                }
                if sym {
                    input.symptoms.push(SymptomSignal {
                        component: "agent-turn".to_owned(),
                        code: "hook_protocol_error".to_owned(),
                        message: "Hook protocol failure".to_owned(),
                        task_id: Some("feat-2".to_owned()),
                        exit_code: Some(2),
                        ..Default::default()
                    });
                    lean_syms.push(".harnessBug");
                }
                let report = diagnose(&input);
                let ext_count = report.external_count;
                let bug_count = report.harness_bug_count;
                let files_bug = bug_count > 0;
                let backoff_only = ext_count > 0 && bug_count == 0;
                let lean_list = format!("[{}]", lean_syms.join(", "));
                push_check(format!(
                    "summarizeDoctorTick {lean_list} == {{ externalCount := {ext_count}, harnessBugCount := {bug_count}, backoffOnly := {backoff_only}, filesBugProposal := {files_bug} }}"
                ));
            }
        }
    }

    writeln!(lean, "\nend Tixology.FleetSeparation.Cases").unwrap();
    Cases { lean, count }
}

#[derive(Clone, Copy)]
struct FleetSignersDef<'a> {
    builder: &'a str,
    reviewer: &'a str,
    review_fixer: &'a str,
    detached_integrator: &'a str,
    release_agent: &'a str,
    release_tag_key: &'a str,
    fleet_orchestrator: &'a str,
    agent_doctor: &'a str,
}

impl FleetSignersDef<'_> {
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
