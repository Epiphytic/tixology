use std::path::Path;

use tixology_code_search::{
    Language, QueryOptions, RecordKind, SearchRecord,
    improver::{
        CandidateProposal, ExistingTicketSummary, GeneralizabilityVerdict, ImprovementCategory,
        ImprovementTicketProof, ImproverRunOutcome, analyze_observations, apply_run_outcome,
        evaluate_generalizability, format_improvement_ticket, is_duplicate_ticket,
        run_improver_cycle, validate_proof_gate,
    },
    rank::{ScoreBreakdown, search_records, search_records_detailed},
    telemetry::{
        CodeSearchConfig, ImproverConfig, RuntimeState, SearchTelemetryEvent, TelemetryConfig,
        TelemetryFilters, TelemetryHit, append_telemetry_event, effective_improver_enabled,
        effective_telemetry_enabled, is_refinement, is_sensitive_path, read_telemetry_events,
        reset_convergence, sanitize_path_opt, sanitize_query,
    },
};

fn sample_records() -> Vec<SearchRecord> {
    vec![
        SearchRecord {
            path: "crates/agent-supervisor/src/custody.rs".into(),
            line: 10,
            end_line: 25,
            language: Language::Rust,
            kind: RecordKind::Method,
            name: "acknowledge".into(),
            qualified_name: "Custody::acknowledge".into(),
            signature: "pub fn acknowledge(&mut self, id: &str)".into(),
            doc: "Acknowledge a routed custody item.".into(),
            capabilities: vec!["urn:tixology:repo:custody".into()],
            files: vec![],
        },
        SearchRecord {
            path: "qa/test_custody.py".into(),
            line: 4,
            end_line: 12,
            language: Language::Python,
            kind: RecordKind::Function,
            name: "test_acknowledge".into(),
            qualified_name: "test_acknowledge".into(),
            signature: "def test_acknowledge():".into(),
            doc: "Test custody acknowledge path.".into(),
            capabilities: vec![],
            files: vec![],
        },
    ]
}

#[test]
fn score_breakdown_matches_total_and_default_omits_breakdown() {
    let records = sample_records();
    let mut opts = QueryOptions::new("acknowledge");
    opts.include_breakdown = false;
    let (plain_hits, total_plain) = search_records(&records, &opts);
    assert_eq!(total_plain, 2);
    assert!(plain_hits[0].score_breakdown.is_none());

    opts.include_breakdown = true;
    let detailed = search_records_detailed(&records, &opts);
    assert_eq!(detailed.total_matches, 2);
    assert!(!detailed.used_soft_fallback);
    let top = &detailed.hits[0];
    assert_eq!(top.name, "acknowledge");
    let bd: &ScoreBreakdown = top.score_breakdown.as_ref().expect("score breakdown");
    assert_eq!(bd.total(), top.score);
    assert!(bd.exact_name_bonus > 0);
    assert!(bd.impl_bonus > 0);
    assert!(bd.all_terms_bonus > 0);
    assert_eq!(bd.penalty, 0);

    // Multi-term soft-AND fallback sets used_soft_fallback = true.
    let mut soft_opts = QueryOptions::new("acknowledge nonexistentterm");
    soft_opts.include_breakdown = true;
    let soft = search_records_detailed(&records, &soft_opts);
    assert!(soft.used_soft_fallback);
    assert!(!soft.hits.is_empty());
}

#[test]
fn sanitize_query_redacts_secrets_and_private_paths_without_mutating_symbols() {
    let clean = sanitize_query("Custody::acknowledge");
    assert_eq!(clean.text, "Custody::acknowledge");
    assert!(!clean.redacted);

    let cases = [
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abcDEF123456",
        "token ghp_1234567890abcdefghijklmnopqrstuvwxyz1234",
        "github_pat_11ABCDEFG_0123456789abcdef0123456789",
        "key sk-proj-abcdefghijklmnopqrstuvwxyz123456",
        "aws AKIAIOSFODNN7EXAMPLE",
        "nostr nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "-----BEGIN PRIVATE KEY-----",
        "lease 0123456789abcdef0123456789abcdef0123456789abcdef",
        "password=supersecretvalue",
        "lease_token=my_private_lease",
        "secret: topsecret123",
        "credential=abc123",
        "find /Users/alice/.config/secret.json",
        "read /home/bob/.ssh/id_rsa",
        "cat /etc/passwd",
        "open /private/var/folders/xx/secret",
    ];
    for raw in cases {
        let out = sanitize_query(raw);
        assert!(out.redacted, "expected redaction for: {raw}");
        assert!(
            out.text.contains("[REDACTED"),
            "expected [REDACTED marker for: {raw}, got: {}",
            out.text
        );
    }

    assert!(is_sensitive_path("/Users/alice/work/foo.rs"));
    assert!(is_sensitive_path("/home/bob/app/main.rs"));
    assert!(is_sensitive_path("/etc/hosts"));
    assert!(is_sensitive_path("/private/tmp/secret"));
    assert!(is_sensitive_path(".env"));
    assert!(is_sensitive_path("config/.env.local"));
    assert!(is_sensitive_path("keys/server.pem"));
    assert!(is_sensitive_path("certs/dev.key"));
    assert!(is_sensitive_path("slot/identity.json"));
    assert!(is_sensitive_path("loop/binding.json"));
    assert!(!is_sensitive_path("crates/code-search/src/rank.rs"));
    assert!(!is_sensitive_path("docs/ontology/specification.ttl"));

    assert_eq!(sanitize_path_opt(Some("slot/identity.json")), None);
    assert_eq!(
        sanitize_path_opt(Some("crates/code-search/src")),
        Some("crates/code-search/src".into())
    );
}

fn make_event(
    ts: u64,
    query: &str,
    total_matches: usize,
    refinement: bool,
) -> SearchTelemetryEvent {
    let sanitized = sanitize_query(query);
    SearchTelemetryEvent {
        schema_version: 1,
        timestamp_unix: ts,
        source: "code_search".into(),
        query: sanitized.text,
        query_redacted: sanitized.redacted,
        mode: "live".into(),
        filters: TelemetryFilters {
            lang: None,
            path: None,
            kind: Some("all".into()),
            limit: 5,
            excerpt: false,
            completion: None,
        },
        elapsed_ms: 12,
        indexed_files: 100,
        total_matches,
        returned_hits: if total_matches == 0 { 0 } else { 1 },
        output_bytes: 120,
        estimated_tokens: 30,
        zero_hit: total_matches == 0,
        used_soft_fallback: false,
        refinement_of_previous: refinement,
        top_hits: if total_matches == 0 {
            vec![]
        } else {
            vec![TelemetryHit {
                path: Some("crates/code-search/src/rank.rs".into()),
                line: Some(10),
                kind: "function".into(),
                language: Some("rust".into()),
                score: 200,
                breakdown: None,
            }]
        },
    }
}

#[test]
fn telemetry_log_enforces_event_and_byte_bounds_and_detects_refinement() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("telemetry.jsonl");
    let cfg = TelemetryConfig {
        enabled: true,
        max_events: 3,
        max_bytes: 4096,
        top_k_logged: 5,
        refinement_window_secs: 120,
    };

    for i in 0..5u64 {
        let ev = make_event(1000 + i * 10, &format!("query_{i}"), 1, false);
        append_telemetry_event(&log_path, &ev, &cfg).expect("append");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let events = read_telemetry_events(&log_path, 10).expect("read");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].query, "query_2");
    assert_eq!(events[2].query, "query_4");

    // Byte cap trims oldest events further.
    let tight_cfg = TelemetryConfig {
        max_events: 100,
        max_bytes: 700,
        ..cfg.clone()
    };
    let ev_big = make_event(2000, "a_longer_query_symbol_name_here", 1, false);
    append_telemetry_event(&log_path, &ev_big, &tight_cfg).expect("append tight");
    let raw_len = std::fs::metadata(&log_path).unwrap().len() as usize;
    assert!(raw_len <= tight_cfg.max_bytes, "size={raw_len}");

    // Refinement detection: after zero-hit within window -> true; overlapping tokens -> true; far apart -> false.
    let zero = make_event(1000, "foobar baz", 0, false);
    assert!(is_refinement(&zero, "other query", 1030, 120));
    let hit = make_event(1000, "custody acknowledge", 2, false);
    assert!(is_refinement(
        &hit,
        "custody acknowledge handler",
        1050,
        120
    ));
    assert!(!is_refinement(&hit, "completely unrelated", 1050, 120));
    assert!(!is_refinement(&zero, "foobar", 1500, 120));
}

fn valid_generalizable_candidate() -> CandidateProposal {
    CandidateProposal {
        category: ImprovementCategory::Ranking,
        signal_key: "high_soft_fallback_rate".into(),
        title: "Improve multi-term symbol ranking to reduce soft-AND fallbacks".into(),
        summary: "Telemetry shows frequent soft-AND fallbacks across distinct identifier queries."
            .into(),
        distinct_queries: 5,
        evidence_count: 8,
        held_out_delta: Some(0.02),
        overfit_flags: vec![],
        primary_evidence: vec![
            "telemetry:8 soft-AND fallback events across 5 distinct queries".into(),
            "benchmark:docs/benchmarks/code-search.json".into(),
        ],
    }
}

#[test]
fn anti_overfitting_gate_rejects_overfit_and_accepts_generalizable() {
    let ok = evaluate_generalizability(&valid_generalizable_candidate());
    assert_eq!(ok, GeneralizabilityVerdict::Generalizable);

    let single_query = CandidateProposal {
        distinct_queries: 1,
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&single_query),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    let hack = CandidateProposal {
        title: "Add special-case query override for tixology role_standby".into(),
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&hack),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    let memorized = CandidateProposal {
        summary: "Dataset-specific hack with query memorization for this repo.".into(),
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&memorized),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    let regressed = CandidateProposal {
        held_out_delta: Some(-0.01),
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&regressed),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    let flagged = CandidateProposal {
        overfit_flags: vec!["single_query_hardcode".into()],
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&flagged),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));
}

#[test]
fn ticket_template_and_proof_gate_enforce_measurable_proof_and_published_benchmark_update() {
    let candidate = valid_generalizable_candidate();
    let draft = format_improvement_ticket(&candidate, "ded5c313499803db37b0d257e88719197be98862");
    assert!(draft.description.contains(&format!(
        "[code-search-improver:{}:{}]",
        candidate.category.as_str(),
        candidate.signal_key
    )));
    assert!(draft.description.contains("docs/benchmarks/code-search.md"));
    assert!(
        draft
            .description
            .contains("docs/benchmarks/code-search.json")
    );
    assert!(
        draft
            .description
            .contains("qa/code_search_comparative_benchmark.py")
    );
    assert!(validate_proof_gate(&draft.proof).is_ok());

    let missing_after = ImprovementTicketProof {
        before_after_required: false,
        ..draft.proof.clone()
    };
    assert!(validate_proof_gate(&missing_after).is_err());

    let missing_held_out = ImprovementTicketProof {
        held_out_non_regression_required: false,
        ..draft.proof.clone()
    };
    assert!(validate_proof_gate(&missing_held_out).is_err());

    let missing_bench_update = ImprovementTicketProof {
        updates_published_benchmark: false,
        ..draft.proof.clone()
    };
    assert!(validate_proof_gate(&missing_bench_update).is_err());

    let missing_history = ImprovementTicketProof {
        preserves_progression_history: false,
        ..draft.proof.clone()
    };
    assert!(validate_proof_gate(&missing_history).is_err());

    // Duplicate detection by fingerprint and title Jaccard similarity.
    let existing = vec![ExistingTicketSummary {
        id: "tix-1".into(),
        title: "Improve multi-term symbol ranking to reduce soft-AND fallbacks".into(),
        description: Some("[code-search-improver:ranking:high_soft_fallback_rate] details".into()),
    }];
    assert!(is_duplicate_ticket(&draft, &existing));

    let same_title_only = vec![ExistingTicketSummary {
        id: "tix-2".into(),
        title: "Improve multi-term symbol ranking to reduce soft-AND fallbacks".into(),
        description: None,
    }];
    assert!(is_duplicate_ticket(&draft, &same_title_only));

    let unrelated = vec![ExistingTicketSummary {
        id: "tix-3".into(),
        title: "Fix unrelated TLS handshake timeout in daemon".into(),
        description: None,
    }];
    assert!(!is_duplicate_ticket(&draft, &unrelated));
}

#[test]
fn convergence_counter_resets_on_improvement_and_dual_shuts_off_at_threshold() {
    let cfg = CodeSearchConfig {
        version: 1,
        telemetry: TelemetryConfig {
            enabled: true,
            max_events: 500,
            max_bytes: 1_048_576,
            top_k_logged: 5,
            refinement_window_secs: 120,
        },
        improver: ImproverConfig {
            enabled: true,
            interval_seconds: 3600,
            no_improvement_threshold: 6,
            benchmark_json_path: "docs/benchmarks/code-search.json".into(),
            benchmark_md_path: "docs/benchmarks/code-search.md".into(),
            min_telemetry_events: 10,
            max_tickets_per_run: 2,
        },
    };
    let mut state = RuntimeState::default();
    assert!(effective_telemetry_enabled(&cfg, &state, None));
    assert!(effective_improver_enabled(&cfg, &state, None));

    // 4 no-improvement runs -> counter = 4, still active.
    for i in 0..4u64 {
        let tr = apply_run_outcome(
            &mut state,
            &cfg.improver,
            ImproverRunOutcome::NoImprovement,
            1000 + i,
            "no generalizable gain",
        );
        assert!(!tr.triggered_shutoff);
        assert_eq!(state.convergence.consecutive_no_improvement, (i + 1) as u32);
    }
    assert!(!state.convergence.converged);

    // Verified improvement resets counter to 0.
    let reset = apply_run_outcome(
        &mut state,
        &cfg.improver,
        ImproverRunOutcome::VerifiedImprovement,
        1010,
        "held-out MRR improved",
    );
    assert!(!reset.triggered_shutoff);
    assert_eq!(state.convergence.consecutive_no_improvement, 0);
    assert!(!state.convergence.converged);

    // 6 consecutive no-improvement runs -> automatic DUAL shutoff!
    for i in 0..5u64 {
        let tr = apply_run_outcome(
            &mut state,
            &cfg.improver,
            ImproverRunOutcome::NoImprovement,
            2000 + i,
            "no improvement",
        );
        assert!(!tr.triggered_shutoff);
    }
    let tr6 = apply_run_outcome(
        &mut state,
        &cfg.improver,
        ImproverRunOutcome::NoImprovement,
        2006,
        "threshold reached",
    );
    assert!(tr6.triggered_shutoff);
    assert!(state.convergence.converged);
    assert_eq!(state.convergence.consecutive_no_improvement, 6);
    assert_eq!(state.convergence.auto_disabled_at_unix, Some(2006));
    assert_eq!(state.telemetry_enabled_override, Some(false));
    assert_eq!(state.improver_enabled_override, Some(false));

    // Even env vars MUST NOT bypass active convergence shutoff!
    assert!(!effective_telemetry_enabled(&cfg, &state, Some(true)));
    assert!(!effective_improver_enabled(&cfg, &state, Some(true)));

    // Audit trail recorded.
    assert!(!state.convergence.audit.is_empty());

    // Explicit reset clears convergence and restores configured defaults.
    reset_convergence(&mut state, 2100, "manual restart after new corpus");
    assert!(!state.convergence.converged);
    assert_eq!(state.convergence.consecutive_no_improvement, 0);
    assert!(effective_telemetry_enabled(&cfg, &state, None));
    assert!(effective_improver_enabled(&cfg, &state, None));

    // Custom threshold (e.g., 3) also works.
    let mut custom_cfg = cfg.clone();
    custom_cfg.improver.no_improvement_threshold = 3;
    for i in 0..3u64 {
        apply_run_outcome(
            &mut state,
            &custom_cfg.improver,
            ImproverRunOutcome::RejectedOverfit,
            3000 + i,
            "overfit rejected",
        );
    }
    assert!(state.convergence.converged);
    assert_eq!(state.convergence.consecutive_no_improvement, 3);
}

#[test]
fn run_improver_cycle_analyzes_events_and_stops_when_converged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_path = tmp.path().join("state.json");
    let telemetry_path = tmp.path().join("telemetry.jsonl");
    let cfg = CodeSearchConfig {
        version: 1,
        telemetry: TelemetryConfig {
            enabled: true,
            max_events: 500,
            max_bytes: 1_048_576,
            top_k_logged: 5,
            refinement_window_secs: 120,
        },
        improver: ImproverConfig {
            enabled: true,
            interval_seconds: 3600,
            no_improvement_threshold: 2,
            benchmark_json_path: "docs/benchmarks/code-search.json".into(),
            benchmark_md_path: "docs/benchmarks/code-search.md".into(),
            min_telemetry_events: 4,
            max_tickets_per_run: 2,
        },
    };

    // Emit 4 zero-hit events across 4 distinct queries -> triggers generalizable tokenization/ranking candidate.
    for i in 0..4u64 {
        let ev = make_event(1000 + i * 5, &format!("distinct_symbol_{i}"), 0, i > 0);
        append_telemetry_event(&telemetry_path, &ev, &cfg.telemetry).expect("append");
    }
    let events = read_telemetry_events(&telemetry_path, 50).expect("read");
    let candidates = analyze_observations(&events, 4);
    assert!(!candidates.is_empty());

    // Run cycle with dry_run=true and no_file=true twice with no verified improvement -> dual shutoff at threshold=2.
    let report1 = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        None,
        Path::new("."),
        "ded5c313499803db37b0d257e88719197be98862",
        false,
        true,
        None,
        None,
    )
    .expect("cycle 1");
    assert_eq!(report1.status, "ran");
    assert_eq!(report1.consecutive_no_improvement, 1);

    let report2 = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        None,
        Path::new("."),
        "ded5c313499803db37b0d257e88719197be98862",
        false,
        true,
        None,
        None,
    )
    .expect("cycle 2");
    assert_eq!(report2.status, "converged_shutoff");
    assert!(report2.converged);

    let report3 = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        None,
        Path::new("."),
        "ded5c313499803db37b0d257e88719197be98862",
        false,
        true,
        None,
        None,
    )
    .expect("cycle 3");
    assert_eq!(report3.status, "converged_disabled");
    assert!(report3.filed_tickets.is_empty());
}
