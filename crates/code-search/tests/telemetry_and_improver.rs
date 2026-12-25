use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;

use tixology_code_search::{
    Language, QueryOptions, RecordKind, SearchRecord,
    improver::{
        BenchmarkSnapshot, CandidateProposal, ExistingTicketSummary, GeneralizabilityVerdict,
        ImprovementCategory, ImprovementTicketProof, ImproverRunOutcome, SplitMetrics,
        TicketClient, TicketDraft, TixCliClient, analyze_observations, apply_run_outcome,
        evaluate_benchmark_improvement, evaluate_generalizability,
        evaluate_generalizability_with_queries, format_improvement_ticket, is_duplicate_ticket,
        parse_list_page, run_improver_cycle, ticket_idempotency_key, validate_proof_gate,
        validate_ticket_requirements,
    },
    rank::{ScoreBreakdown, search_records, search_records_detailed},
    telemetry::{
        CodeSearchConfig, ImproverConfig, RuntimeState, SearchTelemetryEvent, StateLoad,
        TelemetryConfig, TelemetryFilters, TelemetryHit, append_telemetry_event,
        effective_improver_enabled, effective_telemetry_enabled, is_refinement, is_sensitive_path,
        load_state_checked, read_telemetry_events, reset_convergence, reset_convergence_file,
        sanitize_filters, sanitize_path_opt, sanitize_query, save_state,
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
            out.text == "<redacted>" || out.text.contains("[REDACTED"),
            "expected <redacted> or [REDACTED marker for: {raw}, got: {}",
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

#[test]
fn sanitize_query_and_path_block_all_b1_secret_and_private_path_vectors() {
    let secret_cases: &[(&str, &str)] = &[
        ("https://alice:hunter2pass@github.com/x", "hunter2pass"),
        ("postgres://admin:pw@host", ":pw@"),
        (
            "https://example.com/api?access_token=abc123secret",
            "abc123secret",
        ),
        ("AWS_SECRET_ACCESS_KEY=xyzSecret999", "xyzSecret999"),
        ("GITHUB_TOKEN=xyzToken999", "xyzToken999"),
        ("client_secret=xyzClient999", "xyzClient999"),
        ("db_password=xyzDbPw999", "xyzDbPw999"),
        ("token:valueSecret999", "valueSecret999"),
        ("password = superSecretVal", "superSecretVal"),
        ("--password flagSecretVal", "flagSecretVal"),
        ("x-api-key: headerSecretVal", "headerSecretVal"),
        ("\"password\":\"jsonSecretVal\"", "jsonSecretVal"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization:Bearer compactTok123", "compactTok123"),
        ("\"Bearer quotedTok123\"", "quotedTok123"),
        ("ghr_1234567890abcdef123456", "ghr_1234567890abcdef123456"),
        ("glpat-1234567890abcdef", "glpat-1234567890abcdef"),
        ("npm_1234567890abcdef", "npm_1234567890abcdef"),
        ("AIzaSyTest1234567890", "AIzaSyTest1234567890"),
        ("rk_live_1234567890", "rk_live_1234567890"),
        ("xoxa-1234567890", "xoxa-1234567890"),
        (
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ("\"/Users/alice/secret\"", "/Users/alice/secret"),
        ("path=/Users/alice/x", "/Users/alice/x"),
        ("file:///Users/alice/x", "/Users/alice/x"),
        ("C:\\Users\\alice\\secret.txt", "alice\\secret"),
        // Claude v2 B1 table rows:
        ("{\"password\":\"x\"}", "\"x\""),
        ("{\"user\":\"bob\",\"password\":\"x\"}", "\"x\""),
        ("host=db;password=x", "password=x"),
        ("user=bob&password=x", "password=x"),
        (
            "foo(ghp_abcdefghijklmnopqrstuvwxyz0123456789)",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "x=1,ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "https://h/ghp_abcdefghijklmnopqrstuvwxyz0123456789/x",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "conn(ghp_abcdefghijklmnopqrstuvwxyz0123456789)",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        ("password=\"correct horse battery\"", "horse battery"),
        ("Authorization=Bearer x", "Bearer x"),
        ("Authorization = Bearer x", "Bearer x"),
        ("Authorization: token x", "token x"),
        ("password= x", "= x"),
        ("password =x", "=x"),
        ("password => x", "=> x"),
        ("accessToken=secret", "=secret"),
        ("clientSecret:secret", ":secret"),
        ("dbPassword=secret", "=secret"),
        ("PGPASSWORD=secret", "=secret"),
        ("DB_PASS=secret", "=secret"),
        ("pwd=secret", "=secret"),
        ("https://h/#access_token=x", "access_token=x"),
        ("https://h/?access_token=x", "access_token=x"),
        // Claude v3 B1 fail-closed whole-query vectors:
        ("let password: &str = \"hunter2pass\"", "hunter2pass"),
        ("const API_KEY: &str = \"superApiKey99\"", "superApiKey99"),
        ("let token: String = \"tokVal99\"", "tokVal99"),
        ("{\\\"password\\\":\\\"hunter2pass\\\"}", "hunter2pass"),
        ("os.environ[\"PASSWORD\"] = \"envPass99\"", "envPass99"),
        ("passphrase=mySecretPhrase", "mySecretPhrase"),
        ("password: String = \"typedPw99\"", "typedPw99"),
        ("password == \"cmpPw99\"", "cmpPw99"),
        ("password = b\"bytePw99\"", "bytePw99"),
        ("password = String::from(\"fromPw99\")", "fromPw99"),
        ("{\"password\":[\"arrPw99\"]}", "arrPw99"),
        ("{\"password\":{\"value\":\"objPw99\"}}", "objPw99"),
        ("Authorization: ApiKey akVal99", "akVal99"),
        ("password=abc,hunter2pass", "hunter2pass"),
        ("password=[REDACTED_SECRET],hunter2pass", "hunter2pass"),
        // Claude v4 B1 vectors:
        ("{\"env\":\"A=1\\npassword=hunter2pass\"}", "hunter2pass"),
        ("\\tpassword=hunter2pass", "hunter2pass"),
        ("password != \"hunter2pass\"", "hunter2pass"),
        ("password !== \"hunter2pass\"", "hunter2pass"),
        ("password += \"hunter2pass\"", "hunter2pass"),
        ("password ||= \"hunter2pass\"", "hunter2pass"),
        ("password ?? \"hunter2pass\"", "hunter2pass"),
        ("password?: string = \"hunter2pass\"", "hunter2pass"),
        ("password!: string = \"hunter2pass\"", "hunter2pass"),
        ("[\"--password\",\"hunter2pass\"]", "hunter2pass"),
        ("[\"--password\", \"hunter2pass\"]", "hunter2pass"),
        ("Bearer \"hunter2pass\"", "hunter2pass"),
        ("Bearer abc,hunter2pass", "hunter2pass"),
        ("DB_PASSWORD_PROD=hunter2pass", "hunter2pass"),
        ("SECRET_KEY_BASE=hunter2pass", "hunter2pass"),
        ("PASSWORD2=hunter2pass", "hunter2pass"),
        ("API_KEY_V2=hunter2pass", "hunter2pass"),
        ("passwords=hunter2pass", "hunter2pass"),
        ("dbpassword=hunter2pass", "hunter2pass"),
        ("authtoken=hunter2pass", "hunter2pass"),
        ("secretkey=hunter2pass", "hunter2pass"),
        ("password＝hunter2pass", "hunter2pass"),
        ("password：hunter2pass", "hunter2pass"),
        ("password=[REDACTED_SECRET]&hunter2pass", "hunter2pass"),
        ("password=[REDACTED_SECRET];hunter2pass", "hunter2pass"),
        // Claude v5 regressions & escaped-separator token/path vectors:
        ("\\token=hunter2pass", "hunter2pass"),
        ("C:\\cfg\\token=hunter2pass", "hunter2pass"),
        ("\\\\token=hunter2pass", "hunter2pass"),
        ("x-bearer hunter2pass", "hunter2pass"),
        ("auth.bearer hunter2pass", "hunter2pass"),
        (
            "{\"log\":\"A=1\\nghp_abcdefghijklmnopqrstuvwxyz0123456789\"}",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "{\"log\":\"x\\nAKIAIOSFODNN7EXAMPLE\"}",
            "AKIAIOSFODNN7EXAMPLE",
        ),
        (
            "{\"log\":\"x\\neyJhbGciOi.eyJzdWIiOi.SflKxwRJSM\"}",
            "eyJhbGciOi.eyJzdWIiOi.SflKxwRJSM",
        ),
        ("{\"p\":\"x\\n/etc/secretfile\"}", "/etc/secretfile"),
        // Claude v6 escape + --flag regression vectors:
        ("run\\n--password hunter2pass", "hunter2pass"),
        ("cmd \\\\n--token hunter2pass", "hunter2pass"),
        ("x\\t--api-key hunter2pass", "hunter2pass"),
        ("x\\r--secret hunter2pass", "hunter2pass"),
        ("x\\n--client-secret,hunter2pass", "hunter2pass"),
    ];
    for (raw, forbidden) in secret_cases {
        let out = sanitize_query(raw);
        assert!(
            out.redacted,
            "expected redacted=true for: {raw} (got {:?})",
            out.text
        );
        assert!(
            !out.text.contains(forbidden),
            "secret/path leaked for {raw}: got {:?} containing {forbidden:?}",
            out.text
        );
    }

    // Advisory #8: ordinary non-secret code identifiers and bare type annotations stay unredacted.
    for safe_code in [
        "sort_key: usize",
        "primary_key = id",
        "fn token: String",
        "token: Option<String>",
        "foreign_key: u64",
        "cache_key: &str",
        "map_key = k",
        "hash_key: i32",
        "Custody::acknowledge",
        "a café x",
        "user’s token",
        "hello→world",
        "token_count = 5",
        "password_hash = abc",
    ] {
        let out = sanitize_query(safe_code);
        assert!(
            !out.redacted,
            "expected redacted=false for ordinary code {safe_code:?}, got {:?} (redacted={})",
            out.text, out.redacted
        );
        assert_eq!(out.text, safe_code);
    }

    // Unterminated quoted secret fails closed to "<redacted>".
    let unterminated = sanitize_query("password=\"unterminated secret café");
    assert!(unterminated.redacted);
    assert_eq!(unterminated.text, "<redacted>");

    // Oversized input (>4096 bytes) fails closed immediately without quadratic work.
    let huge = "a-".repeat(20_000);
    let huge_out = sanitize_query(&huge);
    assert!(huge_out.redacted);
    assert_eq!(huge_out.text, "<redacted>");

    // Multibyte UTF-8 surrounding secret and clean text never panics.
    let utf8_secret = sanitize_query("café {\"password\":\"héllo\"} naïve");
    assert!(utf8_secret.redacted);
    assert!(!utf8_secret.text.contains("héllo"));
    let utf8_clean = sanitize_query("café naïve 日本語");
    assert!(!utf8_clean.redacted);
    assert_eq!(utf8_clean.text, "café naïve 日本語");

    // Advisory #7: lang and path filters are scrubbed and set redacted=true when triggered.
    let (safe_lang_f, lang_redacted) = sanitize_filters(TelemetryFilters {
        lang: Some("ghp_abcdefghijklmnopqrstuvwxyz0123456789".into()),
        path: Some("crates/code-search/src".into()),
        ..Default::default()
    });
    assert!(lang_redacted);
    assert!(
        !safe_lang_f
            .lang
            .as_deref()
            .unwrap_or_default()
            .contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    );
    assert_eq!(safe_lang_f.path.as_deref(), Some("crates/code-search/src"));

    let (safe_path_secret_f, path_secret_redacted) = sanitize_filters(TelemetryFilters {
        lang: Some("rust".into()),
        path: Some("conn(ghp_abcdefghijklmnopqrstuvwxyz0123456789)".into()),
        ..Default::default()
    });
    assert!(path_secret_redacted);
    assert_eq!(safe_path_secret_f.path, None);
    assert_eq!(safe_path_secret_f.lang.as_deref(), Some("rust"));

    let (safe_priv_path_f, priv_path_redacted) = sanitize_filters(TelemetryFilters {
        lang: Some("rust".into()),
        path: Some("/Users/alice/secret.rs".into()),
        ..Default::default()
    });
    assert!(priv_path_redacted);
    assert_eq!(safe_priv_path_f.path, None);

    let (clean_f, clean_redacted) = sanitize_filters(TelemetryFilters {
        lang: Some("rust".into()),
        path: Some("crates/code-search/src".into()),
        ..Default::default()
    });
    assert!(!clean_redacted);
    assert_eq!(clean_f.lang.as_deref(), Some("rust"));
    assert_eq!(clean_f.path.as_deref(), Some("crates/code-search/src"));

    for sensitive in [
        ".ssh/config",
        ".aws/credentials",
        ".gnupg/pubring.kbx",
        "id_ecdsa",
        "id_dsa",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "credentials.ini",
        "auth.json",
        "C:\\Users\\alice\\doc.rs",
        "file:///Users/alice/x",
    ] {
        assert!(
            is_sensitive_path(sensitive),
            "expected sensitive path: {sensitive}"
        );
        assert_eq!(sanitize_path_opt(Some(sensitive)), None);
    }
}

#[test]
fn telemetry_parallel_appends_and_symlink_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = Arc::new(tmp.path().join("telemetry.jsonl"));
    let cfg = Arc::new(TelemetryConfig {
        enabled: true,
        max_events: 100,
        max_bytes: 1_048_576,
        top_k_logged: 5,
        refinement_window_secs: 120,
    });

    let mut handles = Vec::new();
    for i in 0..40u64 {
        let lp = Arc::clone(&log_path);
        let c = Arc::clone(&cfg);
        handles.push(thread::spawn(move || {
            let ev = make_event(1000 + i, &format!("parallel_sym_{i}"), 1, false);
            append_telemetry_event(&lp, &ev, &c).expect("append");
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let events = read_telemetry_events(&log_path, 100).expect("read");
    assert_eq!(
        events.len(),
        40,
        "expected all 40 parallel telemetry events"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, "original").expect("write victim");
        let link = tmp.path().join("link.jsonl");
        symlink(&victim, &link).expect("symlink");
        let ev = make_event(2000, "symlink_probe", 1, false);
        assert!(
            append_telemetry_event(&link, &ev, &cfg).is_err(),
            "expected symlink target write to be refused"
        );
        assert_eq!(
            std::fs::read_to_string(&victim).expect("read victim"),
            "original"
        );
    }
}

#[test]
fn env_disable_kill_switch_overrides_runtime_enable_override() {
    let cfg = CodeSearchConfig::default();
    let state = RuntimeState {
        telemetry_enabled_override: Some(true),
        improver_enabled_override: Some(true),
        ..Default::default()
    };

    // Without env override, explicit enable wins.
    assert!(effective_telemetry_enabled(&cfg, &state, None));
    assert!(effective_improver_enabled(&cfg, &state, None));

    // Explicit env=false acts as immediate kill switch even when runtime override is true.
    assert!(!effective_telemetry_enabled(&cfg, &state, Some(false)));
    assert!(!effective_improver_enabled(&cfg, &state, Some(false)));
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

    let path_and_symbol = CandidateProposal {
        title: "Boost crates/cli/src/code_graph/search.rs when query is stat_source".into(),
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&path_and_symbol),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    let repo_name = CandidateProposal {
        summary: "Adjust heuristic specifically for epiphytic code layouts.".into(),
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&repo_name),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    // Unproven held-out delta must NOT pass as Generalizable.
    let unproven = CandidateProposal {
        held_out_delta: None,
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability(&unproven),
        GeneralizabilityVerdict::UnprovenHeldOut(_)
    ));

    // Raw observed query strings mentioned in candidate summary/title are rejected.
    let raw_query_ref = CandidateProposal {
        summary: "Improve ranking when searching for custody acknowledge flow.".into(),
        ..valid_generalizable_candidate()
    };
    assert!(matches!(
        evaluate_generalizability_with_queries(&raw_query_ref, &["custody acknowledge".into()]),
        GeneralizabilityVerdict::RejectedOverfit(_)
    ));

    // Advisory #3: trailing punctuation on file extensions must still be rejected as overfit.
    for title in [
        "Weight search.rs: improve exact hit ranking",
        "Weight search.rs.",
        "Adjust rank.py, for better recall",
        "Check schema.ttl?",
        "Fix parser.rs!",
    ] {
        let c = CandidateProposal {
            title: title.into(),
            ..valid_generalizable_candidate()
        };
        assert!(
            matches!(
                evaluate_generalizability(&c),
                GeneralizabilityVerdict::RejectedOverfit(_)
            ),
            "expected RejectedOverfit for title: {title}"
        );
    }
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
    assert!(validate_ticket_requirements(&draft.requirements).is_ok());
    assert!(draft.proof.is_none());

    let concrete_proof = ImprovementTicketProof {
        metric: "recall_at_5".into(),
        baseline: "0.820".into(),
        candidate: "0.880".into(),
        held_out_non_regression: true,
        held_out_summary: "held-out recall_at_5 0.900 -> 0.900 (delta 0.000)".into(),
        updates_published_benchmark: true,
        preserves_progression_history: true,
        benchmark_command: "python3 -B qa/code_search_comparative_benchmark.py --update-published"
            .into(),
    };
    assert!(validate_proof_gate(&concrete_proof).is_ok());

    let empty_baseline = ImprovementTicketProof {
        baseline: "".into(),
        ..concrete_proof.clone()
    };
    assert!(validate_proof_gate(&empty_baseline).is_err());

    let placeholder_candidate = ImprovementTicketProof {
        candidate: "TBD".into(),
        ..concrete_proof.clone()
    };
    assert!(validate_proof_gate(&placeholder_candidate).is_err());

    let unchanged_metric = ImprovementTicketProof {
        candidate: "0.820".into(),
        ..concrete_proof.clone()
    };
    assert!(validate_proof_gate(&unchanged_metric).is_err());

    let missing_held_out = ImprovementTicketProof {
        held_out_non_regression: false,
        ..concrete_proof.clone()
    };
    assert!(validate_proof_gate(&missing_held_out).is_err());

    let missing_bench_update = ImprovementTicketProof {
        updates_published_benchmark: false,
        ..concrete_proof.clone()
    };
    assert!(validate_proof_gate(&missing_bench_update).is_err());

    let missing_history = ImprovementTicketProof {
        preserves_progression_history: false,
        ..concrete_proof.clone()
    };
    assert!(validate_proof_gate(&missing_history).is_err());

    // Idempotency key changes when description changes (prevents HTTP 409 on updated drafts).
    let k1 = ticket_idempotency_key(candidate.category, &candidate.signal_key, "desc v1");
    let k2 = ticket_idempotency_key(candidate.category, &candidate.signal_key, "desc v2");
    assert_ne!(k1, k2);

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
        ..Default::default()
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
        ..Default::default()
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

fn base_snapshot(commit: &str) -> BenchmarkSnapshot {
    BenchmarkSnapshot {
        commit_sha: commit.into(),
        workload_hash: Some("workload-v1".into()),
        dev: SplitMetrics {
            exact_at_1: 0.70,
            exact_at_5: 0.90,
            recall_at_5: 0.90,
            mrr: 0.80,
            ndcg_at_5: 0.82,
            true_negative_rate: 1.0,
            mean_tokens: 100.0,
        },
        held_out: SplitMetrics {
            exact_at_1: 0.80,
            exact_at_5: 1.0,
            recall_at_5: 1.0,
            mrr: 1.0,
            ndcg_at_5: 1.0,
            true_negative_rate: 1.0,
            mean_tokens: 100.0,
        },
    }
}

#[test]
fn per_metric_benchmark_gate_rejects_held_out_regression_and_accepts_token_efficiency() {
    let prev = base_snapshot("1111111");

    // (a) Dev rises strongly, but held-out recall & MRR drop 1.0 -> 0.9 => REJECTED.
    let mut regressed = base_snapshot("2222222");
    regressed.dev.recall_at_5 = 0.98;
    regressed.dev.mrr = 0.95;
    regressed.held_out.recall_at_5 = 0.90;
    regressed.held_out.mrr = 0.90;
    assert!(
        evaluate_benchmark_improvement(&prev, &regressed).is_err(),
        "expected held-out regression to be rejected"
    );

    // (b) Zero dev/held-out accuracy/relevance regression + mean tokens -6% => ACCEPTED.
    let mut token_improved = base_snapshot("3333333");
    token_improved.dev.mean_tokens = 94.0;
    assert!(
        evaluate_benchmark_improvement(&prev, &token_improved).is_ok(),
        "expected >=5% token efficiency gain with zero regression to be accepted"
    );

    // (c) Held-out mean tokens rise >2% with no accuracy/relevance gain => REJECTED.
    let mut token_bloated = base_snapshot("4444444");
    token_bloated.dev.mean_tokens = 90.0;
    token_bloated.held_out.mean_tokens = 105.0;
    assert!(
        evaluate_benchmark_improvement(&prev, &token_bloated).is_err(),
        "expected held-out token bloat >2% without accuracy/relevance gain to be rejected"
    );
}

#[test]
fn corrupt_state_fails_closed_and_unknown_fields_round_trip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_path = tmp.path().join("state.json");
    std::fs::write(&state_path, "{truncated json").expect("write corrupt");

    assert!(matches!(
        load_state_checked(&state_path),
        StateLoad::Corrupt(_)
    ));

    let state = RuntimeState::default();
    assert!(
        save_state(&state_path, &state).is_err(),
        "save_state must refuse to overwrite corrupt file"
    );

    let mut cfg = CodeSearchConfig::default();
    cfg.telemetry.enabled = true;
    cfg.improver.enabled = true;
    let tp = tmp.path().join("telemetry.jsonl");
    assert!(
        run_improver_cycle(
            &cfg,
            &state_path,
            &tp,
            None,
            tmp.path(),
            "abc",
            false,
            true,
            None,
            None
        )
        .is_err(),
        "run_improver_cycle must refuse to overwrite corrupt state file"
    );

    // Explicit reset replaces corrupt file.
    let reset = reset_convergence_file(&state_path, 1234, "recover corrupt state").expect("reset");
    assert!(!reset.convergence.converged);
    assert!(matches!(
        load_state_checked(&state_path),
        StateLoad::Loaded(_)
    ));

    // Unknown fields round-trip on CodeSearchConfig, RuntimeState, and ConvergenceState.
    let raw_cfg = r#"{"version":1,"future_cfg_key":"keep_me"}"#;
    let parsed_cfg: CodeSearchConfig = serde_json::from_str(raw_cfg).expect("parse cfg");
    let re_cfg = serde_json::to_string(&parsed_cfg).expect("serialize cfg");
    assert!(re_cfg.contains("future_cfg_key"));

    let raw_state = r#"{"future_state_key":42,"convergence":{"consecutive_no_improvement":0,"total_runs":0,"total_improvements":0,"converged":false,"future_conv_key":"ok"}}"#;
    let parsed_state: RuntimeState = serde_json::from_str(raw_state).expect("parse state");
    let re_state = serde_json::to_string(&parsed_state).expect("serialize state");
    assert!(re_state.contains("future_state_key"));
    assert!(re_state.contains("future_conv_key"));
}

#[test]
fn parallel_improver_cycles_serialize_via_file_lock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_path = Arc::new(tmp.path().join("state.json"));
    let telemetry_path = Arc::new(tmp.path().join("telemetry.jsonl"));
    let mut cfg = CodeSearchConfig::default();
    cfg.telemetry.enabled = true;
    cfg.improver.enabled = true;
    cfg.improver.no_improvement_threshold = 10;
    let cfg = Arc::new(cfg);

    let mut handles = Vec::new();
    for _ in 0..5 {
        let c = Arc::clone(&cfg);
        let sp = Arc::clone(&state_path);
        let tp = Arc::clone(&telemetry_path);
        handles.push(thread::spawn(move || {
            run_improver_cycle(
                &c,
                &sp,
                &tp,
                None,
                Path::new("."),
                "deadbeef",
                false,
                true,
                None,
                None,
            )
            .expect("cycle");
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let StateLoad::Loaded(state) = load_state_checked(&state_path) else {
        panic!("expected valid loaded state");
    };
    assert_eq!(state.convergence.total_runs, 5);
    assert_eq!(state.convergence.consecutive_no_improvement, 5);
}

struct FailingListClient {
    file_calls: AtomicUsize,
}

impl TicketClient for FailingListClient {
    fn list_existing(&self) -> Result<Vec<ExistingTicketSummary>, String> {
        Err("simulated list_existing timeout".into())
    }
    fn file_ticket(
        &self,
        _draft: &TicketDraft,
        _parent: Option<&str>,
        _idempotency_key: &str,
    ) -> Result<String, String> {
        self.file_calls.fetch_add(1, Ordering::SeqCst);
        Ok("should-not-happen".into())
    }
}

struct FailingFileClient;

impl TicketClient for FailingFileClient {
    fn list_existing(&self) -> Result<Vec<ExistingTicketSummary>, String> {
        Ok(Vec::new())
    }
    fn file_ticket(
        &self,
        _draft: &TicketDraft,
        _parent: Option<&str>,
        _idempotency_key: &str,
    ) -> Result<String, String> {
        Err("simulated HTTP 500".into())
    }
}

#[test]
fn dry_run_never_mutates_and_filing_errors_do_not_block_shutoff() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_path = tmp.path().join("state.json");
    let telemetry_path = tmp.path().join("telemetry.jsonl");
    let mut cfg = CodeSearchConfig::default();
    cfg.telemetry.enabled = true;
    cfg.improver.enabled = true;
    cfg.improver.no_improvement_threshold = 6;
    cfg.improver.min_telemetry_events = 4;

    for i in 0..4u64 {
        let ev = make_event(1000 + i * 5, &format!("dry_run_sym_{i}"), 0, false);
        append_telemetry_event(&telemetry_path, &ev, &cfg.telemetry).expect("append");
    }

    // 6 consecutive dry-run cycles perform ZERO mutations and leave state file absent.
    for _ in 0..6 {
        let report = run_improver_cycle(
            &cfg,
            &state_path,
            &telemetry_path,
            None,
            tmp.path(),
            "deadbeef",
            true,
            true,
            None,
            None,
        )
        .expect("dry run");
        assert_eq!(report.status, "dry_run");
        assert_eq!(report.consecutive_no_improvement, 0);
        assert!(!report.converged);
        assert!(!state_path.exists());
    }

    // list_existing failure skips filing completely.
    let list_fail_client = FailingListClient {
        file_calls: AtomicUsize::new(0),
    };
    let r = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        None,
        tmp.path(),
        "deadbeef",
        false,
        false,
        None,
        Some(&list_fail_client),
    )
    .expect("cycle with list failure");
    assert_eq!(list_fail_client.file_calls.load(Ordering::SeqCst), 0);
    assert!(!r.filing_errors.is_empty());
    assert_eq!(r.consecutive_no_improvement, 1);

    // 5 more cycles with file_ticket returning errors STILL hit threshold=6 dual shutoff!
    let file_fail_client = FailingFileClient;
    let mut last_status = String::new();
    let mut last_converged = false;
    for _ in 0..5 {
        let r = run_improver_cycle(
            &cfg,
            &state_path,
            &telemetry_path,
            None,
            tmp.path(),
            "deadbeef",
            false,
            false,
            None,
            Some(&file_fail_client),
        )
        .expect("cycle with file error");
        assert!(!r.filing_errors.is_empty());
        last_status = r.status;
        last_converged = r.converged;
    }
    assert_eq!(last_status, "converged_shutoff");
    assert!(last_converged);
}

fn write_benchmark_report_with_files(
    path: &Path,
    commit_sha: &str,
    tracked_files: usize,
    dev_queries: usize,
    dev_mrr: f64,
) {
    let report = serde_json::json!({
        "schema_version": 1,
        "updated_at_utc": "2026-12-24T00:00:00Z",
        "latest": {
            "commit_sha": commit_sha,
            "recorded_at_utc": "2026-12-24T00:00:00Z",
            "commands": {},
            "workload": {
                "tracked_files": tracked_files,
                "dev_queries": dev_queries,
                "held_out_queries": 10,
                "unified_queries": 5,
                "warm_rounds": 3,
                "ontology_modules_imported": 2
            },
            "dev": {
                "tix": {
                    "queries": dev_queries,
                    "positive_queries": dev_queries.saturating_sub(1),
                    "negative_queries": 1,
                    "exact_at_1": 0.70,
                    "exact_at_5": 0.90,
                    "recall_at_5": 0.90,
                    "mrr": dev_mrr,
                    "ndcg_at_5": 0.80,
                    "precision_at_5": 0.50,
                    "true_negative_rate": 1.0,
                    "mean_bytes": 400.0,
                    "p95_bytes": 600.0,
                    "mean_estimated_tokens": 100.0,
                    "p95_estimated_tokens": 150.0,
                    "cold_ms": 10.0,
                    "p50_ms": 5.0,
                    "p95_ms": 9.0,
                    "mean_ms": 6.0
                }
            },
            "held_out": {
                "tix": {
                    "queries": 10,
                    "positive_queries": 9,
                    "negative_queries": 1,
                    "exact_at_1": 0.80,
                    "exact_at_5": 1.0,
                    "recall_at_5": 1.0,
                    "mrr": 0.90,
                    "ndcg_at_5": 0.90,
                    "precision_at_5": 0.50,
                    "true_negative_rate": 1.0,
                    "mean_bytes": 400.0,
                    "p95_bytes": 600.0,
                    "mean_estimated_tokens": 100.0,
                    "p95_estimated_tokens": 150.0,
                    "cold_ms": 10.0,
                    "p50_ms": 5.0,
                    "p95_ms": 9.0,
                    "mean_ms": 6.0
                }
            },
            "categories": {},
            "unified_hosts": {}
        },
        "history": []
    });
    std::fs::write(path, serde_json::to_vec(&report).unwrap()).expect("write benchmark");
}

fn write_benchmark_report(path: &Path, commit_sha: &str, dev_queries: usize, dev_mrr: f64) {
    write_benchmark_report_with_files(path, commit_sha, 100, dev_queries, dev_mrr);
}

#[test]
fn best_baseline_preserved_across_oscillating_regressions_and_shutoff_at_six() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_path = tmp.path().join("state.json");
    let telemetry_path = tmp.path().join("telemetry.jsonl");
    let bench_path = tmp.path().join("bench.json");

    let mut cfg = CodeSearchConfig::default();
    cfg.telemetry.enabled = true;
    cfg.improver.enabled = true;
    cfg.improver.no_improvement_threshold = 6;

    // Seed initial accepted baseline at dev MRR 0.76 (commit c0).
    write_benchmark_report(&bench_path, "c0", 25, 0.76);
    let seed = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        Some(&bench_path),
        tmp.path(),
        "c0",
        false,
        true,
        None,
        None,
    )
    .expect("seed run");
    assert_eq!(seed.outcome, ImproverRunOutcome::NoImprovement);
    assert_eq!(seed.consecutive_no_improvement, 1);

    // Alternating dev MRR 0.70 -> 0.76 -> 0.70 -> 0.76 -> 0.70 with incrementing tracked_files
    // must yield ZERO VerifiedImprovement and trigger dual shutoff on run #6 total.
    let sequence = [0.70, 0.76, 0.70, 0.76, 0.70];
    let mut last_status = String::new();
    let mut last_converged = false;
    for (idx, mrr) in sequence.iter().enumerate() {
        let sha = format!("c{}", idx + 1);
        write_benchmark_report_with_files(&bench_path, &sha, 101 + idx, 25, *mrr);
        let r = run_improver_cycle(
            &cfg,
            &state_path,
            &telemetry_path,
            Some(&bench_path),
            tmp.path(),
            &sha,
            false,
            true,
            None,
            None,
        )
        .expect("alternating run");
        assert_ne!(
            r.outcome,
            ImproverRunOutcome::VerifiedImprovement,
            "oscillating run {sha} (mrr={mrr}) must not claim VerifiedImprovement"
        );
        last_status = r.status;
        last_converged = r.converged;
    }
    assert_eq!(last_status, "converged_shutoff");
    assert!(last_converged);

    let StateLoad::Loaded(state) = load_state_checked(&state_path) else {
        panic!("expected loaded state");
    };
    assert_eq!(state.convergence.total_improvements, 0);
    let best = state
        .convergence
        .last_benchmark_snapshot
        .expect("best snapshot");
    assert_eq!(best.commit_sha, "c0");
    assert!((best.dev.mrr - 0.76).abs() < 1e-9);
}

#[test]
fn workload_hash_change_rebaselines_without_claiming_improvement() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_path = tmp.path().join("state.json");
    let telemetry_path = tmp.path().join("telemetry.jsonl");
    let bench_path = tmp.path().join("bench.json");

    let mut cfg = CodeSearchConfig::default();
    cfg.telemetry.enabled = true;
    cfg.improver.enabled = true;
    cfg.improver.no_improvement_threshold = 6;

    // Initial baseline on 25 dev queries, MRR 0.70.
    write_benchmark_report(&bench_path, "w1", 25, 0.70);
    let r1 = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        Some(&bench_path),
        tmp.path(),
        "w1",
        false,
        true,
        None,
        None,
    )
    .expect("baseline w1");
    assert_eq!(r1.outcome, ImproverRunOutcome::NoImprovement);

    let StateLoad::Loaded(s1) = load_state_checked(&state_path) else {
        panic!("expected loaded state");
    };
    let h1 = s1
        .convergence
        .last_benchmark_snapshot
        .expect("snap 1")
        .workload_hash
        .expect("hash 1");

    // Workload changes from 25 -> 3 dev queries with higher MRR 0.99: must re-baseline cleanly, NOT claim improvement.
    write_benchmark_report(&bench_path, "w2", 3, 0.99);
    let r2 = run_improver_cycle(
        &cfg,
        &state_path,
        &telemetry_path,
        Some(&bench_path),
        tmp.path(),
        "w2",
        false,
        true,
        None,
        None,
    )
    .expect("rebaseline w2");
    assert_eq!(r2.outcome, ImproverRunOutcome::NoImprovement);

    let StateLoad::Loaded(s2) = load_state_checked(&state_path) else {
        panic!("expected loaded state");
    };
    let snap2 = s2.convergence.last_benchmark_snapshot.expect("snap 2");
    assert_eq!(snap2.commit_sha, "w2");
    assert_ne!(snap2.workload_hash.as_deref(), Some(h1.as_str()));

    // Direct call to evaluate_benchmark_improvement also rejects mismatched workload hashes.
    let mut a = base_snapshot("a");
    let mut b = base_snapshot("b");
    b.dev.mrr = 0.95;
    a.workload_hash = Some("hash-25".into());
    b.workload_hash = Some("hash-3".into());
    assert!(evaluate_benchmark_improvement(&a, &b).is_err());
}

#[test]
fn parse_list_page_and_pagination_fail_closed() {
    // Missing "items" array -> Err.
    assert!(parse_list_page(br#"{"next_cursor":null}"#).is_err());
    // Non-array "items" -> Err.
    assert!(parse_list_page(br#"{"items":{}}"#).is_err());
    // Invalid "next_cursor" type -> Err.
    assert!(parse_list_page(br#"{"items":[],"next_cursor":123}"#).is_err());
    // Item missing "id" or "title" -> Err.
    assert!(parse_list_page(br#"{"items":[{"title":"no id"}]}"#).is_err());
    assert!(parse_list_page(br#"{"items":[{"id":"t-1"}]}"#).is_err());
    assert!(parse_list_page(br#"{"items":[{"id":"","title":"empty id"}]}"#).is_err());

    // Valid page.
    let (items, cursor) = parse_list_page(
        br#"{"items":[{"id":"t-1","title":"Test ticket","document":{"description":"desc"}}],"next_cursor":"cur-2"}"#,
    )
    .expect("valid page");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, "t-1");
    assert_eq!(cursor.as_deref(), Some("cur-2"));

    // Item with null title falls back to document.title.
    let (null_title_items, _) = parse_list_page(
        br#"{"items":[{"id":"t-2","title":null,"document":{"title":"From doc"}}],"next_cursor":null}"#,
    )
    .expect("null title fallback");
    assert_eq!(null_title_items.len(), 1);
    assert_eq!(null_title_items[0].title, "From doc");

    // Exceeding 100 pages with a non-null advancing cursor must fail closed (Err).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let counter_path = tmp.path().join("count");
        std::fs::write(&counter_path, "0").expect("init counter");
        let script_path = tmp.path().join("fake-tix.sh");
        let script = format!(
            "#!/bin/sh\nn=$(cat '{}')\nn=$((n+1))\necho \"$n\" > '{}'\nprintf '{{\"items\":[{{\"id\":\"id-%s\",\"title\":\"title %s\"}}],\"next_cursor\":\"c-%s\"}}\\n' \"$n\" \"$n\" \"$n\"\n",
            counter_path.display(),
            counter_path.display()
        );
        std::fs::write(&script_path, script).expect("write script");
        let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).expect("chmod");

        let client = TixCliClient {
            tix_bin: script_path.display().to_string(),
        };
        let err = client
            .list_existing()
            .expect_err("pagination > 100 pages must fail closed");
        assert!(
            err.contains("100 pages"),
            "expected pagination limit error, got: {err}"
        );
    }
}
