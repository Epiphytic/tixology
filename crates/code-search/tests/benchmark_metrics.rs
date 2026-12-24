use std::collections::BTreeMap;
use std::path::Path;

use tixology_code_search::benchmark::{
    BenchmarkHistoryEntry, BenchmarkRun, CategorySummary, HostUnifiedSummary,
    PublishedBenchmarkReport, ToolSummary, WorkloadSummary, estimated_tokens, exact_hit_rate, mrr,
    ndcg_at_k, negative_true_negative_rate, percentile_ms, precision_at_k, recall_at_k,
    render_benchmark_markdown, validate_published_report,
};

#[test]
fn computes_ranking_token_and_latency_metrics_accurately() {
    assert_eq!(estimated_tokens(0), 0);
    assert_eq!(estimated_tokens(1), 1);
    assert_eq!(estimated_tokens(4), 1);
    assert_eq!(estimated_tokens(5), 2);
    assert_eq!(estimated_tokens(100), 25);

    // Exact hit at rank 1, rank 3, miss.
    let ranks = vec![Some(1), Some(3), None];
    assert!((exact_hit_rate(&ranks, 1) - (1.0 / 3.0)).abs() < 1e-6);
    assert!((exact_hit_rate(&ranks, 5) - (2.0 / 3.0)).abs() < 1e-6);
    assert!((mrr(&ranks) - ((1.0 + 1.0 / 3.0) / 3.0)).abs() < 1e-6);

    // Recall@k and precision@k.
    assert!((recall_at_k(2, 4) - 0.5).abs() < 1e-6);
    assert!((recall_at_k(0, 0) - 1.0).abs() < 1e-6);
    assert!((precision_at_k(2, 5) - 0.4).abs() < 1e-6);
    assert!((precision_at_k(0, 0) - 0.0).abs() < 1e-6);

    // NDCG@5: single relevant item at rank 1 -> 1.0; at rank 2 -> 1/log2(3).
    assert!((ndcg_at_k(&[1.0, 0.0, 0.0], 1, 5) - 1.0).abs() < 1e-6);
    let expected_r2 = 1.0 / 3.0_f64.log2();
    assert!((ndcg_at_k(&[0.0, 1.0, 0.0], 1, 5) - expected_r2).abs() < 1e-6);
    assert!((ndcg_at_k(&[0.0, 0.0], 1, 5) - 0.0).abs() < 1e-6);

    // Negative true negative rate.
    assert!((negative_true_negative_rate(2, 3) - (2.0 / 3.0)).abs() < 1e-6);
    assert!((negative_true_negative_rate(0, 0) - 1.0).abs() < 1e-6);

    // Latency percentiles.
    let vals = vec![10.0, 20.0, 30.0, 40.0, 50.0, 100.0];
    assert!((percentile_ms(&vals, 50.0) - 35.0).abs() < 1e-6);
    assert!(percentile_ms(&vals, 95.0) >= 50.0);
    assert!((percentile_ms(&[], 50.0) - 0.0).abs() < 1e-6);
}

#[test]
fn published_report_roundtrips_and_renders_progression_history_markdown() {
    let tool = ToolSummary {
        queries: 25,
        positive_queries: 22,
        negative_queries: 3,
        exact_at_1: 0.77,
        exact_at_5: 0.91,
        recall_at_5: 0.92,
        mrr: 0.84,
        ndcg_at_5: 0.86,
        precision_at_5: 0.42,
        true_negative_rate: 1.0,
        mean_bytes: 420.0,
        p95_bytes: 680.0,
        mean_estimated_tokens: 105.0,
        p95_estimated_tokens: 170.0,
        cold_ms: 850.0,
        p50_ms: 28.0,
        p95_ms: 44.0,
        mean_ms: 31.0,
    };
    let host = HostUnifiedSummary {
        host: "sqlite".into(),
        queries: 10,
        positive_queries: 8,
        negative_queries: 2,
        exact_at_5: 0.88,
        recall_at_5: 0.88,
        mrr: 0.79,
        ndcg_at_5: 0.82,
        true_negative_rate: 1.0,
        mean_bytes: 610.0,
        mean_estimated_tokens: 153.0,
        p50_ms: 6.0,
        p95_ms: 11.0,
        mean_ms: 7.0,
        parity_verified: true,
    };
    let mut local_tools = BTreeMap::new();
    local_tools.insert("tix".into(), tool.clone());
    local_tools.insert("semble".into(), tool.clone());
    local_tools.insert("rg".into(), tool.clone());

    let mut held_out_tools = BTreeMap::new();
    held_out_tools.insert("tix".into(), tool.clone());
    held_out_tools.insert("semble".into(), tool.clone());
    held_out_tools.insert("rg".into(), tool.clone());

    let mut hosts = BTreeMap::new();
    hosts.insert("sqlite".into(), host.clone());
    hosts.insert(
        "workerd".into(),
        HostUnifiedSummary {
            host: "workerd".into(),
            p50_ms: 19.0,
            p95_ms: 32.0,
            mean_ms: 21.0,
            ..host
        },
    );

    let report = PublishedBenchmarkReport {
        schema_version: 1,
        updated_at_utc: "2026-12-24T22:50:00Z".into(),
        latest: BenchmarkRun {
            commit_sha: "ded5c313499803db37b0d257e88719197be98862".into(),
            recorded_at_utc: "2026-12-24T22:50:00Z".into(),
            commands: BTreeMap::from([
                (
                    "tix".into(),
                    "tix code search <query> --limit 5 --no-telemetry".into(),
                ),
                (
                    "semble".into(),
                    "semble search <query> . -k 5 --max-snippet-lines 10 --content code docs"
                        .into(),
                ),
                (
                    "rg".into(),
                    "rg -n --max-count 3 --max-columns 240 <query>".into(),
                ),
            ]),
            workload: WorkloadSummary {
                tracked_files: 1200,
                dev_queries: 25,
                held_out_queries: 10,
                unified_queries: 10,
                warm_rounds: 3,
                ontology_modules_imported: 5,
            },
            dev: local_tools,
            held_out: held_out_tools,
            categories: BTreeMap::from([(
                "exact_symbol".into(),
                BTreeMap::from([(
                    "tix".into(),
                    CategorySummary {
                        queries: 5,
                        exact_at_5: 1.0,
                        recall_at_5: 1.0,
                        mrr: 1.0,
                        ndcg_at_5: 1.0,
                        precision_at_5: 0.5,
                        true_negative_rate: None,
                        mean_bytes: 380.0,
                        mean_estimated_tokens: 95.0,
                        p50_ms: 25.0,
                        p95_ms: 35.0,
                    },
                )]),
            )]),
            unified_hosts: hosts,
            notes: vec!["Sample fixture report.".into()],
        },
        history: vec![BenchmarkHistoryEntry {
            commit_sha: "ded5c313499803db37b0d257e88719197be98862".into(),
            recorded_at_utc: "2026-12-24T22:50:00Z".into(),
            tix_dev_recall_at_5: 0.92,
            tix_dev_mrr: 0.84,
            tix_dev_ndcg_at_5: 0.86,
            tix_dev_mean_tokens: 105.0,
            tix_dev_p50_ms: 28.0,
            tix_held_out_recall_at_5: 0.92,
            tix_held_out_mrr: 0.84,
            semble_dev_recall_at_5: 0.92,
            semble_dev_mrr: 0.84,
            rg_dev_recall_at_5: 0.92,
            rg_dev_mrr: 0.84,
            sqlite_unified_p50_ms: 6.0,
            workerd_unified_p50_ms: 19.0,
            note: "Initial comparative baseline".into(),
        }],
    };

    validate_published_report(&report).expect("valid report");
    let json = serde_json::to_string_pretty(&report).expect("serialize");
    let parsed: PublishedBenchmarkReport = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed.history.len(), 1);
    validate_published_report(&parsed).expect("valid roundtrip");

    let md = render_benchmark_markdown(&parsed);
    assert!(md.contains("ded5c313"));
    assert!(md.contains("Progression history"));
    assert!(md.contains("sqlite"));
    assert!(md.contains("workerd"));
    assert!(md.contains("semble"));
    assert!(md.contains("qa/code_search_comparative_benchmark.py"));
}

#[test]
fn checked_in_published_benchmark_artifacts_are_valid() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let json_path = repo_root.join("docs/benchmarks/code-search.json");
    let md_path = repo_root.join("docs/benchmarks/code-search.md");
    assert!(json_path.is_file(), "missing {}", json_path.display());
    assert!(md_path.is_file(), "missing {}", md_path.display());
    let raw = std::fs::read_to_string(&json_path).expect("read json");
    let report: PublishedBenchmarkReport = serde_json::from_str(&raw).expect("parse report");
    validate_published_report(&report).expect("valid checked-in report");
    let md = std::fs::read_to_string(&md_path).expect("read md");
    assert!(md.contains("Progression history"));
    assert!(md.contains(&report.latest.commit_sha[..8]));
}
