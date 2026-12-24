//! Comparative search benchmark metrics, published report schema, and Markdown renderer.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

pub use crate::telemetry::estimated_tokens;

pub const PUBLISHED_BENCHMARK_JSON: &str = "docs/benchmarks/code-search.json";
pub const PUBLISHED_BENCHMARK_MD: &str = "docs/benchmarks/code-search.md";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkloadSummary {
    pub tracked_files: usize,
    pub dev_queries: usize,
    pub held_out_queries: usize,
    pub unified_queries: usize,
    pub warm_rounds: usize,
    pub ontology_modules_imported: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSummary {
    pub queries: usize,
    pub positive_queries: usize,
    pub negative_queries: usize,
    pub exact_at_1: f64,
    pub exact_at_5: f64,
    pub recall_at_5: f64,
    pub mrr: f64,
    pub ndcg_at_5: f64,
    pub precision_at_5: f64,
    pub true_negative_rate: f64,
    pub mean_bytes: f64,
    pub p95_bytes: f64,
    pub mean_estimated_tokens: f64,
    pub p95_estimated_tokens: f64,
    pub cold_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub mean_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategorySummary {
    pub queries: usize,
    pub exact_at_5: f64,
    pub recall_at_5: f64,
    pub mrr: f64,
    pub ndcg_at_5: f64,
    pub precision_at_5: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub true_negative_rate: Option<f64>,
    pub mean_bytes: f64,
    pub mean_estimated_tokens: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostUnifiedSummary {
    pub host: String,
    pub queries: usize,
    pub positive_queries: usize,
    pub negative_queries: usize,
    pub exact_at_5: f64,
    pub recall_at_5: f64,
    pub mrr: f64,
    pub ndcg_at_5: f64,
    pub true_negative_rate: f64,
    pub mean_bytes: f64,
    pub mean_estimated_tokens: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub mean_ms: f64,
    pub parity_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkRun {
    pub commit_sha: String,
    pub recorded_at_utc: String,
    pub commands: BTreeMap<String, String>,
    pub workload: WorkloadSummary,
    pub dev: BTreeMap<String, ToolSummary>,
    pub held_out: BTreeMap<String, ToolSummary>,
    pub categories: BTreeMap<String, BTreeMap<String, CategorySummary>>,
    pub unified_hosts: BTreeMap<String, HostUnifiedSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkHistoryEntry {
    pub commit_sha: String,
    pub recorded_at_utc: String,
    pub tix_dev_recall_at_5: f64,
    pub tix_dev_mrr: f64,
    pub tix_dev_ndcg_at_5: f64,
    pub tix_dev_mean_tokens: f64,
    pub tix_dev_p50_ms: f64,
    pub tix_held_out_recall_at_5: f64,
    pub tix_held_out_mrr: f64,
    pub semble_dev_recall_at_5: f64,
    pub semble_dev_mrr: f64,
    pub rg_dev_recall_at_5: f64,
    pub rg_dev_mrr: f64,
    pub sqlite_unified_p50_ms: f64,
    pub workerd_unified_p50_ms: f64,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishedBenchmarkReport {
    pub schema_version: u8,
    pub updated_at_utc: String,
    pub latest: BenchmarkRun,
    pub history: Vec<BenchmarkHistoryEntry>,
}

/// Fraction of positive queries with an exact hit within rank `1..=k`.
pub fn exact_hit_rate(ranks: &[Option<usize>], k: usize) -> f64 {
    if ranks.is_empty() {
        return 1.0;
    }
    let hits = ranks
        .iter()
        .filter(|r| matches!(r, Some(rank) if *rank >= 1 && *rank <= k))
        .count();
    hits as f64 / ranks.len() as f64
}

/// Mean Reciprocal Rank across positive queries.
pub fn mrr(ranks: &[Option<usize>]) -> f64 {
    if ranks.is_empty() {
        return 1.0;
    }
    let sum: f64 = ranks
        .iter()
        .map(|r| match r {
            Some(rank) if *rank >= 1 => 1.0 / (*rank as f64),
            _ => 0.0,
        })
        .sum();
    sum / ranks.len() as f64
}

/// Recall@k given matched and total expected relevant items.
pub fn recall_at_k(matched: usize, expected: usize) -> f64 {
    if expected == 0 {
        return 1.0;
    }
    (matched.min(expected)) as f64 / expected as f64
}

/// Precision@k given relevant hits and total returned hits.
pub fn precision_at_k(relevant: usize, returned: usize) -> f64 {
    if returned == 0 {
        return 0.0;
    }
    (relevant.min(returned)) as f64 / returned as f64
}

/// True-negative rate for negative (no-match) queries.
pub fn negative_true_negative_rate(empty_results: usize, total_negative: usize) -> f64 {
    if total_negative == 0 {
        return 1.0;
    }
    (empty_results.min(total_negative)) as f64 / total_negative as f64
}

/// Normalized Discounted Cumulative Gain at cutoff `k`.
pub fn ndcg_at_k(relevances: &[f64], total_relevant: usize, k: usize) -> f64 {
    if total_relevant == 0 || k == 0 {
        return 1.0;
    }
    let dcg: f64 = relevances
        .iter()
        .take(k)
        .enumerate()
        .map(|(i, rel)| {
            if *rel <= 0.0 {
                0.0
            } else {
                rel / ((i as f64) + 2.0).log2()
            }
        })
        .sum();
    let ideal_count = total_relevant.min(k);
    let idcg: f64 = (0..ideal_count)
        .map(|i| 1.0 / ((i as f64) + 2.0).log2())
        .sum();
    if idcg == 0.0 { 0.0 } else { dcg / idcg }
}

/// Linear-interpolated percentile over a slice of latency measurements (ms).
pub fn percentile_ms(samples: &[f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    if sorted.len() == 1 {
        return sorted[0];
    }
    let p = (pct.clamp(0.0, 100.0) / 100.0) * ((sorted.len() - 1) as f64);
    let lo = p.floor() as usize;
    let hi = p.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = p - (lo as f64);
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    }
}

/// Validate a published comparative benchmark report before accepting or committing it.
pub fn validate_published_report(report: &PublishedBenchmarkReport) -> Result<(), String> {
    if report.schema_version != 1 {
        return Err(format!(
            "unsupported benchmark schema_version {}",
            report.schema_version
        ));
    }
    if report.latest.commit_sha.len() < 7 {
        return Err("latest.commit_sha must be at least 7 characters".to_owned());
    }
    for required_tool in ["tix", "semble", "rg"] {
        if !report.latest.dev.contains_key(required_tool) {
            return Err(format!("missing dev benchmark results for {required_tool}"));
        }
        if !report.latest.held_out.contains_key(required_tool) {
            return Err(format!(
                "missing held_out benchmark results for {required_tool}"
            ));
        }
    }
    for required_host in ["sqlite", "workerd"] {
        if !report.latest.unified_hosts.contains_key(required_host) {
            return Err(format!(
                "missing unified_hosts benchmark results for {required_host}"
            ));
        }
    }
    if report.history.is_empty() {
        return Err("progression history must contain at least one entry".to_owned());
    }
    Ok(())
}

/// Render a published benchmark report as concise ASD-STE100 Markdown with progression history.
pub fn render_benchmark_markdown(report: &PublishedBenchmarkReport) -> String {
    let latest = &report.latest;
    let short_sha = &latest.commit_sha[..latest.commit_sha.len().min(12)];
    let mut md = String::new();
    let _ = writeln!(md, "# Comparative Code and Ontology Search Benchmarks\n");
    let _ = writeln!(
        md,
        "This file records the latest comparative search benchmark results for `tix`, `semble`, and `rg`.\n"
    );
    let _ = writeln!(
        md,
        "- Latest commit: `{}`\n- Recorded at: `{}`\n- Machine-readable source: `{}`\n- Benchmark script: `qa/code_search_comparative_benchmark.py`\n",
        short_sha, latest.recorded_at_utc, PUBLISHED_BENCHMARK_JSON
    );
    let _ = writeln!(md, "## Workload\n");
    let _ = writeln!(
        md,
        "| Tracked files | Dev queries | Held-out queries | Unified host queries | Warm rounds | Ontology modules |"
    );
    let _ = writeln!(md, "| ---: | ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        md,
        "| {} | {} | {} | {} | {} | {} |\n",
        latest.workload.tracked_files,
        latest.workload.dev_queries,
        latest.workload.held_out_queries,
        latest.workload.unified_queries,
        latest.workload.warm_rounds,
        latest.workload.ontology_modules_imported
    );

    let _ = writeln!(md, "## Exact commands\n");
    for (tool, cmd) in &latest.commands {
        let _ = writeln!(md, "- `{tool}`: `{cmd}`");
    }
    let _ = writeln!(md);

    render_split_table(&mut md, "Dev query set", &latest.dev);
    render_split_table(&mut md, "Held-out query set", &latest.held_out);

    let _ = writeln!(md, "## Unified search across SQLite and local workerd\n");
    let _ = writeln!(
        md,
        "| Host | Queries | Exact@5 | Recall@5 | MRR | NDCG@5 | True neg rate | Mean tokens | p50 ms | p95 ms | Parity |"
    );
    let _ = writeln!(
        md,
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |"
    );
    for (host, summary) in &latest.unified_hosts {
        let _ = writeln!(
            md,
            "| {} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.1} | {:.1} | {:.1} | {} |",
            host,
            summary.queries,
            summary.exact_at_5,
            summary.recall_at_5,
            summary.mrr,
            summary.ndcg_at_5,
            summary.true_negative_rate,
            summary.mean_estimated_tokens,
            summary.p50_ms,
            summary.p95_ms,
            if summary.parity_verified { "yes" } else { "no" }
        );
    }
    let _ = writeln!(md);

    if !latest.categories.is_empty() {
        let _ = writeln!(md, "## Results by query class (dev set)\n");
        let _ = writeln!(
            md,
            "| Query class | Tool | Queries | Recall@5 | MRR | NDCG@5 | Mean tokens | p50 ms |"
        );
        let _ = writeln!(
            md,
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |"
        );
        for (cat, tools) in &latest.categories {
            for (tool, s) in tools {
                let _ = writeln!(
                    md,
                    "| {} | {} | {} | {:.3} | {:.3} | {:.3} | {:.1} | {:.1} |",
                    cat,
                    tool,
                    s.queries,
                    s.recall_at_5,
                    s.mrr,
                    s.ndcg_at_5,
                    s.mean_estimated_tokens,
                    s.p50_ms
                );
            }
        }
        let _ = writeln!(md);
    }

    let _ = writeln!(md, "## Progression history\n");
    let _ = writeln!(
        md,
        "| Commit | Recorded | tix dev R@5 | tix dev MRR | tix dev tok | tix dev p50 ms | tix held-out R@5 | semble R@5 | rg R@5 | sqlite p50 ms | workerd p50 ms | Note |"
    );
    let _ = writeln!(
        md,
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |"
    );
    for row in &report.history {
        let row_sha = &row.commit_sha[..row.commit_sha.len().min(8)];
        let _ = writeln!(
            md,
            "| `{}` | {} | {:.3} | {:.3} | {:.1} | {:.1} | {:.3} | {:.3} | {:.3} | {:.1} | {:.1} | {} |",
            row_sha,
            row.recorded_at_utc,
            row.tix_dev_recall_at_5,
            row.tix_dev_mrr,
            row.tix_dev_mean_tokens,
            row.tix_dev_p50_ms,
            row.tix_held_out_recall_at_5,
            row.semble_dev_recall_at_5,
            row.rg_dev_recall_at_5,
            row.sqlite_unified_p50_ms,
            row.workerd_unified_p50_ms,
            row.note.replace('|', "/")
        );
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## Update requirement\n");
    let _ = writeln!(
        md,
        "Every future search or ontology improvement ticket and pull request must re-run `python3 -B qa/code_search_comparative_benchmark.py --update-published`."
    );
    let _ = writeln!(
        md,
        "Commit the updated `docs/benchmarks/code-search.json` and `docs/benchmarks/code-search.md` files and keep previous rows in the progression history table."
    );
    if !latest.notes.is_empty() {
        let _ = writeln!(md, "\n## Notes\n");
        for note in &latest.notes {
            let _ = writeln!(md, "- {note}");
        }
    }
    md
}

fn render_split_table(md: &mut String, heading: &str, tools: &BTreeMap<String, ToolSummary>) {
    let _ = writeln!(md, "## {heading}\n");
    let _ = writeln!(
        md,
        "| Tool | Exact@1 | Exact@5 | Recall@5 | MRR | NDCG@5 | Prec@5 | True neg rate | Mean bytes | Mean tokens | Cold ms | p50 ms | p95 ms |"
    );
    let _ = writeln!(
        md,
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for (tool, s) in tools {
        let _ = writeln!(
            md,
            "| {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |",
            tool,
            s.exact_at_1,
            s.exact_at_5,
            s.recall_at_5,
            s.mrr,
            s.ndcg_at_5,
            s.precision_at_5,
            s.true_negative_rate,
            s.mean_bytes,
            s.mean_estimated_tokens,
            s.cold_ms,
            s.p50_ms,
            s.p95_ms
        );
    }
    let _ = writeln!(md);
}
