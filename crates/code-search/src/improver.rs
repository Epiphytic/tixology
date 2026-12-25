//! Optional, self-stopping Code Search Improver analysis, anti-overfitting, and proof gates.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    benchmark::{PUBLISHED_BENCHMARK_JSON, PUBLISHED_BENCHMARK_MD},
    telemetry::{ImproverConfig, RuntimeState, SearchTelemetryEvent},
    tokenize::split_identifier,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImprovementCategory {
    Ranking,
    Tokenization,
    SymbolExtraction,
    OntologyModeling,
    TokenBudgeting,
    SkillGuidance,
}

impl ImprovementCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ranking => "ranking",
            Self::Tokenization => "tokenization",
            Self::SymbolExtraction => "symbol_extraction",
            Self::OntologyModeling => "ontology_modeling",
            Self::TokenBudgeting => "token_budgeting",
            Self::SkillGuidance => "skill_guidance",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateProposal {
    pub category: ImprovementCategory,
    pub signal_key: String,
    pub title: String,
    pub summary: String,
    pub distinct_queries: usize,
    pub evidence_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_out_delta: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overfit_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneralizabilityVerdict {
    Generalizable,
    UnprovenHeldOut(String),
    RejectedOverfit(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SplitMetrics {
    pub exact_at_1: f64,
    pub exact_at_5: f64,
    pub recall_at_5: f64,
    pub mrr: f64,
    pub ndcg_at_5: f64,
    pub true_negative_rate: f64,
    pub mean_tokens: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkSnapshot {
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_hash: Option<String>,
    pub dev: SplitMetrics,
    pub held_out: SplitMetrics,
}

/// Concrete before/after proof required to close or verify an improvement ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImprovementTicketProof {
    pub metric: String,
    pub baseline: String,
    pub candidate: String,
    pub held_out_non_regression: bool,
    pub held_out_summary: String,
    pub updates_published_benchmark: bool,
    pub preserves_progression_history: bool,
    pub benchmark_command: String,
}

/// Mandatory requirements attached to a newly drafted investigation ticket before proof exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketProofRequirements {
    pub metrics_required: Vec<String>,
    pub updates_published_benchmark: bool,
    pub preserves_progression_history: bool,
    pub benchmark_command: String,
}

impl Default for TicketProofRequirements {
    fn default() -> Self {
        Self {
            metrics_required: vec![
                "accuracy (Recall@5 / Exact@1 / Exact@5)".to_owned(),
                "relevance (MRR / NDCG@5 / Precision@5 / true_negative_rate)".to_owned(),
                "token_efficiency (mean_bytes / mean_estimated_tokens)".to_owned(),
            ],
            updates_published_benchmark: true,
            preserves_progression_history: true,
            benchmark_command:
                "python3 -B qa/code_search_comparative_benchmark.py --update-published".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingTicketSummary {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketDraft {
    pub fingerprint: String,
    pub category: ImprovementCategory,
    pub title: String,
    pub description: String,
    pub requirements: TicketProofRequirements,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<ImprovementTicketProof>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImproverRunOutcome {
    VerifiedImprovement,
    NoImprovement,
    RejectedOverfit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceTransition {
    pub outcome: ImproverRunOutcome,
    pub consecutive_no_improvement: u32,
    pub threshold: u32,
    pub converged: bool,
    pub triggered_shutoff: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImproverCycleReport {
    pub status: String,
    pub telemetry_events_analyzed: usize,
    pub candidates_found: usize,
    pub rejected_overfit: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unproven_held_out: Vec<String>,
    pub skipped_duplicates: Vec<String>,
    pub drafted_tickets: Vec<String>,
    pub filed_tickets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filing_errors: Vec<String>,
    pub outcome: ImproverRunOutcome,
    pub consecutive_no_improvement: u32,
    pub threshold: u32,
    pub converged: bool,
}

const OVERFIT_PHRASES: &[&str] = &[
    "dataset-specific",
    "dataset specific",
    "query memorization",
    "memorize query",
    "hardcode query",
    "special-case",
    "special case",
    "tixology-specific",
    "single-query override",
    "single query override",
    "repo-specific hack",
    "benchmark-specific",
];

const REPO_PATH_PREFIXES: &[&str] = &[
    "crates/",
    "qa/",
    "docs/",
    "integrations/",
    "deploy/",
    "migrations/",
];

const REPO_FILE_EXTENSIONS: &[&str] = &[
    ".rs", ".py", ".ttl", ".sql", ".mjs", ".sh", ".md", ".toml", ".json",
];

const REPO_NAMES: &[&str] = &["tixology", "epiphytic"];

const METRIC_EPS: f64 = 1e-9;
const MIN_ACCURACY_OR_RELEVANCE_GAIN: f64 = 0.005;
const MIN_TOKEN_REDUCTION_RATIO: f64 = 0.05;
const MAX_HELD_OUT_TOKEN_GROWTH_RATIO: f64 = 0.02;

/// Derive a deterministic ticket idempotency key from category, signal key, and description hash.
pub fn ticket_idempotency_key(
    category: ImprovementCategory,
    signal_key: &str,
    description: &str,
) -> String {
    let digest = Sha256::digest(description.as_bytes());
    let short_hex = &hex::encode(digest)[..12];
    format!(
        "code-search-improver-{}-{}-{}",
        category.as_str(),
        signal_key,
        short_hex
    )
}

fn contains_repo_path_or_ext(lower: &str) -> Option<String> {
    for prefix in REPO_PATH_PREFIXES {
        if lower.contains(prefix) {
            return Some(format!(
                "references repository-specific path prefix '{prefix}'"
            ));
        }
    }
    for raw_token in lower.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']')
    }) {
        let token = raw_token.trim_end_matches(|c: char| {
            matches!(
                c,
                '.' | ':' | ',' | ';' | ')' | ']' | '"' | '\'' | '?' | '!'
            )
        });
        if token.is_empty() {
            continue;
        }
        for ext in REPO_FILE_EXTENSIONS {
            if token.ends_with(ext) && token.len() > ext.len() {
                return Some(format!("references specific file '{token}'"));
            }
        }
    }
    None
}

fn contains_specific_identifier(text: &str) -> Option<String> {
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | ':' | '='
            )
    }) {
        if raw.len() < 4 {
            continue;
        }
        // snake_case symbol identifier (e.g., stat_source, role_standby).
        if let Some(idx) = raw.find('_')
            && idx > 0
            && idx + 1 < raw.len()
            && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && raw.bytes().any(|b| b.is_ascii_alphabetic())
        {
            return Some(format!("targets specific symbol identifier '{raw}'"));
        }
        // camelCase symbol identifier (e.g., repositoryCodeSearch, invitationFields).
        let bytes = raw.as_bytes();
        let has_camel_transition = bytes
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
        if has_camel_transition && raw.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Some(format!("targets specific camelCase identifier '{raw}'"));
        }
    }
    None
}

/// Evaluate whether a candidate proposal generalizes instead of overfitting.
pub fn evaluate_generalizability(candidate: &CandidateProposal) -> GeneralizabilityVerdict {
    evaluate_generalizability_with_queries(candidate, &[])
}

/// Evaluate generalizability while also rejecting candidates referencing raw observed queries.
pub fn evaluate_generalizability_with_queries(
    candidate: &CandidateProposal,
    observed_queries: &[String],
) -> GeneralizabilityVerdict {
    if !candidate.overfit_flags.is_empty() {
        return GeneralizabilityVerdict::RejectedOverfit(format!(
            "explicit overfit flag(s): {}",
            candidate.overfit_flags.join(", ")
        ));
    }
    if candidate.distinct_queries < 2 {
        return GeneralizabilityVerdict::RejectedOverfit(
            "candidate rests on fewer than 2 distinct queries".to_owned(),
        );
    }
    if let Some(delta) = candidate.held_out_delta
        && delta < 0.0
    {
        return GeneralizabilityVerdict::RejectedOverfit(format!(
            "candidate regresses held-out generalization queries ({delta:.4})"
        ));
    }
    let combined = format!(
        "{} {} {}",
        candidate.signal_key, candidate.title, candidate.summary
    );
    let lower = combined.to_ascii_lowercase();
    for phrase in OVERFIT_PHRASES {
        if lower.contains(phrase) {
            return GeneralizabilityVerdict::RejectedOverfit(format!(
                "contains prohibited non-generalizable pattern: '{phrase}'"
            ));
        }
    }
    for name in REPO_NAMES {
        if lower.contains(name) {
            return GeneralizabilityVerdict::RejectedOverfit(format!(
                "references repository-specific name '{name}'"
            ));
        }
    }
    if let Some(reason) = contains_repo_path_or_ext(&lower) {
        return GeneralizabilityVerdict::RejectedOverfit(reason);
    }
    let title_and_summary = format!("{} {}", candidate.title, candidate.summary);
    if let Some(reason) = contains_specific_identifier(&title_and_summary) {
        return GeneralizabilityVerdict::RejectedOverfit(reason);
    }
    let ts_lower = title_and_summary.to_ascii_lowercase();
    for query in observed_queries {
        let q = query.trim().to_ascii_lowercase();
        if q.len() >= 4 && ts_lower.contains(&q) {
            return GeneralizabilityVerdict::RejectedOverfit(format!(
                "references raw observed query '{query}'"
            ));
        }
    }
    if candidate.held_out_delta.is_none() {
        return GeneralizabilityVerdict::UnprovenHeldOut(
            "held-out generalization delta has not been measured yet".to_owned(),
        );
    }
    GeneralizabilityVerdict::Generalizable
}

fn is_non_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "tbd" | "todo" | "pending" | "n/a" | "na" | "none" | "unknown" | "?" | "-"
    )
}

/// Validate concrete before/after proof attached to an improvement ticket.
pub fn validate_proof_gate(proof: &ImprovementTicketProof) -> Result<(), String> {
    if !is_non_placeholder(&proof.metric) {
        return Err("proof metric must be a concrete non-empty metric name".to_owned());
    }
    if !is_non_placeholder(&proof.baseline) {
        return Err("proof baseline must be a concrete measured value".to_owned());
    }
    if !is_non_placeholder(&proof.candidate) {
        return Err("proof candidate must be a concrete measured value".to_owned());
    }
    if proof.baseline.trim() == proof.candidate.trim() {
        return Err("proof candidate value must differ from baseline value".to_owned());
    }
    if !proof.held_out_non_regression {
        return Err("proof must confirm held-out non-regression".to_owned());
    }
    if !is_non_placeholder(&proof.held_out_summary) {
        return Err("proof held_out_summary must contain concrete held-out comparison".to_owned());
    }
    if !proof.updates_published_benchmark {
        return Err(format!(
            "missing mandatory published benchmark update requirement ({PUBLISHED_BENCHMARK_JSON} and {PUBLISHED_BENCHMARK_MD})"
        ));
    }
    if !proof.preserves_progression_history {
        return Err("missing mandatory commit-tagged progression history requirement".to_owned());
    }
    if proof.benchmark_command.trim().is_empty()
        || !proof
            .benchmark_command
            .contains("code_search_comparative_benchmark.py")
    {
        return Err(
            "benchmark_command must reference qa/code_search_comparative_benchmark.py".to_owned(),
        );
    }
    Ok(())
}

/// Validate proof requirements on a newly drafted investigation ticket.
pub fn validate_ticket_requirements(reqs: &TicketProofRequirements) -> Result<(), String> {
    if reqs.metrics_required.is_empty() {
        return Err(
            "metrics_required must list accuracy, relevance, or token efficiency".to_owned(),
        );
    }
    if !reqs.updates_published_benchmark {
        return Err(format!(
            "missing mandatory published benchmark update requirement ({PUBLISHED_BENCHMARK_JSON} and {PUBLISHED_BENCHMARK_MD})"
        ));
    }
    if !reqs.preserves_progression_history {
        return Err("missing mandatory commit-tagged progression history requirement".to_owned());
    }
    if reqs.benchmark_command.trim().is_empty() {
        return Err("benchmark_command must not be empty".to_owned());
    }
    Ok(())
}

/// Compare two benchmark snapshots metric-by-metric.
///
/// Accepts improvement only when:
/// - ZERO held-out accuracy/relevance regression across all metrics
/// - ZERO dev accuracy/relevance regression across all metrics
/// - Held-out mean tokens <= prev * 1.02 unless accuracy or relevance strictly improved
/// - At least one measurable dev gain:
///   - accuracy (`recall_at_5` or `exact_at_1` + >= 0.005), OR
///   - relevance (`mrr` or `ndcg_at_5` + >= 0.005), OR
///   - token efficiency (`mean_tokens` reduced by >= 5%)
pub fn evaluate_benchmark_improvement(
    prev: &BenchmarkSnapshot,
    next: &BenchmarkSnapshot,
) -> Result<String, String> {
    if prev.workload_hash != next.workload_hash {
        return Err(
            "benchmark workload changed; cannot claim improvement across incompatible workloads"
                .to_owned(),
        );
    }

    // Zero held-out accuracy/relevance regression.
    let held_out_checks = [
        (
            "exact_at_1",
            prev.held_out.exact_at_1,
            next.held_out.exact_at_1,
        ),
        (
            "exact_at_5",
            prev.held_out.exact_at_5,
            next.held_out.exact_at_5,
        ),
        (
            "recall_at_5",
            prev.held_out.recall_at_5,
            next.held_out.recall_at_5,
        ),
        ("mrr", prev.held_out.mrr, next.held_out.mrr),
        (
            "ndcg_at_5",
            prev.held_out.ndcg_at_5,
            next.held_out.ndcg_at_5,
        ),
        (
            "true_negative_rate",
            prev.held_out.true_negative_rate,
            next.held_out.true_negative_rate,
        ),
    ];
    for (name, before, after) in held_out_checks {
        if after + METRIC_EPS < before {
            return Err(format!(
                "held-out regression on {name}: {before:.4} -> {after:.4}"
            ));
        }
    }

    // Zero dev accuracy/relevance regression.
    let dev_checks = [
        ("exact_at_1", prev.dev.exact_at_1, next.dev.exact_at_1),
        ("exact_at_5", prev.dev.exact_at_5, next.dev.exact_at_5),
        ("recall_at_5", prev.dev.recall_at_5, next.dev.recall_at_5),
        ("mrr", prev.dev.mrr, next.dev.mrr),
        ("ndcg_at_5", prev.dev.ndcg_at_5, next.dev.ndcg_at_5),
        (
            "true_negative_rate",
            prev.dev.true_negative_rate,
            next.dev.true_negative_rate,
        ),
    ];
    for (name, before, after) in dev_checks {
        if after + METRIC_EPS < before {
            return Err(format!(
                "dev regression on {name}: {before:.4} -> {after:.4}"
            ));
        }
    }

    let accuracy_gain = next.dev.recall_at_5
        >= prev.dev.recall_at_5 + MIN_ACCURACY_OR_RELEVANCE_GAIN
        || next.dev.exact_at_1 >= prev.dev.exact_at_1 + MIN_ACCURACY_OR_RELEVANCE_GAIN;
    let relevance_gain = next.dev.mrr >= prev.dev.mrr + MIN_ACCURACY_OR_RELEVANCE_GAIN
        || next.dev.ndcg_at_5 >= prev.dev.ndcg_at_5 + MIN_ACCURACY_OR_RELEVANCE_GAIN;
    let token_gain = prev.dev.mean_tokens > 0.0
        && next.dev.mean_tokens <= prev.dev.mean_tokens * (1.0 - MIN_TOKEN_REDUCTION_RATIO);

    if !(accuracy_gain || relevance_gain)
        && prev.held_out.mean_tokens > 0.0
        && next.held_out.mean_tokens
            > prev.held_out.mean_tokens * (1.0 + MAX_HELD_OUT_TOKEN_GROWTH_RATIO) + METRIC_EPS
    {
        return Err(format!(
            "held-out mean_tokens regressed without accuracy/relevance gain: {:.2} -> {:.2}",
            prev.held_out.mean_tokens, next.held_out.mean_tokens
        ));
    }

    if accuracy_gain {
        Ok(format!(
            "verified dev accuracy gain without held-out regression (recall@5 {:.4}->{:.4}, exact@1 {:.4}->{:.4})",
            prev.dev.recall_at_5, next.dev.recall_at_5, prev.dev.exact_at_1, next.dev.exact_at_1
        ))
    } else if relevance_gain {
        Ok(format!(
            "verified dev relevance gain without held-out regression (MRR {:.4}->{:.4}, NDCG@5 {:.4}->{:.4})",
            prev.dev.mrr, next.dev.mrr, prev.dev.ndcg_at_5, next.dev.ndcg_at_5
        ))
    } else if token_gain {
        Ok(format!(
            "verified dev token efficiency gain without accuracy/relevance regression (mean_tokens {:.1}->{:.1})",
            prev.dev.mean_tokens, next.dev.mean_tokens
        ))
    } else {
        Err("no measurable dev accuracy, relevance, or token efficiency gain".to_owned())
    }
}

/// Analyze bounded search telemetry and emit only generalizable structural candidates.
pub fn analyze_observations(
    events: &[SearchTelemetryEvent],
    min_events: usize,
) -> Vec<CandidateProposal> {
    if events.len() < min_events.max(1) {
        return Vec::new();
    }

    let mut candidates = Vec::new();

    // 1. High zero-hit rate across distinct queries -> tokenization or symbol extraction gap.
    let zero_hit_events: Vec<&SearchTelemetryEvent> =
        events.iter().filter(|e| e.zero_hit).collect();
    let zero_hit_queries: BTreeSet<&str> =
        zero_hit_events.iter().map(|e| e.query.as_str()).collect();
    if zero_hit_queries.len() >= 2 && zero_hit_events.len() * 4 >= events.len() {
        candidates.push(CandidateProposal {
            category: ImprovementCategory::Tokenization,
            signal_key: "high_zero_hit_rate".to_owned(),
            title: "Improve general tokenization and symbol extraction for zero-hit queries"
                .to_owned(),
            summary: "Accumulated telemetry shows a high zero-hit rate across distinct queries. Investigate general identifier splitting, language extraction coverage, or ontology synonym indexing."
                .to_owned(),
            distinct_queries: zero_hit_queries.len(),
            evidence_count: zero_hit_events.len(),
            held_out_delta: None,
            overfit_flags: Vec::new(),
            primary_evidence: vec![format!(
                "telemetry:{}/{} zero-hit events across {} distinct queries",
                zero_hit_events.len(),
                events.len(),
                zero_hit_queries.len()
            )],
        });
    }

    // 2. Frequent soft-AND fallback across distinct queries -> multi-term ranking improvement.
    let soft_events: Vec<&SearchTelemetryEvent> =
        events.iter().filter(|e| e.used_soft_fallback).collect();
    let soft_queries: BTreeSet<&str> = soft_events.iter().map(|e| e.query.as_str()).collect();
    if soft_queries.len() >= 2 && soft_events.len() * 5 >= events.len() {
        candidates.push(CandidateProposal {
            category: ImprovementCategory::Ranking,
            signal_key: "high_soft_fallback_rate".to_owned(),
            title: "Improve multi-term ranking weights to reduce soft-AND fallbacks".to_owned(),
            summary: "Multiple distinct multi-term queries fell back to soft-AND matching. Evaluate general term-weighting and cross-field scoring improvements without query-specific rules."
                .to_owned(),
            distinct_queries: soft_queries.len(),
            evidence_count: soft_events.len(),
            held_out_delta: None,
            overfit_flags: Vec::new(),
            primary_evidence: vec![format!(
                "telemetry:{}/{} soft-AND fallback events across {} distinct queries",
                soft_events.len(),
                events.len(),
                soft_queries.len()
            )],
        });
    }

    // 3. Repeated query refinements -> ranking precision or skill guidance gap.
    let ref_events: Vec<&SearchTelemetryEvent> =
        events.iter().filter(|e| e.refinement_of_previous).collect();
    let ref_queries: BTreeSet<&str> = ref_events.iter().map(|e| e.query.as_str()).collect();
    if ref_queries.len() >= 2 && ref_events.len() * 4 >= events.len() {
        candidates.push(CandidateProposal {
            category: ImprovementCategory::SkillGuidance,
            signal_key: "high_refinement_rate".to_owned(),
            title: "Reduce repeated search refinements through clearer ranking and skill guidance"
                .to_owned(),
            summary: "Operators and agents frequently refined queries within the refinement window. Check general result formatting, filter discoverability, and search skill guidance."
                .to_owned(),
            distinct_queries: ref_queries.len(),
            evidence_count: ref_events.len(),
            held_out_delta: None,
            overfit_flags: Vec::new(),
            primary_evidence: vec![format!(
                "telemetry:{}/{} refinement events across {} distinct queries",
                ref_events.len(),
                events.len(),
                ref_queries.len()
            )],
        });
    }

    // 4. High average token footprint on compact searches -> token-budgeting opportunity.
    let heavy_events: Vec<&SearchTelemetryEvent> = events
        .iter()
        .filter(|e| !e.filters.excerpt && e.estimated_tokens > 400)
        .collect();
    let heavy_queries: BTreeSet<&str> = heavy_events.iter().map(|e| e.query.as_str()).collect();
    if heavy_queries.len() >= 2 && heavy_events.len() * 5 >= events.len() {
        candidates.push(CandidateProposal {
            category: ImprovementCategory::TokenBudgeting,
            signal_key: "high_compact_token_footprint".to_owned(),
            title: "Tighten compact search output token budget without losing recall".to_owned(),
            summary: "Compact (no-excerpt) searches exceeded 400 estimated tokens across multiple distinct queries. Evaluate general line-budgeting and deduplication rules."
                .to_owned(),
            distinct_queries: heavy_queries.len(),
            evidence_count: heavy_events.len(),
            held_out_delta: None,
            overfit_flags: Vec::new(),
            primary_evidence: vec![format!(
                "telemetry:{}/{} high-token compact events across {} distinct queries",
                heavy_events.len(),
                events.len(),
                heavy_queries.len()
            )],
        });
    }

    candidates
}

/// Build a ticket draft carrying anti-overfitting rules, mandatory proof requirements, and published benchmark update rules.
pub fn format_improvement_ticket(candidate: &CandidateProposal, commit_sha: &str) -> TicketDraft {
    let fingerprint = format!(
        "[code-search-improver:{}:{}]",
        candidate.category.as_str(),
        candidate.signal_key
    );
    let requirements = TicketProofRequirements::default();
    let mut description = String::new();
    let _ = writeln!(description, "{fingerprint}\n");
    let _ = writeln!(description, "{}", candidate.summary);
    let _ = writeln!(description, "\n## Primary evidence\n");
    let _ = writeln!(description, "- Base commit: `{commit_sha}`");
    let _ = writeln!(description, "- Category: `{}`", candidate.category.as_str());
    let _ = writeln!(
        description,
        "- Distinct queries observed: {}",
        candidate.distinct_queries
    );
    let _ = writeln!(
        description,
        "- Evidence count: {}",
        candidate.evidence_count
    );
    for ev in &candidate.primary_evidence {
        let _ = writeln!(description, "- {ev}");
    }
    let _ = writeln!(description, "\n## Anti-overfitting constraint\n");
    let _ = writeln!(
        description,
        "- Only apply generalizable changes to ranking, tokenization, symbol extraction, ontology modeling, token budgeting, or skills."
    );
    let _ = writeln!(
        description,
        "- Do not add dataset-specific hacks, query memorization, or repository-specific special cases."
    );
    let _ = writeln!(description, "\n## Mandatory proof gate\n");
    let _ = writeln!(
        description,
        "- Provide reproducible before/after measurements proving measurable gain in accuracy, relevance, or token efficiency."
    );
    let _ = writeln!(
        description,
        "- Confirm zero regression on the held-out generalization query set."
    );
    let _ = writeln!(description, "\n## Mandatory published benchmark update\n");
    let _ = writeln!(
        description,
        "- Re-run `{}` on the final commit.",
        requirements.benchmark_command
    );
    let _ = writeln!(
        description,
        "- Update `{PUBLISHED_BENCHMARK_JSON}` and `{PUBLISHED_BENCHMARK_MD}` in the same PR."
    );
    let _ = writeln!(
        description,
        "- Preserve previous commit-tagged rows in the progression history table so gains and regressions remain auditable in Git."
    );

    TicketDraft {
        fingerprint,
        category: candidate.category,
        title: candidate.title.clone(),
        description,
        requirements,
        proof: None,
    }
}

/// Detect duplicate existing tickets using exact fingerprint match or normalized title Jaccard similarity >= 0.75.
pub fn is_duplicate_ticket(draft: &TicketDraft, existing: &[ExistingTicketSummary]) -> bool {
    let draft_tokens: BTreeSet<String> = split_identifier(&draft.title).into_iter().collect();
    for ticket in existing {
        if let Some(desc) = &ticket.description
            && desc.contains(&draft.fingerprint)
        {
            return true;
        }
        let other_tokens: BTreeSet<String> = split_identifier(&ticket.title).into_iter().collect();
        if draft_tokens.is_empty() || other_tokens.is_empty() {
            continue;
        }
        let intersection = draft_tokens.intersection(&other_tokens).count();
        let union = draft_tokens.union(&other_tokens).count();
        if union > 0 && (intersection as f64) / (union as f64) >= 0.75 {
            return true;
        }
    }
    false
}

/// Apply one improver cycle outcome to the persistent convergence state.
///
/// Triggers automatic dual shutoff (disabling both telemetry and the improver) when
/// consecutive no-improvement runs reach `config.no_improvement_threshold` (default 6).
pub fn apply_run_outcome(
    state: &mut RuntimeState,
    config: &ImproverConfig,
    outcome: ImproverRunOutcome,
    timestamp_unix: u64,
    reason: &str,
) -> ConvergenceTransition {
    let threshold = config.no_improvement_threshold.max(1);
    state.convergence.total_runs = state.convergence.total_runs.saturating_add(1);
    state.convergence.last_run_at_unix = Some(timestamp_unix);
    state.convergence.last_outcome = Some(match outcome {
        ImproverRunOutcome::VerifiedImprovement => "verified_improvement".to_owned(),
        ImproverRunOutcome::NoImprovement => "no_improvement".to_owned(),
        ImproverRunOutcome::RejectedOverfit => "rejected_overfit".to_owned(),
    });

    let mut triggered_shutoff = false;
    match outcome {
        ImproverRunOutcome::VerifiedImprovement => {
            state.convergence.consecutive_no_improvement = 0;
            state.convergence.total_improvements =
                state.convergence.total_improvements.saturating_add(1);
            state
                .convergence
                .push_audit(timestamp_unix, "improvement_reset", reason);
        }
        ImproverRunOutcome::NoImprovement | ImproverRunOutcome::RejectedOverfit => {
            state.convergence.consecutive_no_improvement = state
                .convergence
                .consecutive_no_improvement
                .saturating_add(1);
            if state.convergence.consecutive_no_improvement >= threshold
                && !state.convergence.converged
            {
                state.convergence.converged = true;
                state.convergence.auto_disabled_at_unix = Some(timestamp_unix);
                state.telemetry_enabled_override = Some(false);
                state.improver_enabled_override = Some(false);
                triggered_shutoff = true;
                state
                    .convergence
                    .push_audit(timestamp_unix, "dual_shutoff", reason);
            } else {
                state
                    .convergence
                    .push_audit(timestamp_unix, "no_improvement", reason);
            }
        }
    }

    ConvergenceTransition {
        outcome,
        consecutive_no_improvement: state.convergence.consecutive_no_improvement,
        threshold,
        converged: state.convergence.converged,
        triggered_shutoff,
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::path::Path;
    use std::process::Command;

    use super::*;
    use crate::benchmark::PublishedBenchmarkReport;
    use crate::telemetry::{
        CodeSearchConfig, StateLoad, effective_improver_enabled, load_state_checked, lock_path_for,
        parse_env_bool, read_telemetry_events, save_state, unix_now, with_file_lock,
    };

    const MAX_LIST_PAGES: usize = 100;

    pub trait TicketClient {
        fn list_existing(&self) -> Result<Vec<ExistingTicketSummary>, String>;
        fn file_ticket(
            &self,
            draft: &TicketDraft,
            parent: Option<&str>,
            idempotency_key: &str,
        ) -> Result<String, String>;
    }

    pub struct TixCliClient {
        pub tix_bin: String,
    }

    impl Default for TixCliClient {
        fn default() -> Self {
            Self {
                tix_bin: std::env::var("TIXOLOGY_TURN_BINARY").unwrap_or_else(|_| "tix".to_owned()),
            }
        }
    }

    /// Parse a single JSON page returned by `tix list --json`, failing closed on malformed or incomplete schemas.
    pub fn parse_list_page(
        bytes: &[u8],
    ) -> Result<(Vec<ExistingTicketSummary>, Option<String>), String> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| format!("parse tix list json: {e}"))?;
        let items = value
            .get("items")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "tix list response missing 'items' array".to_owned())?;
        let mut out = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("tix list item {idx} missing non-empty string 'id'"))?
                .to_owned();
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    item.get("document")
                        .and_then(|d| d.get("title"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                })
                .ok_or_else(|| format!("tix list item {idx} missing non-empty string 'title'"))?
                .to_owned();
            let description = item
                .get("document")
                .and_then(|d| d.get("description"))
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            out.push(ExistingTicketSummary {
                id,
                title,
                description,
            });
        }
        let next_cursor = match value.get("next_cursor") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) if s.is_empty() => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(other) => {
                return Err(format!(
                    "tix list response has invalid 'next_cursor': {other}"
                ));
            }
        };
        Ok((out, next_cursor))
    }

    impl TicketClient for TixCliClient {
        fn list_existing(&self) -> Result<Vec<ExistingTicketSummary>, String> {
            let mut out = Vec::new();
            let mut cursor: Option<String> = None;
            for _ in 0..MAX_LIST_PAGES {
                let mut cmd = Command::new(&self.tix_bin);
                cmd.args(["list", "--json", "--limit", "100", "--include-completed"]);
                if let Some(c) = &cursor {
                    cmd.args(["--cursor", c]);
                }
                let output = cmd.output().map_err(|e| format!("run tix list: {e}"))?;
                if !output.status.success() {
                    return Err(format!(
                        "tix list failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                let (items, next_cursor) = parse_list_page(&output.stdout)?;
                out.extend(items);
                match next_cursor {
                    Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                        return Err(format!(
                            "tix list pagination stalled at repeated cursor '{next}'"
                        ));
                    }
                    Some(next) => {
                        cursor = Some(next);
                    }
                    None => return Ok(out),
                }
            }
            Err(format!(
                "tix list pagination did not finish within {MAX_LIST_PAGES} pages"
            ))
        }

        fn file_ticket(
            &self,
            draft: &TicketDraft,
            parent: Option<&str>,
            idempotency_key: &str,
        ) -> Result<String, String> {
            let mut cmd = Command::new(&self.tix_bin);
            cmd.args([
                "add",
                &draft.title,
                "--kind",
                "task",
                "--description",
                &draft.description,
                "--idempotency-key",
                idempotency_key,
            ]);
            if let Some(parent_id) = parent {
                cmd.args(["--parent", parent_id]);
            }
            let output = cmd.output().map_err(|e| format!("run tix add: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "tix add failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        }
    }

    /// Compute a canonical SHA-256 fingerprint of benchmark workload and query/category counts.
    pub fn compute_workload_hash(report: &PublishedBenchmarkReport) -> String {
        let mut canonical = String::new();
        let w = &report.latest.workload;
        let _ = writeln!(
            canonical,
            "workload:dev={},held_out={},unified={},warm_rounds={}",
            w.dev_queries, w.held_out_queries, w.unified_queries, w.warm_rounds
        );
        for (tool, summary) in &report.latest.dev {
            let _ = writeln!(
                canonical,
                "dev:{tool}:q={},pos={},neg={}",
                summary.queries, summary.positive_queries, summary.negative_queries
            );
        }
        for (tool, summary) in &report.latest.held_out {
            let _ = writeln!(
                canonical,
                "held_out:{tool}:q={},pos={},neg={}",
                summary.queries, summary.positive_queries, summary.negative_queries
            );
        }
        for (category, tools) in &report.latest.categories {
            for (tool, summary) in tools {
                let _ = writeln!(canonical, "cat:{category}:{tool}:q={}", summary.queries);
            }
        }
        for (host, summary) in &report.latest.unified_hosts {
            let _ = writeln!(
                canonical,
                "host:{host}:q={},pos={},neg={}",
                summary.queries, summary.positive_queries, summary.negative_queries
            );
        }
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }

    pub fn benchmark_snapshot_from_file(path: &Path) -> Option<BenchmarkSnapshot> {
        let raw = std::fs::read_to_string(path).ok()?;
        let report: PublishedBenchmarkReport = serde_json::from_str(&raw).ok()?;
        let workload_hash = compute_workload_hash(&report);
        let tix_dev = report.latest.dev.get("tix")?;
        let tix_held = report.latest.held_out.get("tix")?;
        Some(BenchmarkSnapshot {
            commit_sha: report.latest.commit_sha,
            workload_hash: Some(workload_hash),
            dev: SplitMetrics {
                exact_at_1: tix_dev.exact_at_1,
                exact_at_5: tix_dev.exact_at_5,
                recall_at_5: tix_dev.recall_at_5,
                mrr: tix_dev.mrr,
                ndcg_at_5: tix_dev.ndcg_at_5,
                true_negative_rate: tix_dev.true_negative_rate,
                mean_tokens: tix_dev.mean_estimated_tokens,
            },
            held_out: SplitMetrics {
                exact_at_1: tix_held.exact_at_1,
                exact_at_5: tix_held.exact_at_5,
                recall_at_5: tix_held.recall_at_5,
                mrr: tix_held.mrr,
                ndcg_at_5: tix_held.ndcg_at_5,
                true_negative_rate: tix_held.true_negative_rate,
                mean_tokens: tix_held.mean_estimated_tokens,
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_improver_cycle_inner(
        config: &CodeSearchConfig,
        state_path: &Path,
        telemetry_path: &Path,
        benchmark_path: Option<&Path>,
        commit_sha: &str,
        dry_run: bool,
        no_file: bool,
        parent: Option<&str>,
        client: Option<&dyn TicketClient>,
    ) -> Result<ImproverCycleReport, String> {
        let loaded = load_state_checked(state_path);
        let mut state = match loaded {
            StateLoad::Corrupt(reason) => {
                return Err(format!(
                    "corrupt state file {} ({reason}); improver is disabled and refusing to overwrite — run `tix code improver reset` to replace it",
                    state_path.display()
                ));
            }
            StateLoad::Missing => RuntimeState::default(),
            StateLoad::Loaded(s) => *s,
        };
        let env_override = parse_env_bool("TIX_CODE_SEARCH_IMPROVER");

        if state.convergence.converged {
            return Ok(ImproverCycleReport {
                status: "converged_disabled".to_owned(),
                telemetry_events_analyzed: 0,
                candidates_found: 0,
                rejected_overfit: Vec::new(),
                unproven_held_out: Vec::new(),
                skipped_duplicates: Vec::new(),
                drafted_tickets: Vec::new(),
                filed_tickets: Vec::new(),
                filing_errors: Vec::new(),
                outcome: ImproverRunOutcome::NoImprovement,
                consecutive_no_improvement: state.convergence.consecutive_no_improvement,
                threshold: config.improver.no_improvement_threshold.max(1),
                converged: true,
            });
        }
        if !effective_improver_enabled(config, &state, env_override) {
            return Ok(ImproverCycleReport {
                status: "disabled".to_owned(),
                telemetry_events_analyzed: 0,
                candidates_found: 0,
                rejected_overfit: Vec::new(),
                unproven_held_out: Vec::new(),
                skipped_duplicates: Vec::new(),
                drafted_tickets: Vec::new(),
                filed_tickets: Vec::new(),
                filing_errors: Vec::new(),
                outcome: ImproverRunOutcome::NoImprovement,
                consecutive_no_improvement: state.convergence.consecutive_no_improvement,
                threshold: config.improver.no_improvement_threshold.max(1),
                converged: false,
            });
        }

        let events = read_telemetry_events(telemetry_path, config.telemetry.max_events)?;
        let observed_queries: Vec<String> = events.iter().map(|e| e.query.clone()).collect();
        let candidates = analyze_observations(&events, config.improver.min_telemetry_events);
        let mut rejected_overfit = Vec::new();
        let mut unproven_held_out = Vec::new();
        let mut skipped_duplicates = Vec::new();
        let mut drafted_tickets = Vec::new();
        let mut filed_tickets = Vec::new();
        let mut filing_errors = Vec::new();

        let skip_filing = dry_run || no_file;
        let existing_opt = if !skip_filing {
            match client {
                Some(c) => match c.list_existing() {
                    Ok(list) => Some(list),
                    Err(err) => {
                        filing_errors
                            .push(format!("list_existing failed (skipping filing): {err}"));
                        None
                    }
                },
                None => Some(Vec::new()),
            }
        } else {
            Some(Vec::new())
        };

        for candidate in &candidates {
            if drafted_tickets.len() >= config.improver.max_tickets_per_run {
                break;
            }
            match evaluate_generalizability_with_queries(candidate, &observed_queries) {
                GeneralizabilityVerdict::RejectedOverfit(reason) => {
                    rejected_overfit.push(format!("{}: {reason}", candidate.signal_key));
                    continue;
                }
                GeneralizabilityVerdict::UnprovenHeldOut(reason) => {
                    unproven_held_out.push(format!("{}: {reason}", candidate.signal_key));
                }
                GeneralizabilityVerdict::Generalizable => {}
            }
            let draft = format_improvement_ticket(candidate, commit_sha);
            validate_ticket_requirements(&draft.requirements)?;
            if let Some(proof) = &draft.proof {
                validate_proof_gate(proof)?;
            }
            if let Some(existing) = &existing_opt
                && is_duplicate_ticket(&draft, existing)
            {
                skipped_duplicates.push(draft.fingerprint);
                continue;
            }
            drafted_tickets.push(draft.title.clone());
            if !skip_filing
                && let Some(existing) = &existing_opt
                && let Some(c) = client
            {
                let _ = existing;
                let key = ticket_idempotency_key(
                    candidate.category,
                    &candidate.signal_key,
                    &draft.description,
                );
                match c.file_ticket(&draft, parent, &key) {
                    Ok(result) => filed_tickets.push(result),
                    Err(err) => filing_errors.push(format!("{}: {err}", candidate.signal_key)),
                }
            }
        }

        let mut verified_improvement = false;
        let mut improvement_reason: Option<String> = None;
        if let Some(bp) = benchmark_path
            && let Some(next_snap) = benchmark_snapshot_from_file(bp)
        {
            let mut should_update_baseline = false;
            match &state.convergence.last_benchmark_snapshot {
                None => {
                    // (a) No baseline exists yet.
                    should_update_baseline = true;
                }
                Some(prev_snap) if prev_snap.workload_hash != next_snap.workload_hash => {
                    // (b) Workload changed: re-baseline cleanly without claiming improvement.
                    improvement_reason = Some(
                        "benchmark workload changed; re-baselined without claiming improvement"
                            .to_owned(),
                    );
                    should_update_baseline = true;
                }
                Some(prev_snap) if prev_snap.commit_sha != next_snap.commit_sha => {
                    match evaluate_benchmark_improvement(prev_snap, &next_snap) {
                        Ok(reason) => {
                            // (c) Verified improvement: promote candidate to new best baseline.
                            verified_improvement = true;
                            improvement_reason = Some(reason);
                            should_update_baseline = true;
                        }
                        Err(err) => {
                            // Keep best accepted baseline; never downgrade on regression.
                            improvement_reason = Some(err);
                        }
                    }
                }
                Some(_) => {}
            }
            if !dry_run && should_update_baseline {
                state.convergence.last_benchmark_commit = Some(next_snap.commit_sha.clone());
                state.convergence.last_benchmark_snapshot = Some(next_snap);
            }
        }

        let outcome = if verified_improvement {
            ImproverRunOutcome::VerifiedImprovement
        } else if !rejected_overfit.is_empty() && drafted_tickets.is_empty() {
            ImproverRunOutcome::RejectedOverfit
        } else {
            ImproverRunOutcome::NoImprovement
        };

        let reason = if let Some(r) = improvement_reason.as_deref() {
            r
        } else if !drafted_tickets.is_empty() {
            "drafted generalizable candidate(s); awaiting verified before/after improvement"
        } else if !rejected_overfit.is_empty() {
            "candidate(s) rejected by anti-overfitting gate"
        } else {
            "no verified generalizable improvement"
        };

        if dry_run {
            return Ok(ImproverCycleReport {
                status: "dry_run".to_owned(),
                telemetry_events_analyzed: events.len(),
                candidates_found: candidates.len(),
                rejected_overfit,
                unproven_held_out,
                skipped_duplicates,
                drafted_tickets,
                filed_tickets,
                filing_errors,
                outcome,
                consecutive_no_improvement: state.convergence.consecutive_no_improvement,
                threshold: config.improver.no_improvement_threshold.max(1),
                converged: state.convergence.converged,
            });
        }

        let transition =
            apply_run_outcome(&mut state, &config.improver, outcome, unix_now(), reason);
        save_state(state_path, &state)?;

        Ok(ImproverCycleReport {
            status: if transition.triggered_shutoff {
                "converged_shutoff".to_owned()
            } else {
                "ran".to_owned()
            },
            telemetry_events_analyzed: events.len(),
            candidates_found: candidates.len(),
            rejected_overfit,
            unproven_held_out,
            skipped_duplicates,
            drafted_tickets,
            filed_tickets,
            filing_errors,
            outcome,
            consecutive_no_improvement: transition.consecutive_no_improvement,
            threshold: transition.threshold,
            converged: transition.converged,
        })
    }

    /// Execute one Code Search Improver cycle with anti-overfitting, duplicate checks, proof gate, and dual shutoff.
    ///
    /// When `dry_run` is `true`, performs ZERO disk writes and ZERO state mutations.
    /// When `no_file` is `true` (and `dry_run` is `false`), persists convergence state without filing tickets.
    #[allow(clippy::too_many_arguments)]
    pub fn run_improver_cycle(
        config: &CodeSearchConfig,
        state_path: &Path,
        telemetry_path: &Path,
        benchmark_path: Option<&Path>,
        _repo_root: &Path,
        commit_sha: &str,
        dry_run: bool,
        no_file: bool,
        parent: Option<&str>,
        client: Option<&dyn TicketClient>,
    ) -> Result<ImproverCycleReport, String> {
        if dry_run {
            return run_improver_cycle_inner(
                config,
                state_path,
                telemetry_path,
                benchmark_path,
                commit_sha,
                true,
                no_file,
                parent,
                client,
            );
        }
        let lp = lock_path_for(state_path);
        with_file_lock(&lp, || {
            run_improver_cycle_inner(
                config,
                state_path,
                telemetry_path,
                benchmark_path,
                commit_sha,
                false,
                no_file,
                parent,
                client,
            )
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    TicketClient, TixCliClient, benchmark_snapshot_from_file, compute_workload_hash,
    parse_list_page, run_improver_cycle,
};
