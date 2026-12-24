//! Optional, self-stopping Code Search Improver analysis, anti-overfitting, and proof gates.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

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
    RejectedOverfit(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImprovementTicketProof {
    pub before_after_required: bool,
    pub held_out_non_regression_required: bool,
    pub updates_published_benchmark: bool,
    pub preserves_progression_history: bool,
    pub metrics_required: Vec<String>,
    pub benchmark_command: String,
}

impl Default for ImprovementTicketProof {
    fn default() -> Self {
        Self {
            before_after_required: true,
            held_out_non_regression_required: true,
            updates_published_benchmark: true,
            preserves_progression_history: true,
            metrics_required: vec![
                "accuracy (Recall@5 / Exact@5 / MRR)".to_owned(),
                "relevance (NDCG@5 / Precision@5 / true negative rate)".to_owned(),
                "token_efficiency (mean bytes / estimated tokens)".to_owned(),
            ],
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
    pub proof: ImprovementTicketProof,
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
    pub skipped_duplicates: Vec<String>,
    pub drafted_tickets: Vec<String>,
    pub filed_tickets: Vec<String>,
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

/// Evaluate whether a candidate proposal generalizes instead of overfitting.
pub fn evaluate_generalizability(candidate: &CandidateProposal) -> GeneralizabilityVerdict {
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
    )
    .to_ascii_lowercase();
    for phrase in OVERFIT_PHRASES {
        if combined.contains(phrase) {
            return GeneralizabilityVerdict::RejectedOverfit(format!(
                "contains prohibited non-generalizable pattern: '{phrase}'"
            ));
        }
    }
    GeneralizabilityVerdict::Generalizable
}

/// Enforce mandatory proof requirements on every search/ontology improvement ticket.
pub fn validate_proof_gate(proof: &ImprovementTicketProof) -> Result<(), String> {
    if !proof.before_after_required {
        return Err("missing mandatory reproducible before/after proof requirement".to_owned());
    }
    if !proof.held_out_non_regression_required {
        return Err("missing mandatory held-out non-regression proof requirement".to_owned());
    }
    if !proof.updates_published_benchmark {
        return Err(format!(
            "missing mandatory published benchmark update requirement ({PUBLISHED_BENCHMARK_JSON} and {PUBLISHED_BENCHMARK_MD})"
        ));
    }
    if !proof.preserves_progression_history {
        return Err("missing mandatory commit-tagged progression history requirement".to_owned());
    }
    if proof.metrics_required.is_empty() {
        return Err(
            "metrics_required must list accuracy, relevance, or token efficiency".to_owned(),
        );
    }
    if proof.benchmark_command.trim().is_empty() {
        return Err("benchmark_command must not be empty".to_owned());
    }
    Ok(())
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

/// Build a ticket draft carrying anti-overfitting rules, mandatory proof gate, and published benchmark update requirements.
pub fn format_improvement_ticket(candidate: &CandidateProposal, commit_sha: &str) -> TicketDraft {
    let fingerprint = format!(
        "[code-search-improver:{}:{}]",
        candidate.category.as_str(),
        candidate.signal_key
    );
    let proof = ImprovementTicketProof::default();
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
        "- Do not add dataset-specific hacks, query memorization, or Tixology-specific special cases."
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
        proof.benchmark_command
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
        proof,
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
        CodeSearchConfig, effective_improver_enabled, load_state, parse_env_bool,
        read_telemetry_events, save_state, unix_now,
    };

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

    impl TicketClient for TixCliClient {
        fn list_existing(&self) -> Result<Vec<ExistingTicketSummary>, String> {
            let output = Command::new(&self.tix_bin)
                .args(["list", "--json"])
                .output()
                .map_err(|e| format!("run tix list: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "tix list failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            let value: serde_json::Value =
                serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
            let items = value
                .get("items")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::new();
            for item in items {
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let title = item
                    .get("title")
                    .or_else(|| item.get("document").and_then(|d| d.get("title")))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let description = item
                    .get("document")
                    .and_then(|d| d.get("description"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                if !id.is_empty() && !title.is_empty() {
                    out.push(ExistingTicketSummary {
                        id,
                        title,
                        description,
                    });
                }
            }
            Ok(out)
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

    fn benchmark_score_from_file(path: &Path) -> Option<(String, u64)> {
        let raw = std::fs::read_to_string(path).ok()?;
        let report: PublishedBenchmarkReport = serde_json::from_str(&raw).ok()?;
        let tix_dev = report.latest.dev.get("tix")?;
        let tix_held = report.latest.held_out.get("tix")?;
        let composite = tix_dev.mrr + tix_dev.recall_at_5 + tix_held.mrr + tix_held.recall_at_5;
        Some((report.latest.commit_sha, composite.to_bits()))
    }

    /// Execute one Code Search Improver cycle with anti-overfitting, duplicate checks, proof gate, and dual shutoff.
    #[allow(clippy::too_many_arguments)]
    pub fn run_improver_cycle(
        config: &CodeSearchConfig,
        state_path: &Path,
        telemetry_path: &Path,
        benchmark_path: Option<&Path>,
        _repo_root: &Path,
        commit_sha: &str,
        verified_improvement_override: bool,
        no_file: bool,
        parent: Option<&str>,
        client: Option<&dyn TicketClient>,
    ) -> Result<ImproverCycleReport, String> {
        let mut state = load_state(state_path);
        let env_override = parse_env_bool("TIX_CODE_SEARCH_IMPROVER");

        if state.convergence.converged {
            return Ok(ImproverCycleReport {
                status: "converged_disabled".to_owned(),
                telemetry_events_analyzed: 0,
                candidates_found: 0,
                rejected_overfit: Vec::new(),
                skipped_duplicates: Vec::new(),
                drafted_tickets: Vec::new(),
                filed_tickets: Vec::new(),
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
                skipped_duplicates: Vec::new(),
                drafted_tickets: Vec::new(),
                filed_tickets: Vec::new(),
                outcome: ImproverRunOutcome::NoImprovement,
                consecutive_no_improvement: state.convergence.consecutive_no_improvement,
                threshold: config.improver.no_improvement_threshold.max(1),
                converged: false,
            });
        }

        let events = read_telemetry_events(telemetry_path, config.telemetry.max_events)?;
        let candidates = analyze_observations(&events, config.improver.min_telemetry_events);
        let mut rejected_overfit = Vec::new();
        let mut skipped_duplicates = Vec::new();
        let mut drafted_tickets = Vec::new();
        let mut filed_tickets = Vec::new();

        let existing = if !no_file {
            match client {
                Some(c) => c.list_existing().unwrap_or_default(),
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };

        for candidate in &candidates {
            if drafted_tickets.len() >= config.improver.max_tickets_per_run {
                break;
            }
            match evaluate_generalizability(candidate) {
                GeneralizabilityVerdict::RejectedOverfit(reason) => {
                    rejected_overfit.push(format!("{}: {reason}", candidate.signal_key));
                    continue;
                }
                GeneralizabilityVerdict::Generalizable => {}
            }
            let draft = format_improvement_ticket(candidate, commit_sha);
            validate_proof_gate(&draft.proof)?;
            if is_duplicate_ticket(&draft, &existing) {
                skipped_duplicates.push(draft.fingerprint);
                continue;
            }
            drafted_tickets.push(draft.title.clone());
            if !no_file && let Some(c) = client {
                let key = format!(
                    "code-search-improver-{}-{}",
                    candidate.category.as_str(),
                    candidate.signal_key
                );
                let result = c.file_ticket(&draft, parent, &key)?;
                filed_tickets.push(result);
            }
        }

        let mut verified_improvement = verified_improvement_override;
        if let Some(bp) = benchmark_path
            && let Some((bench_commit, bits)) = benchmark_score_from_file(bp)
        {
            let new_score = f64::from_bits(bits);
            if let Some(prev_bits) = state.convergence.last_benchmark_score_bits {
                let prev_score = f64::from_bits(prev_bits);
                if state.convergence.last_benchmark_commit.as_deref() != Some(bench_commit.as_str())
                    && new_score > prev_score + 1e-6
                {
                    verified_improvement = true;
                }
            }
            state.convergence.last_benchmark_commit = Some(bench_commit);
            state.convergence.last_benchmark_score_bits = Some(bits);
        }

        let outcome = if verified_improvement {
            ImproverRunOutcome::VerifiedImprovement
        } else if !rejected_overfit.is_empty() && drafted_tickets.is_empty() {
            ImproverRunOutcome::RejectedOverfit
        } else {
            ImproverRunOutcome::NoImprovement
        };

        let reason = if verified_improvement {
            "verified generalizable benchmark improvement"
        } else if !drafted_tickets.is_empty() {
            "drafted generalizable candidate(s); awaiting verified before/after improvement"
        } else if !rejected_overfit.is_empty() {
            "candidate(s) rejected by anti-overfitting gate"
        } else {
            "no verified generalizable improvement"
        };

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
            skipped_duplicates,
            drafted_tickets,
            filed_tickets,
            outcome,
            consecutive_no_improvement: transition.consecutive_no_improvement,
            threshold: transition.threshold,
            converged: transition.converged,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{TicketClient, TixCliClient, run_improver_cycle};
