//! Deterministic, corpus-independent ranking for code and ontology records.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    extract::{Language, RecordKind, SearchRecord, is_test_or_history_path},
    tokenize::{
        extract_repo_path, iri_local_name, is_stopword, split_identifier, text_has_token_match,
    },
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KindFilter {
    #[default]
    All,
    Symbol,
    File,
    Capability,
    Const,
    Static,
    Macro,
}

impl KindFilter {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "symbol" | "symbols" | "fn" => Some(Self::Symbol),
            "file" | "files" => Some(Self::File),
            "capability" | "capabilities" | "cap" => Some(Self::Capability),
            "const" => Some(Self::Const),
            "static" => Some(Self::Static),
            "macro" => Some(Self::Macro),
            _ => None,
        }
    }

    pub fn matches(self, kind: RecordKind) -> bool {
        match self {
            Self::All => true,
            Self::File => kind == RecordKind::File,
            Self::Const => kind == RecordKind::Const,
            Self::Static => kind == RecordKind::Static,
            Self::Macro => kind == RecordKind::Macro,
            Self::Capability => matches!(
                kind,
                RecordKind::Capability
                    | RecordKind::Decision
                    | RecordKind::PullRequest
                    | RecordKind::Change
            ),
            Self::Symbol => !matches!(
                kind,
                RecordKind::File
                    | RecordKind::Capability
                    | RecordKind::Decision
                    | RecordKind::PullRequest
                    | RecordKind::Change
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryOptions {
    pub query: String,
    pub lang: Option<Language>,
    pub path: Option<String>,
    pub kind: KindFilter,
    pub limit: usize,
    pub excerpt: bool,
    #[serde(default)]
    pub include_breakdown: bool,
}

impl QueryOptions {
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            lang: None,
            path: None,
            kind: KindFilter::All,
            limit: 8,
            excerpt: false,
            include_breakdown: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub term_score: u32,
    pub exact_name_bonus: u32,
    pub exact_qualified_bonus: u32,
    pub path_bonus: u32,
    pub phrase_bonus: u32,
    pub all_terms_bonus: u32,
    pub impl_bonus: u32,
    pub spec_bonus: u32,
    pub penalty: u32,
}

impl ScoreBreakdown {
    pub fn total(&self) -> u32 {
        self.term_score
            .saturating_add(self.exact_name_bonus)
            .saturating_add(self.exact_qualified_bonus)
            .saturating_add(self.path_bonus)
            .saturating_add(self.phrase_bonus)
            .saturating_add(self.all_terms_bonus)
            .saturating_add(self.impl_bonus)
            .saturating_add(self.spec_bonus)
            .saturating_sub(self.penalty)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedSearchResult {
    pub hits: Vec<SearchHit>,
    pub total_matches: usize,
    pub used_soft_fallback: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchStatus {
    Current,
    Stale,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub path: String,
    pub line: usize,
    pub end_line: usize,
    pub language: Language,
    pub kind: RecordKind,
    pub name: String,
    pub qualified_name: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub doc: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    pub score: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_breakdown: Option<ScoreBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub version: u8,
    pub status: SearchStatus,
    pub elapsed_ms: u64,
    pub indexed_files: usize,
    pub reparsed_files: usize,
    pub total_matches: usize,
    pub results: Vec<SearchHit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

struct PreparedQuery {
    raw_lower: String,
    repo_path: Option<String>,
    tokens: Vec<String>,
    content_tokens: Vec<String>,
    wants_tests: bool,
    wants_history: bool,
}

impl PreparedQuery {
    fn from_raw(query: &str) -> Self {
        let raw_trimmed = query.trim();
        let raw_lower = raw_trimmed.to_ascii_lowercase();
        let repo_path = extract_repo_path(raw_trimmed).or_else(|| {
            let norm = raw_trimmed.strip_prefix("./").unwrap_or(raw_trimmed);
            (norm.contains('/') && !norm.contains(' ')).then(|| norm.to_owned())
        });
        let mut seen = BTreeSet::new();
        let tokens: Vec<String> = split_identifier(raw_trimmed)
            .into_iter()
            .filter(|t| seen.insert(t.clone()))
            .collect();
        let content_tokens: Vec<String> =
            tokens.iter().filter(|t| !is_stopword(t)).cloned().collect();
        let wants_tests = tokens
            .iter()
            .any(|t| matches!(t.as_str(), "test" | "tests" | "qa" | "fixture" | "fixtures"));
        let wants_history = tokens
            .iter()
            .any(|t| matches!(t.as_str(), "history" | "pr" | "decision"));
        Self {
            raw_lower,
            repo_path,
            tokens,
            content_tokens,
            wants_tests,
            wants_history,
        }
    }
}

/// Rank in-memory records deterministically against `options`.
pub fn search_records(records: &[SearchRecord], options: &QueryOptions) -> (Vec<SearchHit>, usize) {
    let detailed = search_records_detailed(records, options);
    (detailed.hits, detailed.total_matches)
}

/// Rank in-memory records and return soft-AND fallback status plus optional score breakdowns.
pub fn search_records_detailed(
    records: &[SearchRecord],
    options: &QueryOptions,
) -> DetailedSearchResult {
    let query = PreparedQuery::from_raw(&options.query);
    if query.tokens.is_empty() && query.raw_lower.is_empty() {
        return DetailedSearchResult {
            hits: Vec::new(),
            total_matches: 0,
            used_soft_fallback: false,
        };
    }
    let limit = options.limit.clamp(1, 100);
    let path_filter = options
        .path
        .as_deref()
        .map(|p| p.strip_prefix("./").unwrap_or(p));

    let mut strict = Vec::new();
    let mut soft = Vec::new();
    let active_tokens = if query.content_tokens.is_empty() {
        &query.tokens
    } else {
        &query.content_tokens
    };
    let min_soft = active_tokens.len().div_ceil(2).max(1);

    for rec in records {
        if let Some(lang) = options.lang
            && rec.language != lang
        {
            continue;
        }
        if !options.kind.matches(rec.kind) {
            continue;
        }
        if let Some(prefix) = path_filter
            && !rec.path.starts_with(prefix)
        {
            continue;
        }
        let (matched, breakdown) = score_record_breakdown(rec, &query, active_tokens);
        let score = breakdown.total();
        if matched == 0 || score == 0 {
            continue;
        }
        let hit = SearchHit {
            path: rec.path.clone(),
            line: rec.line,
            end_line: rec.end_line,
            language: rec.language,
            kind: rec.kind,
            name: rec.name.clone(),
            qualified_name: rec.qualified_name.clone(),
            signature: rec.signature.clone(),
            doc: rec.doc.clone(),
            capabilities: rec.capabilities.clone(),
            files: rec.files.clone(),
            score,
            score_breakdown: options.include_breakdown.then_some(breakdown),
            excerpt: None,
        };
        if matched == active_tokens.len() {
            strict.push(hit);
        } else if matched >= min_soft {
            soft.push(hit);
        }
    }

    let used_soft_fallback = strict.is_empty() && !soft.is_empty();
    let mut chosen = if !strict.is_empty() { strict } else { soft };
    chosen.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.name.cmp(&b.name))
    });
    let total_matches = chosen.len();
    chosen.truncate(limit);
    DetailedSearchResult {
        hits: chosen,
        total_matches,
        used_soft_fallback,
    }
}

fn score_record_breakdown(
    rec: &SearchRecord,
    q: &PreparedQuery,
    terms: &[String],
) -> (usize, ScoreBreakdown) {
    let mut bd = ScoreBreakdown::default();
    let mut matched = 0usize;

    for term in terms {
        let mut best: u32 = 0;
        if text_has_token_match(&rec.name, term) {
            best = best.max(60);
        } else if text_has_token_match(&rec.qualified_name, term) {
            best = best.max(48);
        } else if text_has_token_match(&rec.path, term)
            || rec.files.iter().any(|f| text_has_token_match(f, term))
        {
            best = best.max(40);
        } else if text_has_token_match(&rec.signature, term) {
            best = best.max(28);
        } else if rec
            .capabilities
            .iter()
            .any(|c| text_has_token_match(c, term))
        {
            best = best.max(24);
        } else if text_has_token_match(&rec.doc, term) {
            best = best.max(14);
        }
        if best > 0 {
            matched += 1;
            bd.term_score = bd.term_score.saturating_add(best);
        }
    }

    let base = rec.path.rsplit('/').next().unwrap_or(&rec.path);
    // Exact symbol name / basename / path prefix bonuses.
    let exact_name = rec.name.eq_ignore_ascii_case(&q.raw_lower);
    let exact_qual = rec.qualified_name.eq_ignore_ascii_case(&q.raw_lower)
        || iri_local_name(&rec.qualified_name).eq_ignore_ascii_case(&q.raw_lower);
    let exact_file = base.eq_ignore_ascii_case(&q.raw_lower)
        || q.repo_path
            .as_deref()
            .is_some_and(|p| rec.path.eq_ignore_ascii_case(p));
    let path_prefix_match = q.repo_path.as_deref().is_some_and(|p| {
        rec.path
            .get(..p.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(p))
    });
    let path_contains_match = q.raw_lower.len() >= 4
        && (rec.path.to_ascii_lowercase().contains(&q.raw_lower)
            || rec
                .files
                .iter()
                .any(|f| f.to_ascii_lowercase().contains(&q.raw_lower)));

    if exact_name {
        bd.exact_name_bonus = 400;
    } else if exact_qual {
        bd.exact_qualified_bonus = 320;
    }
    if exact_file {
        bd.path_bonus = if rec.kind == RecordKind::File {
            280
        } else {
            160
        };
    } else if path_prefix_match {
        bd.path_bonus = if rec.kind == RecordKind::File {
            180
        } else {
            110
        };
    } else if path_contains_match {
        bd.path_bonus = 80;
    }

    // Phrase match bonuses in signature / doc.
    if q.raw_lower.len() >= 4 && rec.signature.to_ascii_lowercase().contains(&q.raw_lower) {
        bd.phrase_bonus = 30;
    } else if q.raw_lower.len() >= 4 && rec.doc.to_ascii_lowercase().contains(&q.raw_lower) {
        bd.phrase_bonus = 12;
    }

    if matched == terms.len() && !terms.is_empty() {
        bd.all_terms_bonus = 100;
    }

    // Prefer implementation code and specification capabilities over tests/history.
    let is_impl = rec.path.contains("/src/")
        || rec.path.starts_with("src/")
        || rec.path.contains("/scripts/")
        || rec.path.starts_with("deploy/");
    let is_spec = rec.language == Language::Ontology
        && rec.kind == RecordKind::Capability
        && rec.path.starts_with("docs/ontology/specification");
    let is_test_or_hist = is_test_or_history_path(&rec.path);

    if is_impl && !matches!(rec.kind, RecordKind::File) {
        bd.impl_bonus = 45;
    } else if is_impl {
        bd.impl_bonus = 25;
    } else if is_spec {
        bd.spec_bonus = 40;
    } else if is_test_or_hist && !q.wants_tests && !q.wants_history {
        bd.penalty = bd.penalty.saturating_add(35);
    }

    // Keep primary code symbols ahead of raw Markdown prose when scores are close.
    if rec.language == Language::Markdown && !q.wants_history {
        bd.penalty = bd.penalty.saturating_add(20);
    }

    if matched == 0 && (exact_name || exact_file || path_prefix_match) {
        matched = 1;
    }
    (matched, bd)
}
