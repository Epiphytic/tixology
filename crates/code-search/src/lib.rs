//! Fast, modular, WASM-compatible code and ontology search for Tixology.
//!
//! Default features are pure Rust and compile for `wasm32-unknown-unknown` so
//! `crates/domain` and `crates/dashboard-web` share tokenization, extraction,
//! ranking, and compact formatting logic with `crates/cli`.

pub mod benchmark;
pub mod extract;
pub mod format;
pub mod improver;
pub mod rank;
pub mod telemetry;
pub mod tokenize;

#[cfg(not(target_arch = "wasm32"))]
pub mod cache;

pub use extract::{Language, RecordKind, SearchRecord};
pub use format::{FormatOptions, render_json, render_text};
pub use rank::{
    DetailedSearchResult, KindFilter, QueryOptions, ScoreBreakdown, SearchHit, SearchResponse,
    SearchStatus, search_records, search_records_detailed,
};

#[cfg(not(target_arch = "wasm32"))]
pub use cache::{
    CacheStatus, cache_status, record_dirty_paths, search_workspace, search_workspace_detailed,
};
