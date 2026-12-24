//! Fast, modular, WASM-compatible code and ontology search for Tixology.
//!
//! Default features are pure Rust and compile for `wasm32-unknown-unknown` so
//! `crates/domain` and `crates/dashboard-web` share tokenization, extraction,
//! ranking, and compact formatting logic with `crates/cli`.

pub mod extract;
pub mod format;
pub mod rank;
pub mod tokenize;

#[cfg(not(target_arch = "wasm32"))]
pub mod cache;

pub use extract::{Language, RecordKind, SearchRecord};
pub use format::{FormatOptions, render_json, render_text};
pub use rank::{KindFilter, QueryOptions, SearchHit, SearchResponse, SearchStatus, search_records};

#[cfg(not(target_arch = "wasm32"))]
pub use cache::{CacheStatus, cache_status, record_dirty_paths, search_workspace};
