//! Layer 2 native CI operations crate (`tixology-ci-ops`).
//!
//! Covers serial CI driver slots, shadow gates, GitHub PR event admission and
//! supersession, release versioning/prepare/publish helpers, `actions-to-tix`
//! conversion, image policy & concurrency control, and the three unified
//! `BridgePlugin` adapters (`github-events`, `beads-sync`, `queue-watcher`).

pub mod bridges;
pub mod ci_lock;
pub mod convert;
pub mod detached_integrator;
pub mod driver;
pub mod error;
pub mod event;
pub mod images;
pub mod migration;
pub mod process;
pub mod release;
pub mod release_agent;
pub mod release_bundle;
pub mod release_prepare;
pub mod release_publish;
pub mod release_statement;
pub mod review;
pub mod review_fix;
pub mod schemas;
pub mod statement;

pub use bridges::{
    beads_sync::{BeadsSyncBridge, register_beads_sync_plugin},
    github_events::{GithubEventsBridge, register_github_events_plugin},
    queue_watcher::{QueueWatcherBridge, register_queue_watcher_plugin},
    register_all_bridge_plugins,
};
pub use error::{CiOpsError, CiResult};
