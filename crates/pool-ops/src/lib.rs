//! Layer 2 native pool operations crate (`tixology-pool-ops`).
//!
//! Covers builder roster admission, held alias policy verification, CAS
//! scheduler guard checks, Slot 2 custody fence qualification, hourly pool
//! supervision and observer reconciliation, frozen-inventory workflow
//! reconciliation with a private SQLite ledger, and custody install preflight.

pub mod agent_doctor;
pub mod builder_roster;
pub mod custody_setup;
pub mod error;
pub mod fleet_orchestrator;
pub mod fs_and_proc;
pub mod held_alias_policy;
pub mod historical_activity_review;
pub mod hourly_watchdog;
pub mod migration;
pub mod retrospective_review;
pub mod review_artifact;
pub mod rollout_and_custody;
pub mod scheduler_guard;
pub mod slot2_qualification;
pub mod supervision;
pub mod workflow_reconcile;

pub use error::{PoolOpsError, PoolResult};
