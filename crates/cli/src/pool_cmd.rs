//! Thin CLI subcommands delegating native pool roster, held alias policy,
//! CAS scheduler guard, Slot 2 qualification, supervision, workflow
//! reconciliation, and custody preflight to `tixology-pool-ops`.

use std::{fs, path::PathBuf};

use serde_json::{Value, json};
use tixology_pool_ops::{
    builder_roster, fs_and_proc::now_unix_secs, held_alias_policy, rollout_and_custody,
    scheduler_guard, slot2_qualification, supervision, workflow_reconcile,
};

#[derive(clap::Subcommand)]
pub enum PoolCommand {
    /// Builder roster capacity and slot admission checks
    #[command(subcommand)]
    Roster(RosterCmd),
    /// Held-provider alias route and plugin tree digest checks
    #[command(subcommand)]
    HeldAlias(HeldAliasCmd),
    /// Legacy CAS scheduler guard checks
    #[command(subcommand)]
    SchedulerGuard(SchedulerGuardCmd),
    /// Slot 2 custody fence qualification
    #[command(subcommand)]
    Slot2(Slot2Cmd),
    /// Hourly pool supervision assessment and cycle reconciliation
    #[command(subcommand)]
    Supervise(SuperviseCmd),
    /// Frozen recovery-inventory workflow reconciliation (SQLite ledger)
    #[command(subcommand)]
    Reconcile(ReconcileCmd),
    /// Custody installer preflight and status summaries
    #[command(subcommand)]
    Custody(CustodyCmd),
}

#[derive(clap::Subcommand)]
pub enum RosterCmd {
    /// List admitted builder slots for a pool directory
    Slots { pool: PathBuf },
    /// Verify a specific slot directory is admitted by the pool roster
    Admit { pool: PathBuf, slot: PathBuf },
}

#[derive(clap::Subcommand)]
pub enum HeldAliasCmd {
    /// Compute the deterministic digest of a plugin directory (refuses bytecode)
    PluginDigest { plugin: PathBuf },
    /// Verify an installed held-alias route against its authorization and ledger
    VerifyRoute { pool: PathBuf, slot: PathBuf },
}

#[derive(clap::Subcommand)]
pub enum SchedulerGuardCmd {
    /// Check whether the legacy guardian owns a slot via CAS anchors
    Owns { slot: PathBuf },
    /// Check whether an approved canary slot is unblocked
    Shadow {
        #[arg(long)]
        rows: PathBuf,
        #[arg(long)]
        canary: u32,
    },
}

#[derive(clap::Subcommand)]
pub enum Slot2Cmd {
    /// Evaluate Slot 2 custody fence disjointness and quiescence
    Qualify {
        #[arg(long)]
        active_worktree: PathBuf,
        #[arg(long)]
        historical_worktree: PathBuf,
        #[arg(long)]
        active_slot_dir: PathBuf,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        outbox: Option<PathBuf>,
    },
}

#[derive(clap::Subcommand)]
pub enum SuperviseCmd {
    /// Assess a pool supervision snapshot JSON file
    Assess {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        now: Option<f64>,
    },
    /// Run a locked supervision cycle persisting private 0600 supervisor state
    Cycle {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        now: Option<f64>,
    },
}

#[derive(clap::Subcommand)]
pub enum ReconcileCmd {
    /// Scan one page of a frozen recovery inventory using a private 0600 SQLite ledger
    Scan {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        inventory_id: String,
        #[arg(long)]
        items: PathBuf,
        #[arg(long)]
        views: PathBuf,
        #[arg(long, default_value_t = 16)]
        page_size: usize,
        #[arg(long)]
        signer_scope: Option<String>,
        #[arg(long)]
        raw_digest: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum CustodyCmd {
    /// Run read-only custody preflight checks on a native pool directory
    Preflight { pool: PathBuf },
    /// Print pool status summary JSON
    Status { pool: PathBuf },
}

fn read_json(path: &PathBuf) -> Result<Value, (u8, String)> {
    let raw =
        fs::read_to_string(path).map_err(|_| (2, "cannot read input JSON file".to_owned()))?;
    serde_json::from_str(&raw).map_err(|_| (2, "invalid input JSON".to_owned()))
}

fn print_json(value: &Value) -> Result<(), (u8, String)> {
    let encoded =
        serde_json::to_string(value).map_err(|_| (1, "JSON serialization failed".to_owned()))?;
    println!("{encoded}");
    Ok(())
}

fn map_err(err: tixology_pool_ops::PoolOpsError) -> (u8, String) {
    (err.exit_code(), err.to_string())
}

impl PoolCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Roster(cmd) => match cmd {
                RosterCmd::Slots { pool } => {
                    let count = builder_roster::builder_count(pool).map_err(map_err)?;
                    let slots: Vec<String> = builder_roster::builder_slots(pool)
                        .map_err(map_err)?
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                    print_json(&json!({ "builder_capacity": count, "slots": slots }))
                }
                RosterCmd::Admit { pool, slot } => {
                    let num = builder_roster::admitted_slot(pool, slot).map_err(map_err)?;
                    print_json(&json!({ "admitted": true, "slot_number": num }))
                }
            },
            Self::HeldAlias(cmd) => match cmd {
                HeldAliasCmd::PluginDigest { plugin } => {
                    let digest = held_alias_policy::plugin_digest(plugin).map_err(map_err)?;
                    print_json(&json!({ "digest": digest }))
                }
                HeldAliasCmd::VerifyRoute { pool, slot } => {
                    let approval = held_alias_policy::verify_route(pool, slot).map_err(map_err)?;
                    print_json(&json!({ "verified": true, "approval": approval }))
                }
            },
            Self::SchedulerGuard(cmd) => match cmd {
                SchedulerGuardCmd::Owns { slot } => {
                    let owns = scheduler_guard::guardian_owns(slot);
                    print_json(&json!({ "guardian_owns": owns }))
                }
                SchedulerGuardCmd::Shadow { rows, canary } => {
                    let v = read_json(rows)?;
                    let list = v
                        .as_array()
                        .ok_or_else(|| (2, "rows must be a JSON array".to_owned()))?;
                    let selected = scheduler_guard::shadow(list, *canary).map_err(map_err)?;
                    print_json(&json!({ "selected": selected }))
                }
            },
            Self::Slot2(Slot2Cmd::Qualify {
                active_worktree,
                historical_worktree,
                active_slot_dir,
                owner,
                outbox,
            }) => {
                let report = slot2_qualification::qualify_fence(
                    active_worktree,
                    historical_worktree,
                    active_slot_dir,
                    owner,
                    outbox.as_deref(),
                );
                print_json(&report)
            }
            Self::Supervise(cmd) => match cmd {
                SuperviseCmd::Assess { snapshot, now } => {
                    let snap = read_json(snapshot)?;
                    let report = supervision::assess(&snap, *now).map_err(map_err)?;
                    print_json(&report)
                }
                SuperviseCmd::Cycle {
                    state_dir,
                    snapshot,
                    now,
                } => {
                    let snap = read_json(snapshot)?;
                    let ts = now.unwrap_or_else(now_unix_secs);
                    let report = supervision::run_cycle(state_dir, &snap, ts).map_err(map_err)?;
                    print_json(&report)
                }
            },
            Self::Reconcile(ReconcileCmd::Scan {
                ledger,
                origin,
                project,
                inventory_id,
                items,
                views,
                page_size,
                signer_scope,
                raw_digest,
            }) => {
                let items_v = read_json(items)?;
                let item_list = items_v
                    .as_array()
                    .ok_or_else(|| (2, "items must be a JSON array".to_owned()))?;
                let views_v = read_json(views)?;
                let views_map = views_v
                    .as_object()
                    .ok_or_else(|| (2, "views must be a JSON object".to_owned()))?;
                let page = workflow_reconcile::scan(
                    ledger,
                    origin,
                    project,
                    inventory_id,
                    item_list,
                    *page_size,
                    signer_scope.as_deref(),
                    raw_digest.as_deref(),
                    |task| Ok(views_map.get(task).filter(|v| !v.is_null()).cloned()),
                )
                .map_err(map_err)?;
                print_json(&page)
            }
            Self::Custody(cmd) => match cmd {
                CustodyCmd::Preflight { pool } => {
                    let report = rollout_and_custody::preflight_pool(pool).map_err(map_err)?;
                    let val = serde_json::to_value(report)
                        .map_err(|_| (1, "serialization failed".to_owned()))?;
                    print_json(&val)
                }
                CustodyCmd::Status { pool } => {
                    let status =
                        rollout_and_custody::summarize_pool_status(pool).map_err(map_err)?;
                    print_json(&status)
                }
            },
        }
    }
}
