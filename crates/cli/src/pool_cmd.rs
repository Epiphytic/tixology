//! Thin CLI subcommands delegating native pool roster, held alias policy,
//! CAS scheduler guard, Slot 2 qualification, supervision, workflow
//! reconciliation, hourly watchdog, custody setup, historical activity review,
//! migration inventory/staging, retrospective review, and review artifact checks
//! to `tixology-pool-ops`.

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{Value, json};
use tixology_pool_ops::{
    builder_roster, custody_setup,
    fs_and_proc::{
        encode_py_canonical_json, encode_py_default_json, now_unix_secs, run_with_deadline_env,
    },
    held_alias_policy, historical_activity_review, hourly_watchdog, migration,
    retrospective_review, review_artifact, rollout_and_custody, scheduler_guard,
    slot2_qualification, supervision, workflow_reconcile,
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
    /// Hourly watchdog crontab preparation and launchd due-check
    #[command(subcommand)]
    Hourly(HourlyCmd),
    /// Frozen recovery-inventory workflow reconciliation (SQLite ledger)
    #[command(subcommand)]
    Reconcile(ReconcileCmd),
    /// Custody installer preflight, status summaries, and reviewer enrollment
    #[command(subcommand)]
    Custody(CustodyCmd),
    /// Offline historical outbox activity review (writes private 0600 proof)
    HistoricalReview {
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        outbox: PathBuf,
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        evidence_sha256: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Advisory custody migration inventory and staging
    #[command(subcommand)]
    Migration(MigrationCmd),
    /// Retrospective history snapshot analyzer
    #[command(subcommand)]
    Retrospective(RetrospectiveCmd),
    /// Implementation artifact branch and PR verification
    #[command(subcommand)]
    ReviewArtifact(ReviewArtifactCmd),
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
    /// Run full read-only Slot 2 custody fence qualification
    Qualify {
        destination_slot: u32,
        ticket: String,
        task_path: String,
        coordinator_sequence: i64,
        historical_generation: String,
        #[arg(long)]
        proof: bool,
        #[arg(long)]
        pool: Option<PathBuf>,
    },
    /// Standalone local Slot 2 fence check (directories, marker, and outbox binding)
    FenceCheck {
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
pub enum HourlyCmd {
    /// Prepare a crontab for the hourly verifier watchdog
    WatchdogCrontab {
        action: String,
        command: String,
        #[arg(long)]
        previous: Option<PathBuf>,
    },
    /// Kick the existing launchd entry when verification or a retry is due
    CronCheck {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        now: Option<f64>,
        #[arg(long, default_value = "/bin/launchctl")]
        launchctl: PathBuf,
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
    /// Enroll the coordinator-designated monitor principal in approved-external-proposers.json
    EnrollMonitor {
        role_directory: PathBuf,
        principal: String,
    },
    /// Install the native pool tix reviewer listener and enroll the designated monitor
    SetupPhase {
        review_root: PathBuf,
        listener_source: PathBuf,
        monitor_principal: String,
        #[arg(long)]
        patch: Option<PathBuf>,
    },
}

#[derive(clap::Subcommand)]
pub enum MigrationCmd {
    /// Produce advisory custody counts without reading keys or changing a slot
    Inventory {
        pool: PathBuf,
        #[arg(long)]
        shadow: Option<u32>,
    },
    /// Stage the reviewed guardian and launcher changes into a new private directory
    Stage {
        pool: PathBuf,
        target: PathBuf,
        #[arg(long)]
        scheduler_guard: Option<PathBuf>,
    },
    /// Transform guardian.py or launch.py source read from stdin
    Transform { name: String },
}

#[derive(clap::Subcommand)]
pub enum RetrospectiveCmd {
    /// Classify redacted retrospective history snapshots from stdin without write tools
    Review {
        #[arg(long)]
        reviewer_cmd: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum ReviewArtifactCmd {
    /// List permitted implementation branches for a ticket
    PermittedBranches {
        ticket: String,
        reviewer_dir: PathBuf,
    },
    /// Match a commit head to a single same-repository PR on an allowed branch
    SameRepositoryPr {
        head: String,
        ticket: String,
        reviewer_dir: PathBuf,
        #[arg(long)]
        pulls_json: Option<PathBuf>,
    },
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

fn find_repo_file(rel: &str) -> Option<PathBuf> {
    if let Ok(root) = std::env::var("TIXOLOGY_REPO_ROOT") {
        let p = PathBuf::from(root).join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors() {
            let p = ancestor.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            let p = ancestor.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn resolve_repo_file(explicit: Option<&Path>, rel: &str) -> Result<PathBuf, (u8, String)> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    find_repo_file(rel).ok_or_else(|| (2, format!("cannot locate {rel}; pass explicit path flag")))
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
            Self::Slot2(cmd) => match cmd {
                Slot2Cmd::Qualify {
                    destination_slot,
                    ticket,
                    task_path,
                    coordinator_sequence,
                    historical_generation,
                    proof,
                    pool,
                } => {
                    let report = slot2_qualification::qualify_cli(
                        *destination_slot,
                        ticket,
                        task_path,
                        *coordinator_sequence,
                        historical_generation,
                        *proof,
                        pool.as_deref(),
                    );
                    print_json(&report)
                }
                Slot2Cmd::FenceCheck {
                    active_worktree,
                    historical_worktree,
                    active_slot_dir,
                    owner,
                    outbox,
                } => {
                    let report = slot2_qualification::qualify_fence(
                        active_worktree,
                        historical_worktree,
                        active_slot_dir,
                        owner,
                        outbox.as_deref(),
                    );
                    print_json(&report)
                }
            },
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
            Self::Hourly(cmd) => match cmd {
                HourlyCmd::WatchdogCrontab {
                    action,
                    command,
                    previous,
                } => {
                    if !matches!(action.as_str(), "provision" | "upgrade" | "restore") {
                        return Err((
                            2,
                            "action must be provision, upgrade, or restore".to_owned(),
                        ));
                    }
                    if (action == "restore") != previous.is_some() {
                        return Err((2, "use --previous only for restore".to_owned()));
                    }
                    let cmd_bytes = command.as_bytes();
                    hourly_watchdog::validate_command(cmd_bytes).map_err(|e| (2, e.message))?;
                    let prev_bytes = match previous {
                        Some(p) => Some(fs::read(p).map_err(|e| (2, e.to_string()))?),
                        None => None,
                    };
                    let mut stdin_bytes = Vec::new();
                    std::io::stdin()
                        .read_to_end(&mut stdin_bytes)
                        .map_err(|e| (2, e.to_string()))?;
                    let out = hourly_watchdog::prepare(
                        action,
                        &stdin_bytes,
                        cmd_bytes,
                        prev_bytes.as_deref(),
                    )
                    .map_err(|e| (2, e.message))?;
                    std::io::stdout()
                        .write_all(&out)
                        .map_err(|e| (1, e.to_string()))?;
                    Ok(())
                }
                HourlyCmd::CronCheck {
                    state,
                    now,
                    launchctl,
                } => {
                    let ts = now.unwrap_or_else(now_unix_secs);
                    let _kicked =
                        hourly_watchdog::cron_check(state, ts, launchctl).map_err(map_err)?;
                    Ok(())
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
                CustodyCmd::EnrollMonitor {
                    role_directory,
                    principal,
                } => custody_setup::enroll_monitor(role_directory, principal).map_err(map_err),
                CustodyCmd::SetupPhase {
                    review_root,
                    listener_source,
                    monitor_principal,
                    patch,
                } => {
                    let patch_path = resolve_repo_file(
                        patch.as_deref(),
                        "deploy/native-pool/reviewer-intake.patch",
                    )?;
                    custody_setup::setup_phase(
                        review_root,
                        listener_source,
                        monitor_principal,
                        &patch_path,
                    )
                    .map_err(map_err)
                }
            },
            Self::HistoricalReview {
                pool,
                outbox,
                evidence,
                evidence_sha256,
                output,
            } => match historical_activity_review::review(
                pool,
                outbox,
                evidence,
                evidence_sha256,
                output,
            ) {
                Ok(digest) => {
                    println!("{digest}");
                    Ok(())
                }
                Err(err) if err.code == "refused" => Err((
                    1,
                    format!("Historical activity review refused: {}", err.message),
                )),
                Err(_) => Err((1, "Historical activity review refused.".to_owned())),
            },
            Self::Migration(cmd) => match cmd {
                MigrationCmd::Inventory { pool, shadow } => {
                    let (report, shadow_res) =
                        migration::inventory_pool(pool, *shadow).map_err(|e| (1, e.message))?;
                    println!("{}", encode_py_canonical_json(&report));
                    if let Some(s) = shadow_res {
                        println!("{}", encode_py_canonical_json(&s));
                    }
                    Ok(())
                }
                MigrationCmd::Stage {
                    pool,
                    target,
                    scheduler_guard,
                } => {
                    let guard_path = resolve_repo_file(
                        scheduler_guard.as_deref(),
                        "integrations/native-pool/scheduler_guard.py",
                    )?;
                    let staged = migration::stage(pool, target, &guard_path).map_err(map_err)?;
                    for (digest, name) in staged {
                        println!("{digest} {name}");
                    }
                    Ok(())
                }
                MigrationCmd::Transform { name } => {
                    let mut source = String::new();
                    std::io::stdin()
                        .read_to_string(&mut source)
                        .map_err(|e| (2, e.to_string()))?;
                    let out = migration::transform(name, &source).map_err(|e| (2, e.message))?;
                    std::io::stdout()
                        .write_all(out.as_bytes())
                        .map_err(|e| (1, e.to_string()))?;
                    Ok(())
                }
            },
            Self::Retrospective(RetrospectiveCmd::Review { reviewer_cmd }) => {
                let mut raw = String::new();
                std::io::stdin().read_to_string(&mut raw).map_err(|_| {
                    (
                        1,
                        "Invalid snapshots or unavailable reviewer. No report produced.".to_owned(),
                    )
                })?;
                let mut snapshots = Vec::new();
                for line in raw.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let val: Value = serde_json::from_str(line).map_err(|_| {
                        (
                            1,
                            "Invalid snapshots or unavailable reviewer. No report produced."
                                .to_owned(),
                        )
                    })?;
                    snapshots.push(val);
                }
                let result = retrospective_review::analyze_with(&snapshots, |prompt| {
                    let cmd_str = reviewer_cmd.as_deref().ok_or_else(|| {
                        tixology_pool_ops::PoolOpsError::new(
                            "reviewer_unavailable",
                            "reviewer unavailable",
                        )
                    })?;
                    let out = run_with_deadline_env(
                        "sh",
                        &["-c".to_owned(), cmd_str.to_owned()],
                        None,
                        None,
                        false,
                        Some(prompt),
                        Duration::from_secs(240),
                    )?;
                    if out.timed_out || out.status != 0 {
                        return Err(tixology_pool_ops::PoolOpsError::new(
                            "reviewer_unavailable",
                            "reviewer failed",
                        ));
                    }
                    Ok(out.stdout)
                })
                .map_err(|_| {
                    (
                        1,
                        "Invalid snapshots or unavailable reviewer. No report produced.".to_owned(),
                    )
                })?;
                println!("{}", encode_py_default_json(&result));
                Ok(())
            }
            Self::ReviewArtifact(cmd) => match cmd {
                ReviewArtifactCmd::PermittedBranches {
                    ticket,
                    reviewer_dir,
                } => {
                    let branches: Vec<String> =
                        review_artifact::permitted_branches(ticket, reviewer_dir)
                            .map_err(map_err)?
                            .into_iter()
                            .collect();
                    print_json(&json!({ "branches": branches }))
                }
                ReviewArtifactCmd::SameRepositoryPr {
                    head,
                    ticket,
                    reviewer_dir,
                    pulls_json,
                } => {
                    let branches = review_artifact::permitted_branches(ticket, reviewer_dir)
                        .map_err(map_err)?;
                    let pulls_val = match pulls_json {
                        Some(p) => read_json(p)?,
                        None => {
                            let out = run_with_deadline_env(
                                "gh",
                                &[
                                    "api".to_owned(),
                                    "--hostname".to_owned(),
                                    "github.com".to_owned(),
                                    format!("repos/{}/commits/{head}/pulls", review_artifact::SLUG),
                                ],
                                None,
                                None,
                                false,
                                None,
                                Duration::from_secs(30),
                            )
                            .map_err(map_err)?;
                            if out.timed_out || out.status != 0 {
                                return Err((1, "gh api failed".to_owned()));
                            }
                            serde_json::from_slice(&out.stdout)
                                .map_err(|_| (1, "invalid gh api JSON".to_owned()))?
                        }
                    };
                    let list = pulls_val
                        .as_array()
                        .ok_or_else(|| (2, "pulls must be a JSON array".to_owned()))?;
                    let matched = review_artifact::same_repository_pr(head, &branches, list)
                        .map_err(map_err)?;
                    match matched {
                        Some((number, branch, is_open)) => print_json(&json!({
                            "matched": true,
                            "number": number,
                            "branch": branch,
                            "is_open": is_open,
                        })),
                        None => print_json(&json!({ "matched": false })),
                    }
                }
            },
        }
    }
}
