//! Thin CLI subcommands delegating native pool roster, held alias policy,
//! CAS scheduler guard, Slot 2 qualification, supervision, workflow
//! reconciliation, hourly watchdog, custody setup, historical activity review,
//! migration inventory/staging, retrospective review, and review artifact checks
//! to `tixology-pool-ops`.

use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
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
    /// Unified autonomous Fleet Orchestrator controller, telemetry, and broker (AAF-05)
    #[command(subcommand)]
    Fleet(Box<FleetCmd>),
}

#[derive(clap::Subcommand)]
pub enum FleetCmd {
    /// Resolve effective [listeners.fleet_orchestrator] configuration
    Resolve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        placement: Option<String>,
        #[arg(long)]
        builder_slots: Option<u32>,
        #[arg(long)]
        base_branch: Option<String>,
        #[arg(long)]
        broker_bind: Option<String>,
    },
    /// Verify a JSON grant list against AAF-01 Section 3.6 (orchestrator) or 3.1 (builder-slot)
    VerifyGrants {
        #[arg(long, value_parser = ["orchestrator", "builder-slot"])]
        role: String,
        #[arg(long)]
        grants: PathBuf,
    },
    /// Deterministically route queue work items JSON to fleet roles or fallback handlers
    Route {
        #[arg(long)]
        items: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        draining: bool,
        #[arg(long)]
        integrator_pubkey: Option<String>,
    },
    /// Print sanitized fleet status and queue metrics from a ledger state directory
    Status {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Request a graceful drain on a Fleet Orchestrator ledger
    Drain {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = "operator requested drain")]
        reason: String,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Resume work admission after a drain on a Fleet Orchestrator ledger
    Resume {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Reconcile a Fleet Orchestrator ledger against a signed snapshot JSON
    Reconcile {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        pool_root: Option<PathBuf>,
    },
    /// Idempotently ingest and optionally complete an AAF-03 RevocationHandoff JSON
    RevokeHandoff {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        handoff: PathBuf,
        #[arg(long)]
        mark_completed: bool,
    },
    /// Execute one config-driven orchestrator planning and reconciliation cycle
    Tick {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        pool_root: Option<PathBuf>,
    },
    /// Launch the authenticated AAF-05 push/PR broker and split CI issuer HTTP server
    Broker {
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
        #[arg(long)]
        bare_repo: PathBuf,
        #[arg(long)]
        enrollment: PathBuf,
        #[arg(long)]
        issuer_key_file: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Render or verify GitHub main-branch and v*-tag ruleset policy JSON
    VerifyRulesets {
        #[arg(long, default_value = "epiphytic/tixology")]
        repository: String,
        #[arg(long)]
        integrator_actor_id: u64,
        #[arg(long)]
        release_agent_actor_id: u64,
        #[arg(long)]
        observed: Option<PathBuf>,
    },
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

const REVIEWER_INTAKE_PATCH: &str =
    include_str!("../../../deploy/native-pool/reviewer-intake.patch");
const SCHEDULER_GUARD_PY: &str =
    include_str!("../../../integrations/native-pool/scheduler_guard.py");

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
                } => match patch.as_deref() {
                    Some(patch_path) => custody_setup::setup_phase(
                        review_root,
                        listener_source,
                        monitor_principal,
                        patch_path,
                    )
                    .map_err(map_err),
                    None => custody_setup::setup_phase_with_patch_bytes(
                        review_root,
                        listener_source,
                        monitor_principal,
                        REVIEWER_INTAKE_PATCH.as_bytes(),
                    )
                    .map_err(map_err),
                },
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
                    let (report, classified) =
                        migration::inventory_report(pool).map_err(|e| (1, e.message))?;
                    println!("{}", encode_py_canonical_json(&report));
                    if let Some(canary) = shadow {
                        let selected = scheduler_guard::shadow(&classified, *canary)
                            .map_err(|e| (1, e.message))?;
                        println!(
                            "{}",
                            encode_py_canonical_json(
                                &json!({ "shadow": selected, "dispatch": false })
                            )
                        );
                    }
                    Ok(())
                }
                MigrationCmd::Stage {
                    pool,
                    target,
                    scheduler_guard,
                } => {
                    let staged = match scheduler_guard.as_deref() {
                        Some(guard_path) => migration::stage(pool, target, guard_path),
                        None => migration::stage_with_guard_bytes(
                            pool,
                            target,
                            SCHEDULER_GUARD_PY.as_bytes(),
                        ),
                    }
                    .map_err(map_err)?;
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
            Self::Fleet(cmd) => execute_fleet_cmd(cmd),
        }
    }
}

fn fleet_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fleet_err(err: impl std::fmt::Display) -> (u8, String) {
    (1, err.to_string())
}

fn load_fleet_cfg(
    config: Option<&PathBuf>,
    overlay: Option<&PathBuf>,
    no_overlay: bool,
    overrides: &tixology_pool_ops::fleet_orchestrator::FleetConfigOverrides,
) -> Result<
    (
        tixology_config_core::model::CentralConfig,
        tixology_pool_ops::fleet_orchestrator::ResolvedFleetConfig,
    ),
    (u8, String),
> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let loaded = tixology_config_core::native::load_workspace_config(
        &cwd,
        config.map(PathBuf::as_path),
        overlay.map(PathBuf::as_path),
        !no_overlay,
        &tixology_config_core::model::CliOverrides::default(),
    )
    .map_err(|e| (2, e.to_string()))?;
    let resolved =
        tixology_pool_ops::fleet_orchestrator::resolve_fleet_orchestrator_config(
            &loaded.config,
            overrides,
        )
        .map_err(map_err)?;
    Ok((loaded.config, resolved))
}

fn execute_fleet_cmd(cmd: &FleetCmd) -> Result<(), (u8, String)> {
    use tixology_agentd::{
        detached_integrator::StoredRevocationHandoff,
        fleet_orchestrator::{
            DelegableTreeGrant, FleetDrainState, FleetOrchestratorEnrollment,
            FleetOrchestratorLedger, SignedFleetSnapshot, WorktreeHygieneController,
            validate_builder_slot_grants, validate_fleet_orchestrator_grants,
        },
        push_pr_broker::{
            BrokerConfig, GithubRulesetSpec, LocalBareGitBackend, MemoryPrBackend,
            PushPrBrokerState, expected_github_rulesets, serve_http, verify_github_ruleset_policy,
        },
    };
    use tixology_pool_ops::fleet_orchestrator::{
        FleetConfigOverrides, FleetWorkItem, OrchestratorTickInput, PluginReadinessSummary,
        plan_orchestrator_tick,
    };

    match cmd {
        FleetCmd::Resolve {
            config,
            overlay,
            no_overlay,
            placement,
            builder_slots,
            base_branch,
            broker_bind,
        } => {
            let overrides = FleetConfigOverrides {
                placement: placement.clone(),
                builder_slots: *builder_slots,
                base_branch: base_branch.clone(),
                broker_bind: broker_bind.clone(),
                ..Default::default()
            };
            let (_central, resolved) =
                load_fleet_cfg(config.as_ref(), overlay.as_ref(), *no_overlay, &overrides)?;
            print_json(&serde_json::to_value(resolved).map_err(fleet_err)?)
        }
        FleetCmd::VerifyGrants { role, grants } => {
            let raw = fs::read_to_string(grants)
                .map_err(|_| (2, "cannot read grants JSON file".to_owned()))?;
            let parsed: Vec<DelegableTreeGrant> =
                serde_json::from_str(&raw).map_err(|_| (2, "invalid grants JSON".to_owned()))?;
            match role.as_str() {
                "orchestrator" => validate_fleet_orchestrator_grants(&parsed).map_err(fleet_err)?,
                "builder-slot" => validate_builder_slot_grants(&parsed).map_err(fleet_err)?,
                _ => return Err((2, "role must be orchestrator or builder-slot".to_owned())),
            }
            print_json(&json!({ "ok": true, "role": role, "grant_count": parsed.len() }))
        }
        FleetCmd::Route {
            items,
            config,
            overlay,
            no_overlay,
            draining,
            integrator_pubkey,
        } => {
            let (_central, resolved) = load_fleet_cfg(
                config.as_ref(),
                overlay.as_ref(),
                *no_overlay,
                &FleetConfigOverrides::default(),
            )?;
            let raw = fs::read_to_string(items)
                .map_err(|_| (2, "cannot read items JSON file".to_owned()))?;
            let work_items: Vec<FleetWorkItem> =
                serde_json::from_str(&raw).map_err(|_| (2, "invalid items JSON".to_owned()))?;
            let outcome = plan_orchestrator_tick(
                &resolved,
                &OrchestratorTickInput {
                    observed_at: fleet_now_secs(),
                    draining: *draining,
                    idle_builder_slots: resolved.builder_slots,
                    integrator_pubkey: integrator_pubkey.clone(),
                    plugin_readiness: Vec::new(),
                    work_items,
                    pending_revocations: Vec::new(),
                    worktrees_needing_reset: Vec::new(),
                },
            );
            print_json(&serde_json::to_value(outcome).map_err(fleet_err)?)
        }
        FleetCmd::Status { state_dir } => {
            let ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(fleet_now_secs()))
        }
        FleetCmd::Drain {
            state_dir,
            reason,
            timeout_secs,
        } => {
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            ledger
                .request_drain(reason, *timeout_secs, now)
                .map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        FleetCmd::Resume { state_dir } => {
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            ledger.resume(now).map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        FleetCmd::Reconcile {
            state_dir,
            snapshot,
            config,
            overlay,
            no_overlay,
            repo_root,
            pool_root,
        } => {
            let (_central, resolved) = load_fleet_cfg(
                config.as_ref(),
                overlay.as_ref(),
                *no_overlay,
                &FleetConfigOverrides::default(),
            )?;
            let raw = fs::read_to_string(snapshot)
                .map_err(|_| (2, "cannot read snapshot JSON file".to_owned()))?;
            let snap: SignedFleetSnapshot =
                serde_json::from_str(&raw).map_err(|_| (2, "invalid snapshot JSON".to_owned()))?;
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let outcome = ledger
                .reconcile_against_signed_state(
                    &snap,
                    &resolved.fallback_presets,
                    resolved.max_recovery_attempts,
                    now,
                )
                .map_err(fleet_err)?;
            let mut reset_done = Vec::new();
            if let (Some(repo), Some(pool)) = (repo_root.as_deref(), pool_root.as_deref()) {
                for slot_id in &outcome.worktrees_needing_reset {
                    if let Some(slot) = ledger.slots().get(slot_id).cloned()
                        && let Some(wt) = slot.worktree_path.as_deref()
                    {
                        WorktreeHygieneController::reset_slot_worktree(
                            repo,
                            pool,
                            slot_id,
                            std::path::Path::new(wt),
                            &resolved.base_branch,
                            slot.owner_pid,
                        )
                        .map_err(fleet_err)?;
                        ledger
                            .mark_worktree_reset_done(slot_id, now)
                            .map_err(fleet_err)?;
                        reset_done.push(slot_id.clone());
                    }
                }
            }
            print_json(&json!({
                "outcome": outcome,
                "worktrees_reset": reset_done,
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::RevokeHandoff {
            state_dir,
            handoff,
            mark_completed,
        } => {
            let raw = fs::read_to_string(handoff)
                .map_err(|_| (2, "cannot read handoff JSON file".to_owned()))?;
            let parsed: StoredRevocationHandoff =
                serde_json::from_str(&raw).map_err(|_| (2, "invalid handoff JSON".to_owned()))?;
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let op_id = parsed.handoff_operation_id.clone();
            let enqueued = ledger
                .enqueue_revocation_handoff(parsed, now)
                .map_err(fleet_err)?;
            let completed = if *mark_completed {
                ledger
                    .mark_revocation_completed(&op_id, now)
                    .map_err(fleet_err)?
            } else {
                false
            };
            print_json(&json!({
                "enqueued": enqueued,
                "completed": completed,
                "handoff_operation_id": op_id,
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::Tick {
            state_dir,
            snapshot,
            config,
            overlay,
            no_overlay,
            repo_root,
            pool_root,
        } => {
            let (central, resolved) = load_fleet_cfg(
                config.as_ref(),
                overlay.as_ref(),
                *no_overlay,
                &FleetConfigOverrides::default(),
            )?;
            let raw = fs::read_to_string(snapshot)
                .map_err(|_| (2, "cannot read snapshot JSON file".to_owned()))?;
            let snap: SignedFleetSnapshot =
                serde_json::from_str(&raw).map_err(|_| (2, "invalid snapshot JSON".to_owned()))?;
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let recon = ledger
                .reconcile_against_signed_state(
                    &snap,
                    &resolved.fallback_presets,
                    resolved.max_recovery_attempts,
                    now,
                )
                .map_err(fleet_err)?;
            if let (Some(repo), Some(pool)) = (repo_root.as_deref(), pool_root.as_deref()) {
                for slot_id in &recon.worktrees_needing_reset {
                    if let Some(slot) = ledger.slots().get(slot_id).cloned()
                        && let Some(wt) = slot.worktree_path.as_deref()
                    {
                        WorktreeHygieneController::reset_slot_worktree(
                            repo,
                            pool,
                            slot_id,
                            std::path::Path::new(wt),
                            &resolved.base_branch,
                            slot.owner_pid,
                        )
                        .map_err(fleet_err)?;
                        ledger
                            .mark_worktree_reset_done(slot_id, now)
                            .map_err(fleet_err)?;
                    }
                }
            }
            let harness = &central.agents.default_harness;
            let readiness = vec![PluginReadinessSummary {
                harness: harness.clone(),
                placement: resolved.placement.clone(),
                ready: central.plugins.enabled.iter().any(|p| p == harness)
                    && central.placement.allowed.iter().any(|p| p == &resolved.placement),
                detail: None,
            }];
            let work_items: Vec<FleetWorkItem> = snap
                .tasks
                .iter()
                .map(|t| FleetWorkItem {
                    task_id: t.task_id.clone(),
                    status: t.status.clone(),
                    requeue_reason: t.requeue_reason.clone(),
                    owner: t.owner.clone(),
                    reviewer: t.reviewer.clone(),
                    dwell_secs: 0,
                    uncertain_write: false,
                    worker_crashed: false,
                    lease_expired: t.lease_expires_at.is_some_and(|exp| now >= exp),
                    is_release_notes_pr: false,
                    pr_review_accepted: false,
                    pr_number: None,
                    head_sha: None,
                    phase_release_ready: false,
                })
                .collect();
            let idle_slots = ledger
                .slots()
                .values()
                .filter(|s| {
                    s.role == "builder"
                        && s.state == tixology_agentd::fleet_orchestrator::SlotState::Idle
                })
                .count() as u32;
            let plan = plan_orchestrator_tick(
                &resolved,
                &OrchestratorTickInput {
                    observed_at: now,
                    draining: !matches!(ledger.drain_state(), FleetDrainState::Active),
                    idle_builder_slots: idle_slots,
                    integrator_pubkey: None,
                    plugin_readiness: readiness,
                    work_items,
                    pending_revocations: recon.revocations_pending.clone(),
                    worktrees_needing_reset: recon.worktrees_needing_reset.clone(),
                },
            );
            print_json(&json!({
                "reconcile": recon,
                "plan": plan,
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::Broker {
            bind,
            bare_repo,
            enrollment,
            issuer_key_file,
            allow_loopback_http,
        } => {
            if !*allow_loopback_http {
                return Err((
                    2,
                    "HTTP broker requires --allow-loopback-http on loopback addresses".to_owned(),
                ));
            }
            let raw = fs::read_to_string(enrollment)
                .map_err(|_| (2, "cannot read enrollment JSON file".to_owned()))?;
            let enr: FleetOrchestratorEnrollment =
                serde_json::from_str(&raw).map_err(|_| (2, "invalid enrollment JSON".to_owned()))?;
            enr.validate().map_err(fleet_err)?;
            let addr: std::net::SocketAddr = bind
                .parse()
                .map_err(|_| (2, "invalid --bind socket address".to_owned()))?;
            if !addr.ip().is_loopback() {
                return Err((2, "HTTP broker may only bind to a loopback IP".to_owned()));
            }
            let issuer_secret_hex = match issuer_key_file {
                Some(p) => {
                    let s = fs::read_to_string(p)
                        .map_err(|_| (2, "cannot read --issuer-key-file".to_owned()))?
                        .trim()
                        .to_ascii_lowercase();
                    Some(s)
                }
                None => None,
            };
            let issuer_pubkey_hex = match issuer_secret_hex.as_deref() {
                Some(sk) => Some(tixology_identity::public_key(sk).map_err(fleet_err)?),
                None => None,
            };
            let mut reviewer_set = std::collections::BTreeSet::new();
            if let Some(pk) = enr.peer_pubkey("reviewer").map_err(fleet_err)? {
                reviewer_set.insert(pk);
            }
            let mut fixer_set = std::collections::BTreeSet::new();
            if let Some(pk) = enr.peer_pubkey("review_fixer").map_err(fleet_err)? {
                fixer_set.insert(pk);
            }
            let cfg = BrokerConfig {
                repository: enr.project.clone(),
                allowed_builder_pubkeys: enr.builder_pubkeys().map_err(fleet_err)?,
                allowed_review_fixer_pubkeys: fixer_set,
                allowed_reviewer_pubkeys: reviewer_set,
                issuer_secret_hex,
                issuer_pubkey_hex,
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fleet_err)?;
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .map_err(fleet_err)?;
                let local_addr = listener.local_addr().map_err(fleet_err)?;
                let base_url = format!("http://{local_addr}");
                let state = std::sync::Arc::new(PushPrBrokerState {
                    config: cfg,
                    git_backend: std::sync::Arc::new(LocalBareGitBackend::new(bare_repo.clone())),
                    pr_backend: std::sync::Arc::new(MemoryPrBackend::default()),
                    base_url: base_url.clone(),
                });
                let (_tx, rx) = tokio::sync::watch::channel(false);
                println!("{}", json!({ "listening": base_url }));
                serve_http(listener, state, rx).await.map_err(fleet_err)
            })
        }
        FleetCmd::VerifyRulesets {
            repository,
            integrator_actor_id,
            release_agent_actor_id,
            observed,
        } => {
            let expected = expected_github_rulesets(
                repository,
                *integrator_actor_id,
                *release_agent_actor_id,
            );
            if let Some(obs_path) = observed {
                let raw = fs::read_to_string(obs_path)
                    .map_err(|_| (2, "cannot read observed rulesets JSON".to_owned()))?;
                let obs: Vec<GithubRulesetSpec> = serde_json::from_str(&raw)
                    .map_err(|_| (2, "invalid observed rulesets JSON".to_owned()))?;
                verify_github_ruleset_policy(&obs, &expected).map_err(fleet_err)?;
                print_json(&json!({ "ok": true, "verified": expected.len() }))
            } else {
                print_json(&json!({ "expected": expected }))
            }
        }
    }
}
