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
    /// Agent Doctor health-check backstop and self-filing harness bug detector (AAF-06)
    #[command(subcommand)]
    Doctor(Box<AgentDoctorCmd>),
}

#[derive(clap::Subcommand)]
pub enum AgentDoctorCmd {
    /// Resolve effective [listeners.agent_doctor] configuration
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
        interval_seconds: Option<u64>,
        #[arg(long)]
        investigation_parent_id: Option<String>,
        #[arg(long)]
        investigation_branch: Option<String>,
    },
    /// Verify a JSON grant list against AAF-01 Section 3.7 (Agent Doctor read + diagnostic suggest)
    VerifyGrants {
        #[arg(long)]
        grants: PathBuf,
    },
    /// Verify an Agent Doctor enrollment JSON against canonical BIP-340 signer separation
    VerifySigners {
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Run read-first Agent Doctor diagnosis and optional safe orphan worktree pruning
    Diagnose {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        fleet_state_dir: Option<PathBuf>,
        #[arg(long)]
        supervision_assessment: Option<PathBuf>,
        #[arg(long)]
        journal: Option<PathBuf>,
        #[arg(long)]
        journal_instance: Option<String>,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        pool_root: Option<PathBuf>,
        #[arg(long)]
        safe_prune: bool,
        #[arg(long, default_value = "stuck", value_parser = ["hourly", "stuck"])]
        trigger: String,
    },
    /// Run read-first diagnosis, back off on external failures, or file deduplicated SUGGEST harness-bug proposals
    Tick {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        doctor_key_file: PathBuf,
        #[arg(long)]
        parent_task: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        force: bool,
        /// Internal: skip hourly due check when already diagnosed by `tix-agentd doctor-tick` (V3-B1).
        #[arg(long)]
        skip_due_check: bool,
        /// Internal: file pre-diagnosed proposals JSON without re-diagnosing or overwriting `last_healthy` (V3-B1).
        #[arg(long)]
        proposals_file: Option<PathBuf>,
        #[arg(long)]
        dedup_cooldown_seconds: Option<u64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_loopback_http: bool,
        #[arg(long)]
        fleet_state_dir: Option<PathBuf>,
        #[arg(long)]
        supervision_assessment: Option<PathBuf>,
        #[arg(long)]
        journal: Option<PathBuf>,
        #[arg(long)]
        journal_instance: Option<String>,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        pool_root: Option<PathBuf>,
        #[arg(long)]
        safe_prune: bool,
        #[arg(long, default_value = "stuck", value_parser = ["hourly", "stuck"])]
        trigger: String,
    },
    /// Print sanitized Agent Doctor status JSON from a ledger state directory
    Status {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Render a dedicated launchd or systemd hourly timer definition without editing crontab
    RenderTimer {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, value_parser = ["launchd", "systemd"])]
        manager: String,
        #[arg(long, default_value_t = 3600)]
        interval_seconds: u64,
        /// Explicit path to the `tix-agentd` executable (defaults to sibling of `tix` or `PATH`).
        #[arg(long)]
        agentd_bin: Option<PathBuf>,
    },
}

#[derive(clap::Subcommand)]
pub enum FleetCmd {
    /// Resolve effective [listeners.fleet_orchestrator] configuration
    Resolve(Box<FleetResolveArgs>),
    /// Verify a JSON grant list against AAF-01 Section 3.6 (orchestrator) or 3.1 (builder-slot)
    VerifyGrants {
        #[arg(long, value_parser = ["orchestrator", "builder-slot"])]
        role: String,
        #[arg(long)]
        grants: PathBuf,
    },
    /// Deterministically route queue work items JSON to fleet roles or fallback handlers
    Route(Box<FleetRouteArgs>),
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
    /// Reconcile a Fleet Orchestrator ledger against a BIP-340 signed snapshot envelope
    Reconcile(Box<FleetReconcileArgs>),
    /// Provision a builder or peer slot in the Fleet Orchestrator ledger
    ProvisionSlot(Box<FleetProvisionSlotArgs>),
    /// Assign a claimed task to an idle slot in the Fleet Orchestrator ledger
    AssignSlot(Box<FleetAssignSlotArgs>),
    /// Record a liveness heartbeat for a slot in the Fleet Orchestrator ledger
    HeartbeatSlot {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long)]
        lease_expires_at: Option<u64>,
    },
    /// Release a non-revoked, non-live slot back to idle
    ReleaseSlot {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long)]
        reset_worktree: bool,
    },
    /// Quarantine a slot with a sanitized reason and increment recovery attempts
    QuarantineSlot {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long)]
        reason: String,
    },
    /// Revoke a slot's grants on the Tix server BEFORE marking the slot Revoked locally
    RevokeSlot(Box<FleetRevokeSlotArgs>),
    /// Idempotently enqueue a release-notes PR integration item
    EnqueueReleaseNotes(Box<FleetEnqueueReleaseNotesArgs>),
    /// Idempotently enqueue an AAF-03 RevocationHandoff JSON (complete via `revoke-slot`)
    RevokeHandoff {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        handoff: PathBuf,
    },
    /// Execute one config-driven orchestrator planning and reconciliation cycle
    Tick(Box<FleetTickArgs>),
    /// Run a bounded poll loop reading [listeners.fleet_orchestrator] config
    Serve(Box<FleetServeArgs>),
    /// Launch the authenticated AAF-05 push/PR broker and split CI issuer HTTP server.
    /// Verified pushes are stored in --bare-repo (`upstream_pushed: false`) unless
    /// --github-push-remote is configured to mirror commits with `git push --no-tags`.
    Broker(Box<FleetBrokerArgs>),
    /// Verify GitHub main-branch and v*-tag rulesets against live API or observed API JSON
    VerifyRulesets(Box<FleetVerifyRulesetsArgs>),
    /// Preview (default dry-run) or apply required GitHub rulesets with --confirm-apply
    ApplyRulesets(Box<FleetApplyRulesetsArgs>),
}
#[derive(clap::Args)]
pub struct FleetResolveArgs {
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub overlay: Option<PathBuf>,
    #[arg(long)]
    pub no_overlay: bool,
    #[arg(long)]
    pub placement: Option<String>,
    #[arg(long)]
    pub builder_slots: Option<u32>,
    #[arg(long)]
    pub base_branch: Option<String>,
    #[arg(long)]
    pub broker_bind: Option<String>,
}

#[derive(clap::Args)]
pub struct FleetRouteArgs {
    #[arg(long)]
    pub items: PathBuf,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub overlay: Option<PathBuf>,
    #[arg(long)]
    pub no_overlay: bool,
    #[arg(long)]
    pub draining: bool,
    #[arg(long)]
    pub integrator_pubkey: Option<String>,
}

#[derive(clap::Args)]
pub struct FleetReconcileArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub snapshot: PathBuf,
    #[arg(long)]
    pub trusted_signer: String,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub overlay: Option<PathBuf>,
    #[arg(long)]
    pub no_overlay: bool,
    #[arg(long)]
    pub repo_root: Option<PathBuf>,
    #[arg(long)]
    pub pool_root: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct FleetProvisionSlotArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub slot_id: String,
    #[arg(long)]
    pub role: String,
    #[arg(long)]
    pub signer_npub: String,
    #[arg(long = "grant-id")]
    pub grant_ids: Vec<String>,
    #[arg(long)]
    pub worktree_path: Option<String>,
    #[arg(long)]
    pub preset: Option<String>,
}

#[derive(clap::Args)]
pub struct FleetAssignSlotArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub slot_id: String,
    #[arg(long)]
    pub task_id: String,
    #[arg(long)]
    pub claim_id: String,
    #[arg(long)]
    pub generation: String,
    #[arg(long)]
    pub claim_revision: i64,
    #[arg(long)]
    pub requeue_reason: Option<String>,
    #[arg(long)]
    pub operation_id: String,
    #[arg(long)]
    pub lease_expires_at: u64,
    #[arg(long)]
    pub owner_pid: Option<u32>,
}

#[derive(clap::Args)]
pub struct FleetRevokeSlotArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub handoff_operation_id: String,
    #[arg(long = "grant-id")]
    pub grant_ids: Vec<String>,
    #[arg(long)]
    pub origin: String,
    #[arg(long)]
    pub orchestrator_key_file: PathBuf,
    #[arg(long)]
    pub allow_loopback_http: bool,
}

#[derive(clap::Args)]
pub struct FleetEnqueueReleaseNotesArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub task_id: String,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub pr_number: u32,
    #[arg(long)]
    pub head_sha: String,
    #[arg(long)]
    pub review_receipt_id: String,
}

#[derive(clap::Args)]
pub struct FleetTickArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub snapshot: PathBuf,
    #[arg(long)]
    pub trusted_signer: String,
    #[arg(long, default_value_t = 300)]
    pub max_age_secs: u64,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub overlay: Option<PathBuf>,
    #[arg(long)]
    pub no_overlay: bool,
    #[arg(long)]
    pub repo_root: Option<PathBuf>,
    #[arg(long)]
    pub pool_root: Option<PathBuf>,
    #[arg(long)]
    pub integrator_pubkey: Option<String>,
}

#[derive(clap::Args)]
pub struct FleetServeArgs {
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub snapshot: PathBuf,
    #[arg(long)]
    pub trusted_signer: String,
    #[arg(long, default_value_t = 300)]
    pub max_age_secs: u64,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub overlay: Option<PathBuf>,
    #[arg(long)]
    pub no_overlay: bool,
    #[arg(long)]
    pub max_ticks: u32,
    #[arg(long)]
    pub interval_secs: Option<u64>,
    #[arg(long)]
    pub integrator_pubkey: Option<String>,
}

#[derive(clap::Args)]
pub struct FleetBrokerArgs {
    #[arg(long, default_value = "127.0.0.1:0")]
    pub bind: String,
    #[arg(long)]
    pub bare_repo: PathBuf,
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub enrollment: PathBuf,
    #[arg(long)]
    pub issuer_key_file: Option<PathBuf>,
    #[arg(long)]
    pub tix_origin: Option<String>,
    #[arg(long)]
    pub orchestrator_key_file: Option<PathBuf>,
    #[arg(long)]
    pub github_token_file: Option<PathBuf>,
    #[arg(long)]
    pub github_push_remote: Option<String>,
    #[arg(long = "required-check")]
    pub required_checks: Vec<String>,
    #[arg(long, default_value = "https://api.github.com")]
    pub github_api_base: String,
    #[arg(long, default_value = "main")]
    pub default_base_branch: String,
    #[arg(long)]
    pub allow_loopback_http: bool,
}

#[derive(clap::Args)]
pub struct FleetVerifyRulesetsArgs {
    #[arg(long, default_value = "epiphytic/tixology")]
    pub repository: String,
    #[arg(long, default_value = "main")]
    pub default_branch: String,
    #[arg(long)]
    pub integrator_actor_id: u64,
    #[arg(long)]
    pub release_agent_actor_id: u64,
    #[arg(long)]
    pub observed: Option<PathBuf>,
    #[arg(long)]
    pub github_token_file: Option<PathBuf>,
    #[arg(long, default_value = "https://api.github.com")]
    pub github_api_base: String,
    #[arg(long)]
    pub allow_loopback_http: bool,
}

#[derive(clap::Args)]
pub struct FleetApplyRulesetsArgs {
    #[arg(long, default_value = "epiphytic/tixology")]
    pub repository: String,
    #[arg(long)]
    pub integrator_actor_id: u64,
    #[arg(long)]
    pub release_agent_actor_id: u64,
    #[arg(long)]
    pub github_token_file: Option<PathBuf>,
    #[arg(long, default_value = "https://api.github.com")]
    pub github_api_base: String,
    #[arg(long)]
    pub allow_loopback_http: bool,
    #[arg(long)]
    pub confirm_apply: bool,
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
            Self::Doctor(cmd) => execute_doctor_cmd(cmd),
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
    let resolved = tixology_pool_ops::fleet_orchestrator::resolve_fleet_orchestrator_config(
        &loaded.config,
        overrides,
    )
    .map_err(map_err)?;
    Ok((loaded.config, resolved))
}

fn read_private_regular_utf8(
    path: &std::path::Path,
    max_bytes: u64,
    label: &str,
) -> Result<zeroize::Zeroizing<String>, (u8, String)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(|_| (2, format!("cannot stat {label}")))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err((2, format!("{label} must be a regular file (not a symlink)")));
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid || (meta.mode() & 0o077) != 0 {
        return Err((
            2,
            format!("{label} must be owned by current user with mode 0600"),
        ));
    }
    if meta.len() > max_bytes {
        return Err((2, format!("{label} exceeds size limit")));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    fs::File::open(path)
        .map_err(|_| (2, format!("cannot open {label}")))?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| (2, format!("cannot read {label}")))?;
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| (2, format!("{label} must be valid UTF-8")))?
        .trim()
        .to_owned();
    Ok(zeroize::Zeroizing::new(s))
}

fn read_private_hex_key(
    path: &std::path::Path,
    label: &str,
) -> Result<zeroize::Zeroizing<String>, (u8, String)> {
    let raw = read_private_regular_utf8(path, 4096, label)?;
    let lower = raw.to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((2, format!("{label} must contain exactly 64 hex characters")));
    }
    Ok(zeroize::Zeroizing::new(lower))
}

fn validate_http_base_url(
    raw: &str,
    allow_loopback_http: bool,
    label: &str,
) -> Result<String, (u8, String)> {
    let parsed = url::Url::parse(raw).map_err(|_| (2, format!("invalid {label} URL")))?;
    let scheme = parsed.scheme();
    let is_loopback = matches!(
        parsed.host_str(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    );
    if scheme == "https" || (scheme == "http" && allow_loopback_http && is_loopback) {
        Ok(raw.trim_end_matches('/').to_owned())
    } else {
        Err((
            2,
            format!("{label} must use HTTPS (or loopback HTTP with --allow-loopback-http)"),
        ))
    }
}

fn build_fleet_http_agent() -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build(),
    )
}

fn read_ureq_json(mut resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Value), String> {
    let status = resp.status().as_u16();
    let mut bytes = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(4 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed reading HTTP body: {e}"))?;
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    Ok((status, val))
}

struct UreqGitHubPrBackend {
    agent: ureq::Agent,
    api_base: String,
    token: zeroize::Zeroizing<String>,
    repository: String,
    default_base_branch: String,
    required_checks: Vec<String>,
}

impl UreqGitHubPrBackend {
    fn new(
        api_base: String,
        token: zeroize::Zeroizing<String>,
        repository: String,
        default_base_branch: String,
        required_checks: Vec<String>,
    ) -> Self {
        Self {
            agent: build_fleet_http_agent(),
            api_base,
            token,
            repository,
            default_base_branch,
            required_checks,
        }
    }

    fn gh_request_with_headers(
        &self,
        method: &str,
        url_or_path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value, Option<String>), String> {
        let url = if url_or_path.starts_with("http://") || url_or_path.starts_with("https://") {
            url_or_path.to_owned()
        } else {
            format!("{}{url_or_path}", self.api_base)
        };
        let auth = format!("Bearer {}", self.token.as_str());
        let resp = match (method, body) {
            ("GET", _) => self
                .agent
                .get(&url)
                .header("Authorization", &auth)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "tixology-fleet-broker")
                .call(),
            ("POST", Some(val)) => {
                let bytes = serde_json::to_vec(val).map_err(|e| e.to_string())?;
                self.agent
                    .post(&url)
                    .header("Authorization", &auth)
                    .header("Accept", "application/vnd.github+json")
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "tixology-fleet-broker")
                    .send(&bytes[..])
            }
            ("PATCH", Some(val)) => {
                let bytes = serde_json::to_vec(val).map_err(|e| e.to_string())?;
                self.agent
                    .patch(&url)
                    .header("Authorization", &auth)
                    .header("Accept", "application/vnd.github+json")
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "tixology-fleet-broker")
                    .send(&bytes[..])
            }
            _ => return Err("unsupported GitHub HTTP method".into()),
        }
        .map_err(|e| format!("GitHub API request failed: {e}"))?;
        let link = resp
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let (st, val) = read_ureq_json(resp)?;
        Ok((st, val, link))
    }

    fn gh_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        let (st, val, _) = self.gh_request_with_headers(method, path, body)?;
        Ok((st, val))
    }
}

fn parse_github_next_link(
    link_header: Option<&str>,
    allowed_base: &str,
) -> Result<Option<String>, String> {
    let Some(hdr) = link_header else {
        return Ok(None);
    };
    let base_trimmed = allowed_base.trim_end_matches('/');
    for part in hdr.split(',') {
        let mut segments = part.split(';').map(str::trim);
        let Some(url_part) = segments.next() else {
            continue;
        };
        let is_next = segments.any(|s| s == "rel=\"next\"");
        if is_next {
            let Some(inner) = url_part.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
                return Err("malformed GitHub pagination Link header".to_owned());
            };
            let allowed_prefix = inner.strip_prefix(base_trimmed).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')
            });
            if !allowed_prefix {
                return Err(format!(
                    "refusing cross-origin GitHub pagination Link target outside {base_trimmed}"
                ));
            }
            return Ok(Some(inner.to_owned()));
        }
    }
    Ok(None)
}

impl tixology_agentd::push_pr_broker::BrokerPrBackend for UreqGitHubPrBackend {
    fn get_pull(
        &self,
        pr_number: u32,
    ) -> std::result::Result<
        tixology_agentd::push_pr_broker::PullMetadata,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let (st, val) = self
            .gh_request(
                "GET",
                &format!("/repos/{}/pulls/{pr_number}", self.repository),
                None,
            )
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
        if st != 200 {
            return Err(format!("GitHub PR {pr_number} lookup failed with HTTP {st}").into());
        }
        let state = val
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let head_repo_full_name = val
            .pointer("/head/repo/full_name")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let head_ref = val
            .pointer("/head/ref")
            .and_then(Value::as_str)
            .ok_or("GitHub PR response missing head.ref")?
            .to_owned();
        let head_sha = val
            .pointer("/head/sha")
            .and_then(Value::as_str)
            .ok_or("GitHub PR response missing head.sha")?
            .to_owned();
        Ok(tixology_agentd::push_pr_broker::PullMetadata {
            pr_number,
            state,
            head_repo_full_name,
            head_ref,
            head_sha,
        })
    }

    fn upsert_pr(
        &self,
        req: &tixology_agentd::push_pr_broker::PrUpsertRequest,
    ) -> std::result::Result<
        tixology_agentd::push_pr_broker::PrUpsertResponse,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let (owner, _) = self
            .repository
            .split_once('/')
            .ok_or("repository must be owner/repo")?;
        let target_num = if let Some(n) = req.pr_number {
            Some(n)
        } else {
            let (st, list) = self
                .gh_request(
                    "GET",
                    &format!(
                        "/repos/{}/pulls?state=open&head={owner}:{}",
                        self.repository, req.branch
                    ),
                    None,
                )
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            if st != 200 {
                return Err(format!("GitHub PR lookup failed with HTTP {st}").into());
            }
            list.as_array()
                .and_then(|arr| arr.first())
                .and_then(|item| item.get("number"))
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
        };
        let (status, val) = if let Some(num) = target_num {
            self.gh_request(
                "PATCH",
                &format!("/repos/{}/pulls/{num}", self.repository),
                Some(&json!({ "title": req.title, "body": req.body })),
            )
        } else {
            self.gh_request(
                "POST",
                &format!("/repos/{}/pulls", self.repository),
                Some(&json!({
                    "title": req.title,
                    "body": req.body,
                    "head": req.branch,
                    "base": self.default_base_branch,
                })),
            )
        }
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
        if !matches!(status, 200 | 201) {
            return Err(format!("GitHub PR upsert failed with HTTP {status}").into());
        }
        let pr_number = val
            .get("number")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("GitHub PR response missing number")?;
        let url = val
            .get("html_url")
            .and_then(Value::as_str)
            .ok_or("GitHub PR response missing html_url")?
            .to_owned();
        let head = val
            .pointer("/head/sha")
            .and_then(Value::as_str)
            .unwrap_or(&req.head)
            .to_owned();
        Ok(tixology_agentd::push_pr_broker::PrUpsertResponse {
            pr_number,
            url,
            head,
        })
    }

    fn check_required_ci(
        &self,
        pr_number: u32,
        head: &str,
    ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        // V2-12: Paginate check-runs (`per_page=100`, capped at 10 pages).
        let mut next_url = Some(format!(
            "{}/repos/{}/commits/{head}/check-runs?per_page=100",
            self.api_base, self.repository
        ));
        let mut observed_checks = std::collections::BTreeMap::<String, (String, String)>::new();
        let mut required_checks_out = Vec::new();
        let mut any_failed = false;
        let mut any_pending = false;
        let mut pages = 0usize;
        while let Some(url) = next_url.take() {
            pages += 1;
            if pages > 10 {
                any_pending = true;
                break;
            }
            let (cr_status, cr_val, link_hdr) = self
                .gh_request_with_headers("GET", &url, None)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            if cr_status != 200 {
                return Err(
                    format!("GitHub check-runs lookup failed with HTTP {cr_status}").into(),
                );
            }
            if let Some(runs) = cr_val.get("check_runs").and_then(Value::as_array) {
                for run in runs {
                    let name = run
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let status = run
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let conclusion = run
                        .get("conclusion")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    required_checks_out.push(json!({
                        "name": name,
                        "status": status,
                        "conclusion": conclusion,
                    }));
                    observed_checks.insert(name, (status.clone(), conclusion.clone()));
                    if status != "completed" {
                        any_pending = true;
                    } else if !matches!(conclusion.as_str(), "success" | "skipped" | "neutral") {
                        any_failed = true;
                    }
                }
            }
            next_url = parse_github_next_link(link_hdr.as_deref(), &self.api_base)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
        }
        let (cs_status, cs_val) = self
            .gh_request(
                "GET",
                &format!("/repos/{}/commits/{head}/status", self.repository),
                None,
            )
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
        if cs_status != 200 {
            return Err(format!("GitHub commit status lookup failed with HTTP {cs_status}").into());
        }
        let combined_state = cs_val
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        let total_statuses = cs_val
            .get("total_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if total_statuses > 0 {
            match combined_state {
                "success" => {}
                "failure" | "error" => any_failed = true,
                _ => any_pending = true,
            }
        }
        // V2-12: Require every explicitly configured required check to be present and passing.
        let mut missing_required = Vec::new();
        for req_name in &self.required_checks {
            match observed_checks.get(req_name) {
                Some((st, conc)) => {
                    if st != "completed" {
                        any_pending = true;
                    } else if !matches!(conc.as_str(), "success" | "skipped" | "neutral") {
                        any_failed = true;
                    }
                }
                None => {
                    missing_required.push(req_name.clone());
                    any_pending = true;
                }
            }
        }
        let state = if any_failed {
            "failed"
        } else if any_pending || (required_checks_out.is_empty() && total_statuses == 0) {
            "pending"
        } else {
            "passed"
        };
        Ok(json!({
            "pr_number": pr_number,
            "head": head,
            "state": state,
            "combined_status": combined_state,
            "missing_required_checks": missing_required,
            "required_checks": required_checks_out,
        }))
    }
}

struct UreqPendingAssignmentSource {
    agent: ureq::Agent,
    origin: String,
    issuer_secret_hex: zeroize::Zeroizing<String>,
}

impl UreqPendingAssignmentSource {
    fn new(origin: String, issuer_secret_hex: zeroize::Zeroizing<String>) -> Self {
        Self {
            agent: build_fleet_http_agent(),
            origin,
            issuer_secret_hex,
        }
    }
}

impl tixology_agentd::push_pr_broker::PendingAssignmentSource for UreqPendingAssignmentSource {
    fn fetch_pending_assignment(
        &self,
        project: &str,
        listener_pubkey: &str,
        run: &str,
    ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let path = format!(
            "/projects/{project}/ci/listeners/{listener_pubkey}/assignments/pending?run={run}"
        );
        let url = format!("{}{path}", self.origin);
        let now = fleet_now_secs() as i64;
        let nonce = format!("pending-{run}-{now}");
        // V2-2: Sign lookup with the issuer key (authorized by `dispatch.rs`).
        let auth = tixology_identity::sign(&self.issuer_secret_hex, &url, "GET", b"", now, &nonce)
            .map_err(|_| "failed to sign NIP-98 pending-assignment lookup")?;
        let resp = self
            .agent
            .get(&url)
            .header("Authorization", &auth)
            .call()
            .map_err(|e| format!("pending assignment lookup failed: {e}"))?;
        let (status, val) = read_ureq_json(resp)?;
        if status != 200 {
            return Err(format!("Tix pending assignment lookup returned HTTP {status}").into());
        }
        if val.get("assignment").is_none_or(Value::is_null) {
            return Err("Tix pending assignment lookup returned null assignment".into());
        }
        // Preserve authoritative `check_kind` alongside `assignment` (**V2-2**).
        Ok(val)
    }
}

fn load_and_verify_signed_snapshot(
    path: &std::path::Path,
    trusted_signer: &str,
    now: u64,
    max_age_secs: u64,
) -> Result<tixology_agentd::fleet_orchestrator::SignedFleetSnapshot, (u8, String)> {
    let raw =
        fs::read_to_string(path).map_err(|_| (2, "cannot read snapshot JSON file".to_owned()))?;
    let env: tixology_agentd::fleet_orchestrator::SignedSnapshotEnvelope =
        serde_json::from_str(&raw).map_err(|_| {
            (
                2,
                "snapshot must be a BIP-340 signed envelope (unsigned plain JSON is rejected)"
                    .to_owned(),
            )
        })?;
    env.verify_and_decode(trusted_signer, now, max_age_secs)
        .map_err(fleet_err)
}

fn fetch_github_rulesets_live(
    api_base: &str,
    repository: &str,
    default_branch: &str,
    token: &str,
) -> Result<Vec<tixology_agentd::push_pr_broker::GithubRulesetSpec>, (u8, String)> {
    let agent = build_fleet_http_agent();
    let auth = format!("Bearer {token}");
    let list_url = format!("{api_base}/repos/{repository}/rulesets");
    let list_resp = agent
        .get(&list_url)
        .header("Authorization", &auth)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "tixology-fleet-rulesets")
        .call()
        .map_err(fleet_err)?;
    let (status, list_val) = read_ureq_json(list_resp).map_err(fleet_err)?;
    if status != 200 {
        return Err((1, format!("GitHub rulesets list returned HTTP {status}")));
    }
    let summaries = list_val
        .as_array()
        .ok_or_else(|| (1, "GitHub rulesets response was not an array".to_owned()))?;
    let mut out = Vec::new();
    for item in summaries {
        let Some(id) = item.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let detail_url = format!("{api_base}/repos/{repository}/rulesets/{id}");
        let detail_resp = agent
            .get(&detail_url)
            .header("Authorization", &auth)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "tixology-fleet-rulesets")
            .call()
            .map_err(fleet_err)?;
        let (dst, detail_val) = read_ureq_json(detail_resp).map_err(fleet_err)?;
        if dst != 200 {
            return Err((1, format!("GitHub ruleset {id} returned HTTP {dst}")));
        }
        out.push(
            tixology_agentd::push_pr_broker::parse_github_api_ruleset(&detail_val, default_branch)
                .map_err(fleet_err)?,
        );
    }
    Ok(out)
}

fn execute_fleet_cmd(cmd: &FleetCmd) -> Result<(), (u8, String)> {
    use tixology_agentd::{
        detached_integrator::StoredRevocationHandoff,
        fleet_orchestrator::{
            DelegableTreeGrant, FleetDrainState, FleetOrchestratorEnrollment,
            FleetOrchestratorLedger, ReleaseNotesIntegrationItem, SlotAssignment, SlotProvision,
            WorktreeHygieneController, validate_builder_slot_grants,
            validate_fleet_orchestrator_grants,
        },
        push_pr_broker::{
            BrokerConfig, BrokerPrBackend, LedgerBranchAuthorizer, LocalBareGitBackend,
            PendingAssignmentSource, PushPrBrokerState, ReplayCache, UnconfiguredPrBackend,
            expected_github_rulesets, parse_github_api_ruleset, ruleset_to_github_api_payload,
            serve_http, verify_github_ruleset_policy,
        },
    };
    use tixology_pool_ops::fleet_orchestrator::{
        FleetConfigOverrides, FleetWorkItem, OrchestratorTickInput, PluginReadinessSummary,
        plan_orchestrator_tick,
    };

    match cmd {
        FleetCmd::Resolve(args) => {
            let FleetResolveArgs {
                config,
                overlay,
                no_overlay,
                placement,
                builder_slots,
                base_branch,
                broker_bind,
            } = args.as_ref();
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
        FleetCmd::Route(args) => {
            let FleetRouteArgs {
                items,
                config,
                overlay,
                no_overlay,
                draining,
                integrator_pubkey,
            } = args.as_ref();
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
        FleetCmd::ProvisionSlot(args) => {
            let FleetProvisionSlotArgs {
                state_dir,
                slot_id,
                role,
                signer_npub,
                grant_ids,
                worktree_path,
                preset,
            } = args.as_ref();
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            ledger
                .provision_slot(
                    SlotProvision {
                        slot_id,
                        role,
                        signer_npub,
                        grant_ids: grant_ids.clone(),
                        worktree_path: worktree_path.clone(),
                        preset: preset.clone(),
                    },
                    now,
                )
                .map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        FleetCmd::AssignSlot(args) => {
            let FleetAssignSlotArgs {
                state_dir,
                slot_id,
                task_id,
                claim_id,
                generation,
                claim_revision,
                requeue_reason,
                operation_id,
                lease_expires_at,
                owner_pid,
            } = args.as_ref();
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let assigned = ledger
                .assign_slot(
                    slot_id,
                    SlotAssignment {
                        task_id,
                        claim_id,
                        generation,
                        claim_revision: *claim_revision,
                        requeue_reason: requeue_reason.as_deref(),
                        operation_id,
                        lease_expires_at: *lease_expires_at,
                        owner_pid: *owner_pid,
                    },
                    now,
                )
                .map_err(fleet_err)?;
            print_json(&json!({ "assigned": assigned, "status": ledger.sanitized_status(now) }))
        }
        FleetCmd::HeartbeatSlot {
            state_dir,
            slot_id,
            lease_expires_at,
        } => {
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            ledger
                .heartbeat_slot(slot_id, *lease_expires_at, now)
                .map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        FleetCmd::ReleaseSlot {
            state_dir,
            slot_id,
            reset_worktree,
        } => {
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            ledger
                .release_slot(slot_id, *reset_worktree, now)
                .map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        FleetCmd::QuarantineSlot {
            state_dir,
            slot_id,
            reason,
        } => {
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            ledger
                .quarantine_slot(slot_id, reason, now)
                .map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        FleetCmd::RevokeSlot(args) => {
            let FleetRevokeSlotArgs {
                state_dir,
                handoff_operation_id,
                grant_ids,
                origin,
                orchestrator_key_file,
                allow_loopback_http,
            } = args.as_ref();
            if grant_ids.is_empty() {
                return Err((
                    2,
                    "at least one --grant-id is required for revoke-slot".to_owned(),
                ));
            }
            let ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            // V2-10: Verify every --grant-id belongs to the target slot's recorded grants
            // before revoking on server or marking Revoked locally.
            let target_pubkey = ledger
                .revocations()
                .get(handoff_operation_id)
                .map(|r| r.builder_pubkey.clone())
                .ok_or_else(|| (2, "unknown revocation handoff_operation_id".to_owned()))?;
            let allowed_grants: std::collections::BTreeSet<String> = ledger
                .slots()
                .values()
                .filter(|s| s.signer_pubkey == target_pubkey)
                .flat_map(|s| s.grant_ids.iter().cloned())
                .collect();
            let provided_grants: std::collections::BTreeSet<String> =
                grant_ids.iter().cloned().collect();
            for gid in grant_ids {
                if !allowed_grants.contains(gid) {
                    return Err((
                        2,
                        format!(
                            "grant '{gid}' is not recorded on the slot for revocation handoff '{handoff_operation_id}'"
                        ),
                    ));
                }
            }
            // V2-10: Require revoking ALL recorded grants on the slot(s) before
            // marking the slot revoked and handoff completed.
            let missing: Vec<&String> = allowed_grants.difference(&provided_grants).collect();
            if !missing.is_empty() {
                return Err((
                    2,
                    format!(
                        "partial revocation refused for handoff '{handoff_operation_id}': missing grant_ids {missing:?}"
                    ),
                ));
            }
            drop(ledger);
            let base = validate_http_base_url(origin, *allow_loopback_http, "--origin")?;
            let orch_key = read_private_hex_key(orchestrator_key_file, "--orchestrator-key-file")?;
            let agent = build_fleet_http_agent();
            let now = fleet_now_secs();
            for gid in grant_ids {
                let url = format!("{base}/grants/{gid}/revoke");
                let body = b"{}";
                let nonce = format!("revoke-{gid}-{now}");
                let auth =
                    tixology_identity::sign(&orch_key, &url, "POST", body, now as i64, &nonce)
                        .map_err(|_| (1, "failed to sign grant revocation request".to_owned()))?;
                let resp = agent
                    .post(&url)
                    .header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .send(&body[..])
                    .map_err(fleet_err)?;
                let (st, _) = read_ureq_json(resp).map_err(fleet_err)?;
                if st != 200 {
                    return Err((
                        1,
                        format!(
                            "server grant revocation failed for '{gid}' (HTTP {st}); local slot NOT marked revoked"
                        ),
                    ));
                }
            }
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let completed = ledger
                .mark_revocation_completed(handoff_operation_id, now)
                .map_err(fleet_err)?;
            print_json(&json!({
                "server_revoked_grants": grant_ids,
                "completed": completed,
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::EnqueueReleaseNotes(args) => {
            let FleetEnqueueReleaseNotesArgs {
                state_dir,
                task_id,
                tag,
                pr_number,
                head_sha,
                review_receipt_id,
            } = args.as_ref();
            let now = fleet_now_secs();
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let enqueued = ledger
                .enqueue_release_notes_integration(
                    ReleaseNotesIntegrationItem {
                        task_id: task_id.clone(),
                        tag: tag.clone(),
                        pr_number: *pr_number,
                        head_sha: head_sha.clone(),
                        review_receipt_id: review_receipt_id.clone(),
                        dispatched_at: now,
                        completed: false,
                    },
                    now,
                )
                .map_err(fleet_err)?;
            print_json(&json!({ "enqueued": enqueued, "status": ledger.sanitized_status(now) }))
        }
        FleetCmd::Reconcile(args) => {
            let FleetReconcileArgs {
                state_dir,
                snapshot,
                trusted_signer,
                config,
                overlay,
                no_overlay,
                repo_root,
                pool_root,
            } = args.as_ref();
            let (_central, resolved) = load_fleet_cfg(
                config.as_ref(),
                overlay.as_ref(),
                *no_overlay,
                &FleetConfigOverrides::default(),
            )?;
            let now = fleet_now_secs();
            let snap = load_and_verify_signed_snapshot(
                snapshot,
                trusted_signer,
                now,
                tixology_agentd::fleet_orchestrator::DEFAULT_SNAPSHOT_MAX_AGE_SECS,
            )?;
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
            let mut reset_warnings = Vec::new();
            if let (Some(repo), Some(pool)) = (repo_root.as_deref(), pool_root.as_deref()) {
                for slot_id in &outcome.worktrees_needing_reset {
                    if let Some(slot) = ledger.slots().get(slot_id).cloned()
                        && let Some(wt) = slot.worktree_path.as_deref()
                    {
                        match WorktreeHygieneController::reset_slot_worktree(
                            repo,
                            pool,
                            slot_id,
                            std::path::Path::new(wt),
                            &resolved.base_branch,
                            slot.owner_pid,
                        ) {
                            Ok(_) => {
                                ledger
                                    .mark_worktree_reset_done(slot_id, now)
                                    .map_err(fleet_err)?;
                                reset_done.push(slot_id.clone());
                            }
                            Err(err) => {
                                reset_warnings.push(json!({
                                    "slot_id": slot_id,
                                    "warning": err.to_string(),
                                }));
                            }
                        }
                    }
                }
            }
            print_json(&json!({
                "outcome": outcome,
                "worktrees_reset": reset_done,
                "reset_warnings": reset_warnings,
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::RevokeHandoff { state_dir, handoff } => {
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
            print_json(&json!({
                "enqueued": enqueued,
                "completed": false,
                "handoff_operation_id": op_id,
                "note": "use `tix pool fleet revoke-slot` to revoke grants on the server before marking completed",
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::Tick(args) => {
            let FleetTickArgs {
                state_dir,
                snapshot,
                trusted_signer,
                max_age_secs,
                config,
                overlay,
                no_overlay,
                repo_root,
                pool_root,
                integrator_pubkey,
            } = args.as_ref();
            let (central, resolved) = load_fleet_cfg(
                config.as_ref(),
                overlay.as_ref(),
                *no_overlay,
                &FleetConfigOverrides::default(),
            )?;
            let now = fleet_now_secs();
            let snap =
                load_and_verify_signed_snapshot(snapshot, trusted_signer, now, *max_age_secs)?;
            let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
            let recon = ledger
                .reconcile_against_signed_state(
                    &snap,
                    &resolved.fallback_presets,
                    resolved.max_recovery_attempts,
                    now,
                )
                .map_err(fleet_err)?;
            // V2-4: Per-slot worktree reset refusals (live PID, dirty, unpushed)
            // are recorded as warnings and MUST NOT abort planning for other ready tickets.
            let mut reset_warnings = Vec::new();
            if let (Some(repo), Some(pool)) = (repo_root.as_deref(), pool_root.as_deref()) {
                for slot_id in &recon.worktrees_needing_reset {
                    if let Some(slot) = ledger.slots().get(slot_id).cloned()
                        && let Some(wt) = slot.worktree_path.as_deref()
                    {
                        match WorktreeHygieneController::reset_slot_worktree(
                            repo,
                            pool,
                            slot_id,
                            std::path::Path::new(wt),
                            &resolved.base_branch,
                            slot.owner_pid,
                        ) {
                            Ok(_) => {
                                ledger
                                    .mark_worktree_reset_done(slot_id, now)
                                    .map_err(fleet_err)?;
                            }
                            Err(err) => {
                                reset_warnings.push(json!({
                                    "slot_id": slot_id,
                                    "warning": err.to_string(),
                                }));
                            }
                        }
                    }
                }
            }
            let harness = &central.agents.default_harness;
            let readiness = vec![PluginReadinessSummary {
                harness: harness.clone(),
                placement: resolved.placement.clone(),
                ready: central.plugins.enabled.iter().any(|p| p == harness)
                    && central
                        .placement
                        .allowed
                        .iter()
                        .any(|p| p == &resolved.placement),
                detail: None,
            }];
            let work_items: Vec<FleetWorkItem> = snap
                .tasks
                .iter()
                .map(|t| {
                    let dwell_secs = t
                        .dwell_secs
                        .or_else(|| t.state_since.map(|since| now.saturating_sub(since)))
                        .unwrap_or(0);
                    FleetWorkItem {
                        task_id: t.task_id.clone(),
                        status: t.status.clone(),
                        requeue_reason: t.requeue_reason.clone(),
                        owner: t.owner.clone(),
                        reviewer: t.reviewer.clone(),
                        dwell_secs,
                        uncertain_write: t.uncertain_write,
                        worker_crashed: t.worker_crashed,
                        lease_expired: t.lease_expires_at.is_some_and(|exp| now >= exp),
                        is_release_notes_pr: t.is_release_notes_pr,
                        pr_review_accepted: t.pr_review_accepted,
                        pr_number: t.pr_number,
                        head_sha: t.head_sha.clone(),
                        phase_release_ready: t.phase_release_ready,
                    }
                })
                .collect();
            let idle_slots = ledger
                .slots()
                .values()
                .filter(|s| {
                    s.role == "builder"
                        && s.state == tixology_agentd::fleet_orchestrator::SlotState::Idle
                        && !s.needs_worktree_reset
                })
                .count() as u32;
            let plan = plan_orchestrator_tick(
                &resolved,
                &OrchestratorTickInput {
                    observed_at: now,
                    draining: !matches!(ledger.drain_state(), FleetDrainState::Active),
                    idle_builder_slots: idle_slots,
                    integrator_pubkey: integrator_pubkey.clone(),
                    plugin_readiness: readiness,
                    work_items,
                    pending_revocations: recon.revocations_pending.clone(),
                    worktrees_needing_reset: recon.worktrees_needing_reset.clone(),
                },
            );
            print_json(&json!({
                "reconcile": recon,
                "reset_warnings": reset_warnings,
                "plan": plan,
                "status": ledger.sanitized_status(now),
            }))
        }
        FleetCmd::Serve(args) => {
            let FleetServeArgs {
                state_dir,
                snapshot,
                trusted_signer,
                max_age_secs,
                config,
                overlay,
                no_overlay,
                max_ticks,
                interval_secs,
                integrator_pubkey,
            } = args.as_ref();
            if *max_ticks == 0 || *max_ticks > 1000 {
                return Err((2, "--max-ticks must be within 1..=1000".to_owned()));
            }
            let (central, resolved) = load_fleet_cfg(
                config.as_ref(),
                overlay.as_ref(),
                *no_overlay,
                &FleetConfigOverrides::default(),
            )?;
            let sleep_secs = interval_secs.unwrap_or(resolved.poll_interval_seconds);
            let mut ticks = Vec::new();
            for tick_idx in 0..*max_ticks {
                let now = fleet_now_secs();
                let snap =
                    load_and_verify_signed_snapshot(snapshot, trusted_signer, now, *max_age_secs)?;
                let mut ledger = FleetOrchestratorLedger::open(state_dir).map_err(fleet_err)?;
                let recon = ledger
                    .reconcile_against_signed_state(
                        &snap,
                        &resolved.fallback_presets,
                        resolved.max_recovery_attempts,
                        now,
                    )
                    .map_err(fleet_err)?;
                let harness = &central.agents.default_harness;
                let readiness = vec![PluginReadinessSummary {
                    harness: harness.clone(),
                    placement: resolved.placement.clone(),
                    ready: central.plugins.enabled.iter().any(|p| p == harness)
                        && central
                            .placement
                            .allowed
                            .iter()
                            .any(|p| p == &resolved.placement),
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
                        dwell_secs: t
                            .dwell_secs
                            .or_else(|| t.state_since.map(|since| now.saturating_sub(since)))
                            .unwrap_or(0),
                        uncertain_write: t.uncertain_write,
                        worker_crashed: t.worker_crashed,
                        lease_expired: t.lease_expires_at.is_some_and(|exp| now >= exp),
                        is_release_notes_pr: t.is_release_notes_pr,
                        pr_review_accepted: t.pr_review_accepted,
                        pr_number: t.pr_number,
                        head_sha: t.head_sha.clone(),
                        phase_release_ready: t.phase_release_ready,
                    })
                    .collect();
                let idle_slots = ledger
                    .slots()
                    .values()
                    .filter(|s| {
                        s.role == "builder"
                            && s.state == tixology_agentd::fleet_orchestrator::SlotState::Idle
                            && !s.needs_worktree_reset
                    })
                    .count() as u32;
                let plan = plan_orchestrator_tick(
                    &resolved,
                    &OrchestratorTickInput {
                        observed_at: now,
                        draining: !matches!(ledger.drain_state(), FleetDrainState::Active),
                        idle_builder_slots: idle_slots,
                        integrator_pubkey: integrator_pubkey.clone(),
                        plugin_readiness: readiness,
                        work_items,
                        pending_revocations: recon.revocations_pending.clone(),
                        worktrees_needing_reset: recon.worktrees_needing_reset.clone(),
                    },
                );
                ticks.push(json!({ "tick": tick_idx, "reconcile": recon, "plan": plan }));
                if tick_idx + 1 < *max_ticks && sleep_secs > 0 {
                    std::thread::sleep(Duration::from_secs(sleep_secs));
                }
            }
            print_json(&json!({ "ticks_completed": ticks.len(), "ticks": ticks }))
        }
        FleetCmd::Broker(args) => {
            let FleetBrokerArgs {
                bind,
                bare_repo,
                state_dir,
                enrollment,
                issuer_key_file,
                tix_origin,
                orchestrator_key_file,
                github_token_file,
                github_push_remote,
                required_checks,
                github_api_base,
                default_base_branch,
                allow_loopback_http,
            } = args.as_ref();
            if !*allow_loopback_http {
                return Err((
                    2,
                    "HTTP broker requires --allow-loopback-http on loopback addresses".to_owned(),
                ));
            }
            let raw = fs::read_to_string(enrollment)
                .map_err(|_| (2, "cannot read enrollment JSON file".to_owned()))?;
            let enr: FleetOrchestratorEnrollment = serde_json::from_str(&raw)
                .map_err(|_| (2, "invalid enrollment JSON".to_owned()))?;
            enr.validate().map_err(fleet_err)?;
            let addr: std::net::SocketAddr = bind
                .parse()
                .map_err(|_| (2, "invalid --bind socket address".to_owned()))?;
            if !addr.ip().is_loopback() {
                return Err((2, "HTTP broker may only bind to a loopback IP".to_owned()));
            }
            let enrolled_all = enr.all_enrolled_pubkeys().map_err(fleet_err)?;
            let issuer_secret_hex = match issuer_key_file {
                Some(p) => Some(read_private_hex_key(p, "--issuer-key-file")?),
                None => None,
            };
            let issuer_pubkey_hex = match issuer_secret_hex.as_deref() {
                Some(sk) => {
                    let pk = tixology_identity::public_key(sk).map_err(fleet_err)?;
                    // S7: Enforce issuer key is disjoint from EVERY enrolled role key.
                    if enrolled_all.contains(&pk) {
                        return Err((
                            2,
                            "issuer key must be disjoint from all enrolled fleet role keys"
                                .to_owned(),
                        ));
                    }
                    Some(pk)
                }
                None => None,
            };
            let pending_assignment_source: Option<std::sync::Arc<dyn PendingAssignmentSource>> =
                if let Some(ref issuer_sk) = issuer_secret_hex {
                    let origin = tix_origin.as_deref().ok_or_else(|| {
                        (
                            2,
                            "--issuer-key-file requires --tix-origin for pending assignment verification"
                                .to_owned(),
                        )
                    })?;
                    let valid_origin =
                        validate_http_base_url(origin, *allow_loopback_http, "--tix-origin")?;
                    // V2-2: Authenticate pending-assignment lookup with the issuer key
                    // directly (authorized by `dispatch.rs` without requiring a separate
                    // orchestrator key inside the broker process).
                    let _ = orchestrator_key_file;
                    Some(std::sync::Arc::new(UreqPendingAssignmentSource::new(
                        valid_origin,
                        issuer_sk.clone(),
                    )))
                } else {
                    None
                };
            let repository = enr.repository_slug().to_owned();
            let github_token = match github_token_file {
                Some(p) => Some(read_private_regular_utf8(p, 4096, "--github-token-file")?),
                None => None,
            };
            let pr_backend: std::sync::Arc<dyn BrokerPrBackend> = match github_token.clone() {
                Some(token) => {
                    let api_base = validate_http_base_url(
                        github_api_base,
                        *allow_loopback_http,
                        "--github-api-base",
                    )?;
                    std::sync::Arc::new(UreqGitHubPrBackend::new(
                        api_base,
                        token,
                        repository.clone(),
                        default_base_branch.clone(),
                        required_checks.clone(),
                    ))
                }
                None => std::sync::Arc::new(UnconfiguredPrBackend),
            };
            let mut git_backend_inner = LocalBareGitBackend::new(bare_repo.clone());
            if let Some(remote) = github_push_remote {
                let tok_z = github_token.map(|z| {
                    tixology_agentd::push_pr_broker::ZeroizingSecret::new(z.as_str().to_owned())
                });
                git_backend_inner = git_backend_inner.with_upstream_pusher(std::sync::Arc::new(
                    tixology_agentd::push_pr_broker::GitUpstreamPusher::new(remote.clone(), tok_z),
                ));
            }
            let git_backend = std::sync::Arc::new(git_backend_inner);
            let mut reviewer_set = std::collections::BTreeSet::new();
            if let Some(pk) = enr.peer_pubkey("reviewer").map_err(fleet_err)? {
                reviewer_set.insert(pk);
            }
            let mut fixer_set = std::collections::BTreeSet::new();
            if let Some(pk) = enr.peer_pubkey("review_fixer").map_err(fleet_err)? {
                fixer_set.insert(pk);
            }
            let authorizer = std::sync::Arc::new(LedgerBranchAuthorizer::new(
                state_dir.clone(),
                fixer_set.clone(),
            ));
            let cfg = BrokerConfig {
                repository,
                expected_project: Some(enr.project.clone()),
                expected_audience: Some(enr.audience.clone()),
                allowed_builder_pubkeys: enr.builder_pubkeys().map_err(fleet_err)?,
                allowed_review_fixer_pubkeys: fixer_set,
                allowed_reviewer_pubkeys: reviewer_set,
                forbidden_issuer_pubkeys: enrolled_all,
                issuer_secret_hex: issuer_secret_hex.map(|z| {
                    tixology_agentd::push_pr_broker::ZeroizingSecret::new(z.as_str().to_owned())
                }),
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
                    git_backend,
                    pr_backend,
                    branch_authorizer: authorizer,
                    pending_assignment_source,
                    replay_cache: ReplayCache::default(),
                    pr_owners: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                    base_url: base_url.clone(),
                });
                let (_tx, rx) = tokio::sync::watch::channel(false);
                println!("{}", json!({ "listening": base_url }));
                serve_http(listener, state, rx).await.map_err(fleet_err)
            })
        }
        FleetCmd::VerifyRulesets(args) => {
            let FleetVerifyRulesetsArgs {
                repository,
                default_branch,
                integrator_actor_id,
                release_agent_actor_id,
                observed,
                github_token_file,
                github_api_base,
                allow_loopback_http,
            } = args.as_ref();
            let expected =
                expected_github_rulesets(repository, *integrator_actor_id, *release_agent_actor_id);
            let obs = if let Some(obs_path) = observed {
                let raw = fs::read_to_string(obs_path)
                    .map_err(|_| (2, "cannot read observed rulesets JSON".to_owned()))?;
                let vals: Vec<Value> = serde_json::from_str(&raw)
                    .map_err(|_| (2, "invalid observed rulesets JSON".to_owned()))?;
                vals.iter()
                    .map(|v| parse_github_api_ruleset(v, default_branch))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(fleet_err)?
            } else {
                let tok_path = github_token_file.as_ref().ok_or_else(|| {
                    (
                        2,
                        "verify-rulesets requires --github-token-file for live GitHub API check (or --observed <file>)"
                            .to_owned(),
                    )
                })?;
                let api_base = validate_http_base_url(
                    github_api_base,
                    *allow_loopback_http,
                    "--github-api-base",
                )?;
                let token = read_private_regular_utf8(tok_path, 4096, "--github-token-file")?;
                fetch_github_rulesets_live(&api_base, repository, default_branch, token.as_str())?
            };
            verify_github_ruleset_policy(&obs, &expected).map_err(fleet_err)?;
            print_json(&json!({ "ok": true, "verified": expected.len(), "repository": repository }))
        }
        FleetCmd::ApplyRulesets(args) => {
            let FleetApplyRulesetsArgs {
                repository,
                integrator_actor_id,
                release_agent_actor_id,
                github_token_file,
                github_api_base,
                allow_loopback_http,
                confirm_apply,
            } = args.as_ref();
            let expected =
                expected_github_rulesets(repository, *integrator_actor_id, *release_agent_actor_id);
            let payloads: Vec<Value> = expected.iter().map(ruleset_to_github_api_payload).collect();
            if !*confirm_apply {
                return print_json(&json!({
                    "dry_run": true,
                    "repository": repository,
                    "note": "pass --confirm-apply to create/update these rulesets on GitHub",
                    "payloads": payloads,
                }));
            }
            let tok_path = github_token_file.as_ref().ok_or_else(|| {
                (
                    2,
                    "apply-rulesets --confirm-apply requires --github-token-file".to_owned(),
                )
            })?;
            let api_base =
                validate_http_base_url(github_api_base, *allow_loopback_http, "--github-api-base")?;
            let token = read_private_regular_utf8(tok_path, 4096, "--github-token-file")?;
            let agent = build_fleet_http_agent();
            let auth = format!("Bearer {}", token.as_str());
            let mut applied = Vec::new();
            for payload in &payloads {
                let bytes = serde_json::to_vec(payload).map_err(fleet_err)?;
                let url = format!("{api_base}/repos/{repository}/rulesets");
                let resp = agent
                    .post(&url)
                    .header("Authorization", &auth)
                    .header("Accept", "application/vnd.github+json")
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "tixology-fleet-rulesets")
                    .send(&bytes[..])
                    .map_err(fleet_err)?;
                let (st, val) = read_ureq_json(resp).map_err(fleet_err)?;
                if !matches!(st, 200 | 201) {
                    return Err((1, format!("GitHub ruleset apply failed with HTTP {st}")));
                }
                applied.push(json!({ "name": payload["name"], "status": st, "id": val["id"] }));
            }
            print_json(&json!({ "dry_run": false, "applied": applied }))
        }
    }
}

/// Resolve the `tix-agentd` executable path (never silently return `tix` — B2).
fn resolve_agentd_executable(explicit: Option<&std::path::Path>) -> Result<PathBuf, (u8, String)> {
    if let Some(p) = explicit {
        let canon = p.canonicalize().map_err(|e| {
            (
                2,
                format!("cannot resolve --agentd-bin {}: {e}", p.display()),
            )
        })?;
        return Ok(canon);
    }
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join("tix-agentd");
        if sibling.is_file() {
            return sibling.canonicalize().map_err(fleet_err);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("tix-agentd");
            if cand.is_file() {
                return cand.canonicalize().map_err(fleet_err);
            }
        }
    }
    Err((
        2,
        "cannot locate tix-agentd executable; pass --agentd-bin or install tix-agentd on PATH"
            .to_owned(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_enriched_doctor_input(
    input_path: &std::path::Path,
    trigger: &str,
    now: u64,
    fleet_state_dir: Option<&std::path::Path>,
    supervision_assessment: Option<&std::path::Path>,
    journal: Option<&std::path::Path>,
    journal_instance: Option<&str>,
    repo_root: Option<&std::path::Path>,
    pool_root: Option<&std::path::Path>,
) -> Result<
    (
        tixology_agentd::agent_doctor::DoctorDiagnosisInput,
        std::collections::BTreeSet<String>,
    ),
    (u8, String),
> {
    let raw = fs::read_to_string(input_path)
        .map_err(|e| (2, format!("cannot read {}: {e}", input_path.display())))?;
    let mut input: tixology_agentd::agent_doctor::DoctorDiagnosisInput =
        serde_json::from_str(&raw).map_err(|e| (2, format!("invalid doctor input JSON: {e}")))?;
    if input.observed_at == 0 {
        input.observed_at = now;
    }
    if trigger == "hourly" {
        input.hourly_due = true;
    }
    let mut referenced_worktrees = std::collections::BTreeSet::new();
    if let Some(fleet_dir) = fleet_state_dir {
        let (leases, refs, signals) =
            tixology_agentd::agent_doctor::inspect_fleet_ledger_with_signals(fleet_dir, now)
                .map_err(fleet_err)?;
        input.leases.extend(leases);
        referenced_worktrees.extend(refs);
        input.symptoms.extend(signals);
    }
    // B3: Wire supervision::assess output via extract_supervision_doctor_signals.
    if let Some(assess_path) = supervision_assessment {
        let assess_raw = fs::read_to_string(assess_path)
            .map_err(|e| (2, format!("cannot read {}: {e}", assess_path.display())))?;
        let assess_val: Value = serde_json::from_str(&assess_raw)
            .map_err(|e| (2, format!("invalid supervision assessment JSON: {e}")))?;
        let extracted =
            tixology_pool_ops::agent_doctor::extract_supervision_doctor_signals(&assess_val);
        if extracted["human_hold_active"].as_bool() == Some(true) {
            input.queue.human_hold_active = true;
        }
        if let Some(arr) = extracted["symptoms"].as_array() {
            for s in arr {
                if let Ok(sig) = serde_json::from_value::<
                    tixology_agentd::agent_doctor::DoctorSymptomSignal,
                >(s.clone())
                {
                    input.symptoms.push(sig);
                }
            }
        }
    }
    if let Some(journal_path) = journal {
        let inst = journal_instance.ok_or_else(|| {
            (
                2,
                "--journal requires --journal-instance to validate journal ownership".to_owned(),
            )
        })?;
        let obs =
            tixology_agentd::agent_doctor::inspect_agent_journal_readonly(journal_path, inst, 1, 0)
                .map_err(fleet_err)?;
        input.journal.pending_effects += obs.pending_effects;
        input.journal.held_effects += obs.held_effects;
        input.journal.pending_deliveries += obs.pending_deliveries;
        input.journal.held_deliveries += obs.held_deliveries;
    }
    if let (Some(repo), Some(pool)) = (repo_root, pool_root) {
        let worktrees = tixology_agentd::agent_doctor::inspect_worktrees_readonly_at(
            repo,
            pool,
            &referenced_worktrees,
            now,
        )
        .map_err(fleet_err)?;
        input.worktrees.extend(worktrees);
    }
    Ok((input, referenced_worktrees))
}

#[allow(clippy::too_many_arguments)]
fn maybe_safe_prune_worktrees(
    fleet_state_dir: Option<&std::path::Path>,
    repo_root: Option<&std::path::Path>,
    pool_root: Option<&std::path::Path>,
    min_orphan_age_secs: u64,
    ledger: Option<&mut tixology_agentd::agent_doctor::AgentDoctorLedger>,
    now: u64,
) -> Result<Vec<Value>, (u8, String)> {
    let (Some(repo), Some(pool)) = (repo_root, pool_root) else {
        return Ok(Vec::new());
    };
    // B4: Refuse pruning when the fleet ledger is missing.
    let fleet_dir = fleet_state_dir.ok_or_else(|| {
        (
            2,
            "safe worktree pruning requires --fleet-state-dir so active, quarantined, and idle slot worktrees are preserved"
                .to_owned(),
        )
    })?;
    let results = tixology_agentd::agent_doctor::safe_prune_all_orphans_locked(
        fleet_dir,
        repo,
        pool,
        min_orphan_age_secs,
        now,
    )
    .map_err(fleet_err)?;
    let mut outcomes = Vec::new();
    let mut ledger_opt = ledger;
    for (path, res) in results {
        match res {
            Ok(outcome) => {
                if let Some(ref mut l) = ledger_opt {
                    let _ = l.record_pruned_worktree(&path, outcome, now);
                }
                outcomes.push(json!({
                    "outcome": outcome,
                    "pruned": true,
                }));
            }
            Err(e) => {
                outcomes.push(json!({
                    "pruned": false,
                    "error": e.to_string(),
                }));
            }
        }
    }
    Ok(outcomes)
}

/// Load central `[listeners.agent_doctor]` config fail-closed (V2-B5):
/// always auto-discovers workspace config when `--config` is omitted, and
/// returns `Err` when missing or disabled.
fn load_agent_doctor_policy_fail_closed(
    config: Option<&std::path::Path>,
    overlay: Option<&std::path::Path>,
    no_overlay: bool,
    repo_root: Option<&std::path::Path>,
) -> Result<tixology_config_core::model::AgentDoctorListenerConfig, (u8, String)> {
    let base_dir = repo_root
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let loaded = tixology_config_core::native::load_workspace_config(
        &base_dir,
        config,
        overlay,
        !no_overlay,
        &tixology_config_core::model::CliOverrides::default(),
    )
    .map_err(|e| (2, format!("agent-doctor central config unavailable: {e}")))?;
    let ad = loaded.config.listeners.agent_doctor.ok_or_else(|| {
        (
            2,
            "listeners.agent_doctor section is missing from central configuration (fail-closed)"
                .to_owned(),
        )
    })?;
    Ok(ad)
}

/// Safely read a `ureq` HTTP response body as JSON without panicking or
/// aborting on non-JSON error responses (V2-S7).
fn read_ureq_status_and_json(resp: ureq::http::Response<ureq::Body>) -> (u16, Value) {
    let status = resp.status().as_u16();
    let bytes = resp.into_body().read_to_vec().unwrap_or_default();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

/// Query `GET /projects/{project}/proposals` (up to 5 pages) for any pending
/// proposal matching `error_signature` or `title`, returning
/// `(proposal_id, Option<change_id>)` so the real finding ID is stored rather
/// than a `"pending-proposal"` placeholder (V2-B2, V3-B5).
fn find_remote_pending_proposal(
    agent: &ureq::Agent,
    base: &str,
    project: &str,
    doctor_key: &str,
    error_signature: &str,
    title: &str,
    now: u64,
) -> Result<Option<(String, Option<String>)>, String> {
    let sig_marker = format!("Error signature: {error_signature}");
    let mut after: Option<String> = None;
    for page in 0..5 {
        let url = match after.as_deref() {
            Some(cursor) => format!("{base}/projects/{project}/proposals?after={cursor}"),
            None => format!("{base}/projects/{project}/proposals"),
        };
        let nonce = format!("doc-prop-{}-p{page}-{now}", &error_signature[..12]);
        let auth = tixology_identity::sign(doctor_key, &url, "GET", b"", now as i64, &nonce)
            .map_err(|_| "failed to sign proposals list request".to_owned())?;
        let resp = agent
            .get(&url)
            .header("Authorization", &auth)
            .call()
            .map_err(|e| e.to_string())?;
        let (st, val) = read_ureq_status_and_json(resp);
        if st != 200 {
            return Err(format!("GET /proposals failed with HTTP {st}"));
        }
        if let Some(arr) = val["proposals"].as_array() {
            for p in arr {
                if p["outcome"].as_str() != Some("pending") {
                    continue;
                }
                let change = &p["change"];
                let p_title = change["title"].as_str().unwrap_or("");
                let p_desc = change["description"].as_str().unwrap_or("");
                if (p_title == title || p_desc.contains(&sig_marker))
                    && let Some(pid) = p["id"].as_str()
                {
                    let cid = change["id"].as_str().map(str::to_owned);
                    return Ok(Some((pid.to_owned(), cid)));
                }
            }
        }
        match val["next"].as_str() {
            Some(next) if !next.is_empty() => after = Some(next.to_owned()),
            _ => break,
        }
    }
    Ok(None)
}

#[derive(Eq, PartialEq)]
enum PriorFindingState {
    StillPending(String),
    StillOpen(String),
    Terminal(String),
    /// Recoverable HTTP 409 conflict without a recorded `proposal_id` (V3-B5).
    ConflictRecoverable,
    UnknownError(String),
}

/// Check the real server state of a previously filed proposal/finding before
/// advancing `recurrence_epoch` (V2-B2, V3-B5, V3-S3).
fn check_prior_finding_state(
    agent: &ureq::Agent,
    base: &str,
    project: &str,
    doctor_key: &str,
    rec: &tixology_agentd::agent_doctor::FiledFindingRecord,
    now: u64,
) -> PriorFindingState {
    if let Some(ref pid) = rec.proposal_id {
        let url = format!("{base}/projects/{project}/proposals/{pid}");
        let nonce = format!("doc-pchk-{}-{now}", &rec.error_signature[..12]);
        let Ok(auth) = tixology_identity::sign(doctor_key, &url, "GET", b"", now as i64, &nonce)
        else {
            return PriorFindingState::UnknownError("failed to sign proposal check".into());
        };
        let resp = match agent.get(&url).header("Authorization", &auth).call() {
            Ok(r) => r,
            Err(e) => return PriorFindingState::UnknownError(e.to_string()),
        };
        let (st, val) = read_ureq_status_and_json(resp);
        if st == 404 {
            // V3-S3: Stale/deleted proposal pointer must not wedge forever.
            return PriorFindingState::Terminal("not_found_404".into());
        }
        if st != 200 {
            return PriorFindingState::UnknownError(format!(
                "GET /proposals/{pid} returned HTTP {st}"
            ));
        }
        match val["outcome"].as_str().unwrap_or("") {
            "pending" => return PriorFindingState::StillPending(pid.clone()),
            "rejected" | "expired" => {
                return PriorFindingState::Terminal(
                    val["outcome"].as_str().unwrap_or("rejected").to_owned(),
                );
            }
            "approved" => {
                // Fall through to check approved task status below using real `change.id`.
                let real_id = val["change"]["id"].as_str().unwrap_or(&rec.finding_id);
                if real_id == "conflict-409"
                    || real_id == "pending-proposal"
                    || real_id == "unknown"
                {
                    return PriorFindingState::UnknownError(
                        "approved proposal missing real finding id".into(),
                    );
                }
                let t_url = format!("{base}/projects/{project}/tasks/{real_id}/status");
                let t_nonce = format!("doc-tchk-{}-{now}", &rec.error_signature[..12]);
                let Ok(t_auth) =
                    tixology_identity::sign(doctor_key, &t_url, "GET", b"", now as i64, &t_nonce)
                else {
                    return PriorFindingState::UnknownError(
                        "failed to sign approved task status check".into(),
                    );
                };
                let t_resp = match agent.get(&t_url).header("Authorization", &t_auth).call() {
                    Ok(r) => r,
                    Err(e) => return PriorFindingState::UnknownError(e.to_string()),
                };
                let (tst, tval) = read_ureq_status_and_json(t_resp);
                if tst == 404 {
                    return PriorFindingState::Terminal("not_found_404".into());
                }
                if tst == 200 {
                    let status = tval["status"].as_str().unwrap_or("");
                    return if matches!(status, "completed" | "closed" | "cancelled" | "rejected") {
                        PriorFindingState::Terminal(status.to_owned())
                    } else {
                        PriorFindingState::StillOpen(status.to_owned())
                    };
                }
                return PriorFindingState::UnknownError(format!(
                    "GET /tasks/{real_id}/status returned HTTP {tst}"
                ));
            }
            other => {
                return PriorFindingState::UnknownError(format!(
                    "unexpected proposal outcome '{other}'"
                ));
            }
        }
    }
    if rec.finding_id == "conflict-409" || rec.finding_id == "pending-proposal" {
        return PriorFindingState::ConflictRecoverable;
    }
    if rec.finding_id != "unknown" {
        let url = format!("{base}/projects/{project}/tasks/{}/status", rec.finding_id);
        let nonce = format!("doc-tchk-{}-{now}", &rec.error_signature[..12]);
        let Ok(auth) = tixology_identity::sign(doctor_key, &url, "GET", b"", now as i64, &nonce)
        else {
            return PriorFindingState::UnknownError("failed to sign task status check".into());
        };
        let resp = match agent.get(&url).header("Authorization", &auth).call() {
            Ok(r) => r,
            Err(e) => return PriorFindingState::UnknownError(e.to_string()),
        };
        let (st, val) = read_ureq_status_and_json(resp);
        if st == 404 {
            // V3-S3: Clear stale task pointer instead of wedging permanently.
            return PriorFindingState::Terminal("not_found_404".into());
        }
        if st == 200 {
            let status = val["status"].as_str().unwrap_or("");
            return if matches!(status, "completed" | "closed" | "cancelled" | "rejected") {
                PriorFindingState::Terminal(status.to_owned())
            } else {
                PriorFindingState::StillOpen(status.to_owned())
            };
        }
        return PriorFindingState::UnknownError(format!(
            "GET /tasks/{}/status returned HTTP {st}",
            rec.finding_id
        ));
    }
    PriorFindingState::ConflictRecoverable
}

fn is_valid_hex_sha256(sig: &str) -> bool {
    sig.len() == 64
        && sig
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// V4-S6: Open `--proposals-file` strictly (`O_NOFOLLOW`, regular file,
/// current uid, `mode & 0o077 == 0`, <= 4 MiB), validate 64-char lowercase hex
/// signatures, and re-redact every text field before sending.
fn read_private_proposals_file(
    path: &std::path::Path,
) -> Result<Vec<tixology_agentd::agent_doctor::DoctorBugProposalDraft>, (u8, String)> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    const MAX_PROPOSALS_BYTES: u64 = 4 * 1024 * 1024;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            (
                2,
                format!("cannot open proposals file {}: {e}", path.display()),
            )
        })?;
    let meta = file.metadata().map_err(|e| {
        (
            2,
            format!("cannot stat proposals file {}: {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err((
            2,
            format!("proposals file {} must be a regular file", path.display()),
        ));
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err((
            2,
            format!(
                "proposals file {} must be owned by current user",
                path.display()
            ),
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err((
            2,
            format!(
                "proposals file {} must have mode 0600 (no group/other access)",
                path.display()
            ),
        ));
    }
    if meta.len() > MAX_PROPOSALS_BYTES {
        return Err((
            2,
            format!("proposals file {} exceeds 4 MiB limit", path.display()),
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_PROPOSALS_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            (
                2,
                format!("cannot read proposals file {}: {e}", path.display()),
            )
        })?;
    let mut parsed: Vec<tixology_agentd::agent_doctor::DoctorBugProposalDraft> =
        serde_json::from_slice(&raw).map_err(|e| (2, format!("invalid proposals JSON: {e}")))?;
    for prop in &mut parsed {
        if !is_valid_hex_sha256(&prop.error_signature) {
            return Err((
                2,
                "invalid error_signature in proposals file: expected 64 lowercase hex characters"
                    .to_owned(),
            ));
        }
        prop.title = tixology_agentd::agent_doctor::redact_text(&prop.title, 256);
        // V5-B1 / V6-N1: Redact description line-by-line so newlines are
        // preserved and the validated `Error signature: <64hex>` line matches
        // direct filing byte-for-byte, while stripping any multi-line PEM
        // private key blocks and redacting secrets on every other line.
        let sig_line = format!("Error signature: {}", prop.error_signature);
        let mut in_pem_block = false;
        let mut cleaned_lines = Vec::new();
        for l in prop.description.lines().take(64) {
            if l == sig_line {
                in_pem_block = false;
                cleaned_lines.push(l.to_owned());
                continue;
            }
            if l.contains("-----BEGIN ") {
                in_pem_block = true;
                cleaned_lines.push("[REDACTED]".to_owned());
                if l.contains("-----END ") {
                    in_pem_block = false;
                }
                continue;
            }
            if in_pem_block {
                if l.contains("-----END ") {
                    in_pem_block = false;
                }
                continue;
            }
            cleaned_lines.push(tixology_agentd::agent_doctor::redact_text(l, 1024));
        }
        prop.description = cleaned_lines.join("\n");
        prop.evidence_note = tixology_agentd::agent_doctor::redact_text(&prop.evidence_note, 1024);
        prop.component = tixology_agentd::agent_doctor::sanitize_structured_id(&prop.component, 64);
        prop.task_ids = prop
            .task_ids
            .iter()
            .take(16)
            .map(|t| tixology_agentd::agent_doctor::sanitize_structured_id(t, 128))
            .collect();
    }
    Ok(parsed)
}

fn execute_doctor_cmd(cmd: &AgentDoctorCmd) -> Result<(), (u8, String)> {
    match cmd {
        AgentDoctorCmd::Resolve {
            config,
            overlay,
            no_overlay,
            placement,
            interval_seconds,
            investigation_parent_id,
            investigation_branch,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = tixology_config_core::native::load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &tixology_config_core::model::CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = tixology_pool_ops::agent_doctor::DoctorConfigOverrides {
                placement: placement.clone(),
                interval_seconds: *interval_seconds,
                investigation_parent_id: investigation_parent_id.clone(),
                investigation_branch: investigation_branch.clone(),
                ..Default::default()
            };
            let resolved = tixology_pool_ops::agent_doctor::resolve_agent_doctor_config(
                &loaded.config,
                &overrides,
            )
            .map_err(map_err)?;
            print_json(&serde_json::to_value(&resolved).map_err(fleet_err)?)
        }
        AgentDoctorCmd::VerifyGrants { grants } => {
            let raw = fs::read_to_string(grants)
                .map_err(|e| (2, format!("cannot read {}: {e}", grants.display())))?;
            let parsed: Vec<tixology_agentd::review_fix::TreeGrant> =
                serde_json::from_str(&raw).map_err(|e| (2, format!("invalid grants JSON: {e}")))?;
            tixology_agentd::agent_doctor::validate_agent_doctor_grants(&parsed)
                .map_err(|e| (2, e.to_string()))?;
            print_json(&json!({ "ok": true, "role": "agent_doctor", "count": parsed.len() }))
        }
        AgentDoctorCmd::VerifySigners { enrollment } => {
            let raw = fs::read_to_string(enrollment)
                .map_err(|e| (2, format!("cannot read {}: {e}", enrollment.display())))?;
            let parsed: tixology_agentd::agent_doctor::AgentDoctorEnrollment =
                serde_json::from_str(&raw)
                    .map_err(|e| (2, format!("invalid enrollment JSON: {e}")))?;
            parsed.validate().map_err(|e| (2, e.to_string()))?;
            print_json(&json!({
                "ok": true,
                "id": parsed.id,
                "project": parsed.project,
                "doctor_pubkey": parsed.doctor_pubkey().map_err(|e| (2, e.to_string()))?,
            }))
        }
        AgentDoctorCmd::Diagnose {
            input,
            state_dir,
            config,
            overlay,
            no_overlay,
            fleet_state_dir,
            supervision_assessment,
            journal,
            journal_instance,
            repo_root,
            pool_root,
            safe_prune,
            trigger,
        } => {
            // V2-B5: Enforce central config fail-closed before any pruning.
            let allow_prune = if *safe_prune {
                let policy = load_agent_doctor_policy_fail_closed(
                    config.as_deref(),
                    overlay.as_deref(),
                    *no_overlay,
                    repo_root.as_deref(),
                )?;
                if !policy.enabled {
                    return print_json(&json!({
                        "disabled": true,
                        "reason": "listeners.agent_doctor.enabled is false",
                        "pruned": [],
                    }));
                }
                policy.safe_worktree_prune
            } else {
                false
            };

            let now = fleet_now_secs();
            let (mut req, _refs) = build_enriched_doctor_input(
                input,
                trigger,
                now,
                fleet_state_dir.as_deref(),
                supervision_assessment.as_deref(),
                journal.as_deref(),
                journal_instance.as_deref(),
                repo_root.as_deref(),
                pool_root.as_deref(),
            )?;
            let mut ledger = match state_dir {
                Some(dir) => Some(
                    tixology_agentd::agent_doctor::AgentDoctorLedger::open(dir)
                        .map_err(fleet_err)?,
                ),
                None => None,
            };
            if let Some(ref l) = ledger {
                req.consecutive_external_failures = l.consecutive_external_failures();
            }
            let report = tixology_agentd::agent_doctor::diagnose_doctor_input(&req);
            if let Some(ref mut l) = ledger {
                l.record_diagnosis(&report, now).map_err(fleet_err)?;
            }
            let pruned = if allow_prune {
                maybe_safe_prune_worktrees(
                    fleet_state_dir.as_deref(),
                    repo_root.as_deref(),
                    pool_root.as_deref(),
                    req.min_orphan_age_secs,
                    ledger.as_mut(),
                    now,
                )?
            } else {
                vec![]
            };
            print_json(&json!({ "report": report, "pruned": pruned }))
        }
        AgentDoctorCmd::Tick {
            state_dir,
            input,
            origin,
            project,
            doctor_key_file,
            parent_task,
            config,
            overlay,
            no_overlay,
            force,
            skip_due_check,
            proposals_file,
            dedup_cooldown_seconds,
            dry_run,
            allow_loopback_http,
            fleet_state_dir,
            supervision_assessment,
            journal,
            journal_instance,
            repo_root,
            pool_root,
            safe_prune,
            trigger,
        } => {
            let now = fleet_now_secs();
            // V2-B5 / V3-N1: ALWAYS load workspace central config fail-closed.
            // If an explicit `--config <path>` does not exist, exit non-zero
            // instead of masquerading a typo as a deliberate disable!
            if let Some(cfg_path) = config.as_deref()
                && !cfg_path.is_file()
            {
                return Err((
                    2,
                    format!("explicit --config file not found: {}", cfg_path.display()),
                ));
            }
            let ad = match load_agent_doctor_policy_fail_closed(
                config.as_deref(),
                overlay.as_deref(),
                *no_overlay,
                repo_root.as_deref(),
            ) {
                Ok(cfg) => cfg,
                Err((code, reason)) => {
                    if config.is_some() {
                        return Err((code, reason));
                    }
                    return print_json(&json!({
                        "disabled": true,
                        "reason": reason,
                        "filed": [],
                        "deduplicated": [],
                        "pruned": [],
                    }));
                }
            };
            if !ad.enabled {
                return print_json(&json!({
                    "disabled": true,
                    "reason": "listeners.agent_doctor.enabled is false",
                    "filed": [],
                    "deduplicated": [],
                    "pruned": [],
                }));
            }
            let policy_auto_file = ad.auto_file_harness_bugs;
            let policy_safe_prune = *safe_prune && ad.safe_worktree_prune;
            let policy_interval = ad.interval_seconds;
            let policy_dwell_sla = ad.stuck_dwell_sla_seconds;
            let policy_max_recovery = ad.max_recovery_attempts;
            let cooldown_secs = dedup_cooldown_seconds.unwrap_or(ad.dedup_cooldown_seconds);

            let base = validate_http_base_url(origin, *allow_loopback_http, "--origin")?;
            let doctor_key = read_private_hex_key(doctor_key_file, "--doctor-key-file")?;

            // V4-B4 & V4-S6: When `--proposals-file` is provided, validate it
            // strictly and skip `build_enriched_doctor_input` so a corrupt
            // fleet ledger never blocks filing!
            let (report_opt, proposals, suppress_external_record, min_orphan_age_secs) =
                if let Some(pf) = proposals_file {
                    let parsed_props = read_private_proposals_file(pf)?;
                    let ledger = tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                        .map_err(fleet_err)?;
                    if trigger == "hourly"
                        && !*force
                        && !*skip_due_check
                        && !ledger.is_hourly_due(now, policy_interval)
                    {
                        return print_json(&json!({
                            "skipped_not_due": true,
                            "interval_seconds": policy_interval,
                            "filed": [],
                            "deduplicated": [],
                            "pruned": [],
                            "status": ledger.sanitized_status(now),
                        }));
                    }
                    // Release ledger lock immediately before any HTTP calls (V4-B3).
                    drop(ledger);
                    (None, parsed_props, false, 3600u64)
                } else {
                    let (mut req, _refs) = build_enriched_doctor_input(
                        input,
                        trigger,
                        now,
                        fleet_state_dir.as_deref(),
                        supervision_assessment.as_deref(),
                        journal.as_deref(),
                        journal_instance.as_deref(),
                        repo_root.as_deref(),
                        pool_root.as_deref(),
                    )?;
                    req.dwell_sla_secs = policy_dwell_sla;
                    req.max_recovery_attempts = policy_max_recovery;
                    let min_age = req.min_orphan_age_secs;

                    let mut ledger =
                        tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                            .map_err(fleet_err)?;
                    // `--force` / `--skip-due-check` bypass ONLY hourly interval checks when enabled = true.
                    if trigger == "hourly"
                        && !*force
                        && !*skip_due_check
                        && !ledger.is_hourly_due(now, policy_interval)
                    {
                        return print_json(&json!({
                            "skipped_not_due": true,
                            "interval_seconds": policy_interval,
                            "filed": [],
                            "deduplicated": [],
                            "pruned": [],
                            "status": ledger.sanitized_status(now),
                        }));
                    }
                    req.consecutive_external_failures = ledger.consecutive_external_failures();
                    let rep = tixology_agentd::agent_doctor::diagnose_doctor_input(&req);
                    let in_backoff = ledger.backoff_until().is_some_and(|u| u > now);
                    let suppress = in_backoff
                        && !*force
                        && rep.external_count > 0
                        && rep.harness_bug_count == 0;
                    if !suppress {
                        ledger.record_diagnosis(&rep, now).map_err(fleet_err)?;
                    }
                    let props = rep.bug_proposals.clone();
                    // Release ledger lock immediately before any HTTP calls (V4-B3).
                    drop(ledger);
                    (Some(rep), props, suppress, min_age)
                };

            let mut filed = Vec::new();
            let mut deduplicated = Vec::new();
            let mut skipped_dry_run = Vec::new();
            let mut skipped_policy = Vec::new();
            let mut errors = Vec::new();
            let agent = build_fleet_http_agent();

            // V4-B3 & V4-B4: Execute ALL HTTP filing BEFORE pruning, and NEVER
            // hold the doctor ledger `flock` across HTTP calls!
            for prop in &proposals {
                if !is_valid_hex_sha256(&prop.error_signature) {
                    errors.push(json!({
                        "error_signature": tixology_agentd::agent_doctor::sanitize_structured_id(&prop.error_signature, 64),
                        "stage": "validation",
                        "error": "invalid error_signature",
                    }));
                    continue;
                }
                let (should_file, prev_record) = {
                    let mut ledger =
                        tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                            .map_err(fleet_err)?;
                    let sf = ledger.should_file_finding(&prop.error_signature, now);
                    if !sf {
                        ledger
                            .record_dedup_hit(&prop.error_signature, now)
                            .map_err(fleet_err)?;
                    }
                    let prev = ledger.filed_record(&prop.error_signature).cloned();
                    (sf, prev)
                };
                if !should_file {
                    deduplicated.push(json!({
                        "error_signature": prop.error_signature,
                        "source": "local_cooldown",
                    }));
                    continue;
                }
                if !policy_auto_file {
                    skipped_policy.push(json!({
                        "error_signature": prop.error_signature,
                        "reason": "auto_file_harness_bugs_disabled",
                    }));
                    continue;
                }
                if *dry_run {
                    skipped_dry_run.push(json!({
                        "error_signature": prop.error_signature,
                        "title": prop.title,
                    }));
                    continue;
                }

                // V2-B2 / V4-S2: Before advancing `recurrence_epoch`, verify on
                // the server that any previously filed proposal/finding is
                // terminal. For `ConflictRecoverable` (no recorded proposal_id),
                // advance the epoch once conflict cooldown expires instead of
                // blocking silently forever!
                let mut advance_epoch = false;
                if let Some(prev) = prev_record {
                    match check_prior_finding_state(&agent, &base, project, &doctor_key, &prev, now)
                    {
                        PriorFindingState::StillPending(pid) => {
                            let mut ledger =
                                tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                                    .map_err(fleet_err)?;
                            ledger
                                .refresh_cooldown(
                                    &prop.error_signature,
                                    now,
                                    cooldown_secs,
                                    Some("pending"),
                                )
                                .map_err(fleet_err)?;
                            deduplicated.push(json!({
                                "error_signature": prop.error_signature,
                                "existing_proposal_id": pid,
                                "source": "remote_pending_proposal",
                            }));
                            continue;
                        }
                        PriorFindingState::StillOpen(status) => {
                            let mut ledger =
                                tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                                    .map_err(fleet_err)?;
                            ledger
                                .refresh_cooldown(
                                    &prop.error_signature,
                                    now,
                                    cooldown_secs,
                                    Some(&status),
                                )
                                .map_err(fleet_err)?;
                            deduplicated.push(json!({
                                "error_signature": prop.error_signature,
                                "existing_id": prev.finding_id,
                                "server_status": status,
                                "source": "remote_open_finding",
                            }));
                            continue;
                        }
                        PriorFindingState::Terminal(_) | PriorFindingState::ConflictRecoverable => {
                            advance_epoch = true;
                        }
                        PriorFindingState::UnknownError(msg) => {
                            // Fail safe: do NOT advance epoch or spam a duplicate when
                            // server status cannot be verified.
                            errors.push(json!({
                                "error_signature": prop.error_signature,
                                "stage": "prior_status_check",
                                "error": msg,
                            }));
                            continue;
                        }
                    }
                }

                let (idempotency_key, recurrence_epoch) = if advance_epoch {
                    let ledger = tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                        .map_err(fleet_err)?;
                    ledger.next_idempotency_key(&prop.error_signature, now)
                } else {
                    (prop.idempotency_key.clone(), 0)
                };

                // 1. Check remote open duplicates via POST /projects/{project}/tasks/duplicates
                let dup_url = format!("{base}/projects/{project}/tasks/duplicates");
                let dup_body = serde_json::to_vec(&json!({
                    "proposed": {
                        "title": prop.title,
                        "document": {
                            "error_signature": prop.error_signature,
                            "error_signatures": [prop.error_signature],
                            "description": prop.description,
                        },
                    },
                    "limit": 10,
                    "include_completed": false,
                }))
                .map_err(fleet_err)?;
                let dup_nonce = format!("doc-dup-{}-{}", &prop.error_signature[..12], now);
                let dup_auth = tixology_identity::sign(
                    &doctor_key,
                    &dup_url,
                    "POST",
                    &dup_body,
                    now as i64,
                    &dup_nonce,
                )
                .map_err(|_| (1, "failed to sign duplicates lookup".to_owned()))?;
                let dup_resp = match agent
                    .post(&dup_url)
                    .header("Authorization", &dup_auth)
                    .header("Content-Type", "application/json")
                    .send(&dup_body[..])
                {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(json!({
                            "error_signature": prop.error_signature,
                            "stage": "duplicates",
                            "error": e.to_string(),
                        }));
                        continue;
                    }
                };
                let (dup_status, dup_val) = read_ureq_status_and_json(dup_resp);
                if dup_status != 200 {
                    errors.push(json!({
                        "error_signature": prop.error_signature,
                        "stage": "duplicates",
                        "http_status": dup_status,
                    }));
                    continue;
                }
                let matched_id = dup_val["matches"].as_array().and_then(|arr| {
                    arr.iter().find_map(|m| {
                        let score = m["score"].as_u64().unwrap_or(0);
                        let has_sig = m["reasons"].as_array().is_some_and(|rs| {
                            rs.iter()
                                .any(|r| r["kind"].as_str() == Some("error_signature"))
                        });
                        if has_sig || score >= 55 {
                            m["id"].as_str().map(str::to_owned)
                        } else {
                            None
                        }
                    })
                });
                if let Some(existing_id) = matched_id {
                    let mut ledger =
                        tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                            .map_err(fleet_err)?;
                    ledger
                        .record_filed_finding_with_evidence(
                            &prop.error_signature,
                            &idempotency_key,
                            &existing_id,
                            None,
                            Some("open"),
                            "dedup_existing",
                            &prop.title,
                            &prop.component,
                            prop.reason.reason_code(),
                            Some(&prop.evidence_note),
                            now,
                            cooldown_secs,
                            recurrence_epoch,
                        )
                        .map_err(fleet_err)?;
                    ledger
                        .record_dedup_hit(&prop.error_signature, now)
                        .map_err(fleet_err)?;
                    deduplicated.push(json!({
                        "error_signature": prop.error_signature,
                        "existing_id": existing_id,
                        "source": "remote_duplicates",
                    }));
                    continue;
                }

                // 2. V2-B2: Check real `GET /projects/{project}/proposals` for
                // any pending proposal matching this signature or title.
                match find_remote_pending_proposal(
                    &agent,
                    &base,
                    project,
                    &doctor_key,
                    &prop.error_signature,
                    &prop.title,
                    now,
                ) {
                    Ok(Some((pending_pid, change_id))) => {
                        let stored_finding_id = change_id.as_deref().unwrap_or("unknown");
                        let mut ledger =
                            tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                                .map_err(fleet_err)?;
                        ledger
                            .record_filed_finding_with_evidence(
                                &prop.error_signature,
                                &idempotency_key,
                                stored_finding_id,
                                Some(&pending_pid),
                                Some("pending"),
                                "dedup_pending",
                                &prop.title,
                                &prop.component,
                                prop.reason.reason_code(),
                                Some(&prop.evidence_note),
                                now,
                                cooldown_secs,
                                recurrence_epoch,
                            )
                            .map_err(fleet_err)?;
                        ledger
                            .record_dedup_hit(&prop.error_signature, now)
                            .map_err(fleet_err)?;
                        deduplicated.push(json!({
                            "error_signature": prop.error_signature,
                            "existing_proposal_id": pending_pid,
                            "existing_id": change_id,
                            "source": "remote_pending_proposal",
                        }));
                        continue;
                    }
                    Ok(None) => {}
                    Err(msg) => {
                        errors.push(json!({
                            "error_signature": prop.error_signature,
                            "stage": "proposals_list",
                            "error": msg,
                        }));
                        continue;
                    }
                }

                // 3. File SUGGEST proposal via POST /projects/{project}/tasks/add
                let add_url = format!("{base}/projects/{project}/tasks/add");
                let add_body = serde_json::to_vec(&json!({
                    "title": prop.title,
                    "description": prop.description,
                    "kind": "bug",
                    "parent": parent_task,
                    "idempotency_key": idempotency_key,
                }))
                .map_err(fleet_err)?;
                let add_nonce = format!("doc-add-{}-{}", &prop.error_signature[..12], now);
                let add_auth = tixology_identity::sign(
                    &doctor_key,
                    &add_url,
                    "POST",
                    &add_body,
                    now as i64,
                    &add_nonce,
                )
                .map_err(|_| (1, "failed to sign finding proposal".to_owned()))?;
                let add_resp = match agent
                    .post(&add_url)
                    .header("Authorization", &add_auth)
                    .header("Content-Type", "application/json")
                    .send(&add_body[..])
                {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(json!({
                            "error_signature": prop.error_signature,
                            "stage": "add",
                            "error": e.to_string(),
                        }));
                        continue;
                    }
                };
                let (add_status, add_val) = read_ureq_status_and_json(add_resp);
                if add_status == 409 {
                    let mut ledger =
                        tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                            .map_err(fleet_err)?;
                    ledger
                        .record_filed_finding_with_evidence(
                            &prop.error_signature,
                            &idempotency_key,
                            "conflict-409",
                            None,
                            Some("conflict"),
                            "dedup_conflict",
                            &prop.title,
                            &prop.component,
                            prop.reason.reason_code(),
                            Some(&prop.evidence_note),
                            now,
                            cooldown_secs,
                            recurrence_epoch,
                        )
                        .map_err(fleet_err)?;
                    ledger
                        .record_dedup_hit(&prop.error_signature, now)
                        .map_err(fleet_err)?;
                    deduplicated.push(json!({
                        "error_signature": prop.error_signature,
                        "source": "http_409_conflict",
                    }));
                    continue;
                }
                if !matches!(add_status, 200 | 201) {
                    errors.push(json!({
                        "error_signature": prop.error_signature,
                        "stage": "add",
                        "http_status": add_status,
                    }));
                    continue;
                }
                let mode = add_val["mode"].as_str().unwrap_or("");
                if mode != "suggest" {
                    return Err((
                        1,
                        format!("Agent Doctor expected mode=suggest on /tasks/add, got '{mode}'"),
                    ));
                }
                let finding_id = add_val["id"].as_str().unwrap_or("unknown").to_owned();
                let proposal_id = add_val["proposal_id"].as_str().map(str::to_owned);
                {
                    let mut ledger =
                        tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                            .map_err(fleet_err)?;
                    ledger
                        .record_filed_finding_with_evidence(
                            &prop.error_signature,
                            &idempotency_key,
                            &finding_id,
                            proposal_id.as_deref(),
                            Some("pending"),
                            mode,
                            &prop.title,
                            &prop.component,
                            prop.reason.reason_code(),
                            Some(&prop.evidence_note),
                            now,
                            cooldown_secs,
                            recurrence_epoch,
                        )
                        .map_err(fleet_err)?;
                }
                filed.push(json!({
                    "finding_id": finding_id,
                    "proposal_id": proposal_id,
                    "mode": mode,
                    "error_signature": prop.error_signature,
                    "idempotency_key": idempotency_key,
                }));
            }

            // V4-B4: Run safe pruning AFTER filing so a corrupt fleet ledger or
            // git/prune error can never prevent harness bug proposals from filing.
            let pruned = if policy_safe_prune && !*dry_run {
                let mut ledger = tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                    .map_err(fleet_err)?;
                match maybe_safe_prune_worktrees(
                    fleet_state_dir.as_deref(),
                    repo_root.as_deref(),
                    pool_root.as_deref(),
                    min_orphan_age_secs,
                    Some(&mut ledger),
                    now,
                ) {
                    Ok(p) => p,
                    Err((_code, msg)) => {
                        errors.push(json!({
                            "stage": "safe_prune",
                            "error": tixology_agentd::agent_doctor::redact_text(&msg, 256),
                        }));
                        vec![]
                    }
                }
            } else {
                vec![]
            };

            let status = {
                let ledger = tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                    .map_err(fleet_err)?;
                ledger.sanitized_status(now)
            };
            let out_json = json!({
                "report": report_opt,
                "filed": filed,
                "deduplicated": deduplicated,
                "skipped_dry_run": skipped_dry_run,
                "skipped_policy": skipped_policy,
                "errors": errors,
                "pruned": pruned,
                "backoff_suppressed": suppress_external_record,
                "status": status,
            });
            print_json(&out_json)?;
            // V2-S7: Return non-zero exit status when server filing failed.
            if !out_json["errors"].as_array().is_some_and(Vec::is_empty) {
                return Err((
                    1,
                    "one or more Agent Doctor filing requests failed".to_owned(),
                ));
            }
            Ok(())
        }
        AgentDoctorCmd::Status { state_dir } => {
            let now = fleet_now_secs();
            let ledger = tixology_agentd::agent_doctor::AgentDoctorLedger::open(state_dir)
                .map_err(fleet_err)?;
            print_json(&ledger.sanitized_status(now))
        }
        AgentDoctorCmd::RenderTimer {
            root,
            manager,
            interval_seconds,
            agentd_bin,
        } => {
            let mgr = match manager.as_str() {
                "launchd" => tixology_agentd::manager::Manager::Launchd,
                "systemd" => tixology_agentd::manager::Manager::Systemd,
                _ => return Err((2, "manager must be launchd or systemd".to_owned())),
            };
            // B2: Resolve `tix-agentd` executable instead of `checked_executable()` (which returned `tix`).
            let exe = resolve_agentd_executable(agentd_bin.as_deref())?;
            let rendered =
                tixology_agentd::manager::render_doctor_timer(mgr, root, &exe, *interval_seconds)
                    .map_err(fleet_err)?;
            print!("{rendered}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_github_next_link;

    #[test]
    fn parse_github_next_link_accepts_same_origin_and_rejects_cross_origin() {
        let base = "https://api.github.com";
        let ok = parse_github_next_link(
            Some("<https://api.github.com/repos/o/r/commits/abc/check-runs?per_page=100&page=2>; rel=\"next\""),
            base,
        )
        .unwrap();
        assert_eq!(
            ok.as_deref(),
            Some("https://api.github.com/repos/o/r/commits/abc/check-runs?per_page=100&page=2")
        );

        assert!(
            parse_github_next_link(Some("<https://evil.example/next>; rel=\"next\""), base)
                .is_err()
        );
        assert!(
            parse_github_next_link(
                Some("<https://api.github.com.evil.example/next>; rel=\"next\""),
                base
            )
            .is_err()
        );
        assert_eq!(
            parse_github_next_link(
                Some(
                    "<https://api.github.com/repos/o/r/commits/abc/check-runs?page=1>; rel=\"prev\""
                ),
                base,
            )
            .unwrap(),
            None
        );
    }
}
