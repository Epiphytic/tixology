//! Thin CLI subcommands delegating CI driver, event admission, shadow gates,
//! release helpers, workflow conversion, image policy, and bridge plugins to
//! `tixology-ci-ops`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::{Value, json};
use tixology_ci_ops::{
    BeadsSyncBridge, CiOpsError, CiResult, GithubEventsBridge, QueueWatcherBridge,
    bridges::{
        beads_sync,
        github_events::{GithubPrPoller, PollConfig},
        queue_watcher::{self, Rules},
    },
    convert,
    detached_integrator::{
        CloseoutWorkItem, DetachedIntegratorConfigOverrides, IntegratorKey, IntegratorMergeClient,
        IntegratorOntologyClient, IntegratorReservation, IntegratorServerClient,
        IntegratorStateStore, IntegratorStepState, LocalReadOnlyGitVerifier,
        LocalSlotCleanupClient, MergeBrokerStatus, RevocationHandoff,
        resolve_detached_integrator_config, run_detached_integrator_tick, validate_cleanup_root,
        verify_three_party_separation,
    },
    driver, event, images, migration,
    process::{
        ProcessOptions, ensure_private_dir, flock_dir_exclusive, now_unix_ms, now_unix_secs,
        open_private_read, parse_unique_json, run_with_deadline, sha256_hex,
        verify_webhook_signature,
    },
    release::{self, SemVer},
    release_prepare::{self, PrepareGithubApi},
    release_publish::{self, PublishParams, ReleaseGithubClient, VerifyReleaseParams},
    review::{
        CiServerClient, DetachedReviewServerClient, DetachedReviewTickParams,
        LocalProcessReviewRunner, MAX_REVIEW_DIFF_BYTES, MAX_REVIEW_INSTRUCTIONS_BYTES,
        MAX_REVIEW_METADATA_BYTES, PluginReviewDriverHost, PluginReviewDriverParams,
        ReviewConfigOverrides, resolve_review_listener_config, run_detached_review_tick,
    },
    review_fix::{
        CiCheckState, CiStatusReport, CommandOntologyReconciler, CommandVerificationRunner,
        EscalationReason, ExpectedVerdictBinding, LocalGitWorktreeManager, OntologyReconciler,
        PrBrokerClient, PrUpsertResult, ProcessFixExecutor, RetryAttemptKey, RetryBucket,
        RetryReservation, RetryStateStore, ReviewFixConfigOverrides, ReviewFixContext,
        ReviewFixOutcome, ReviewFixWorkItem, ReviewHandoffClient, TicketSnapshot,
        VerificationRunner, classify_ticket_ownership, parse_broker_endpoint_url,
        resolve_review_fix_listener_config, run_review_fix_tick, verify_consumed_verdict,
    },
    schemas,
};
use tixology_config_core::{CliOverrides, native::load_workspace_config};
use tixology_identity::evidence::checks::{
    ReviewRecord, sign_review_record_deterministic, verify_review_record,
};
use tixology_plugin_harness::{HarnessAdapter, HarnessKind, SystemHarnessBackend};
use tixology_plugin_sdk::{
    BridgeConformanceFixture, BridgeEnvelope, PluginConfig, PluginPlatform, PreflightContext,
    SandboxPlugin, TixPlugin, assert_conformance_passed, run_bridge_conformance,
};
use url::Url;
use zeroize::Zeroizing;

#[derive(clap::Subcommand)]
pub enum CiOpsCommand {
    /// Serial CI listener slot operations
    #[command(subcommand)]
    Driver(DriverCmd),
    /// GitHub PR webhook admission and stale request controls
    #[command(subcommand)]
    Event(EventCmd),
    /// Shadow gate evaluation and reporting
    #[command(subcommand)]
    Shadow(ShadowCmd),
    /// Release version bump, dep-info check, and offline self-checks
    #[command(subcommand)]
    Release(Box<ReleaseCmd>),
    /// Frozen GitHub Actions workflow conversion and deterministic verification
    Convert(ConvertArgs),
    /// Container image policy and pin verification
    #[command(subcommand)]
    Images(ImagesCmd),
    /// CI migration catalog, profiles, evidence, parity, rollback, and shadow audit
    #[command(subcommand)]
    Migration(MigrationCmd),
    /// Unified bridge plugin operations (github-events, beads-sync, queue-watcher)
    #[command(subcommand)]
    Bridge(BridgeCmd),
    /// Unified configurable plugin-backed ticket review listener
    #[command(subcommand)]
    Review(Box<ReviewCmd>),
    /// Configurable Review-Fix, PR, ontology prep, and Integrator-handoff listener (AAF-02)
    #[command(subcommand)]
    ReviewFix(Box<ReviewFixCmd>),
    /// Independent Detached-Review and Integrator closeout agent (AAF-03)
    #[command(subcommand)]
    Integrator(Box<IntegratorCmd>),
    /// Isolated Release Agent with separate network perspective and permissions (AAF-04)
    #[command(subcommand)]
    ReleaseAgent(Box<ReleaseAgentCmd>),
}

#[derive(clap::Args)]
pub struct ReleaseAgentResolveArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    placement: Option<String>,
    #[arg(long)]
    network_isolation_mode: Option<String>,
    #[arg(long)]
    release_mode: Option<String>,
    #[arg(long)]
    repository: Option<String>,
    #[arg(long)]
    repository_id: Option<i64>,
    #[arg(long)]
    max_slots: Option<u32>,
    #[arg(long)]
    max_retries: Option<u32>,
    #[arg(long)]
    base_branch: Option<String>,
    #[arg(long)]
    verify_local_cli_install: Option<bool>,
}

#[derive(clap::Args)]
pub struct ReleaseAgentTickArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    enrollment: PathBuf,
    #[arg(long)]
    grants: PathBuf,
    #[arg(long)]
    work_item: PathBuf,
    #[arg(long)]
    placement_attestation: Option<PathBuf>,
    #[arg(long)]
    provisioner_pubkey: Option<String>,
    #[arg(long)]
    expected_host_id: Option<String>,
    #[arg(long)]
    prepare_inputs: Option<PathBuf>,
    #[arg(long)]
    publish_inputs: Option<PathBuf>,
    #[arg(long)]
    expected_publisher_login: Option<String>,
    #[arg(long)]
    expected_publisher_id: Option<i64>,
    #[arg(long)]
    attestation_verifier_bin: Option<PathBuf>,
    #[arg(long)]
    recover_abandoned: bool,
    #[arg(long)]
    setup_script: Option<PathBuf>,
    #[arg(long)]
    install_dir: Option<PathBuf>,
    #[arg(long)]
    api_base: Option<String>,
    #[arg(long)]
    upload_base: Option<String>,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long)]
    tix_bin: Option<PathBuf>,
    #[arg(long)]
    origin: Option<String>,
    #[arg(long)]
    profile: Option<String>,
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum ReleaseAgentCmd {
    /// Resolve effective release_agent configuration from central config and overrides
    Resolve(Box<ReleaseAgentResolveArgs>),
    /// Verify a JSON grant list against the AAF-01 Section 3.5 Isolated Release Agent ceiling
    VerifyGrants {
        #[arg(long)]
        grants: PathBuf,
    },
    /// Verify a ReleaseAgentEnrollment JSON file (separation, isolation, allowlist)
    VerifyEnrollment {
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Verify installed tix and tixology --version outputs match expected stable tag
    VerifyCliInstall {
        #[arg(long)]
        tag: String,
        #[arg(long)]
        install_dir: Option<PathBuf>,
        #[arg(long)]
        tix_bin: Option<PathBuf>,
        #[arg(long)]
        tixology_bin: Option<PathBuf>,
    },
    /// Read summary status from a private 0700 Isolated Release Agent ledger directory
    LedgerStatus {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        max_retries: Option<u32>,
    },
    /// Execute one durable Isolated Release Agent tick (fail-closed)
    Tick(Box<ReleaseAgentTickArgs>),
}

#[derive(clap::Args)]
pub struct IntegratorTickArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    repo_root: PathBuf,
    #[arg(long)]
    work_item: Option<PathBuf>,
    #[arg(long)]
    from_queue: bool,
    #[arg(long)]
    grants: PathBuf,
    #[arg(long)]
    integrator_pubkey: String,
    #[arg(long)]
    key_file: PathBuf,
    #[arg(long)]
    enrollment: Option<PathBuf>,
    #[arg(long)]
    cleanup_root: Option<PathBuf>,
    #[arg(long)]
    execute_revoke: bool,
    #[arg(long)]
    merge_endpoint: Option<String>,
    #[arg(long)]
    allow_loopback_http: bool,
    #[arg(long)]
    origin: Option<String>,
    #[arg(long)]
    project: Option<String>,
    #[arg(long)]
    tix_bin: Option<PathBuf>,
    #[arg(long)]
    ontology_state_dir: Option<PathBuf>,
    #[arg(long)]
    allow_non_official_origin: bool,
    #[arg(long)]
    recover_abandoned: bool,
}

#[derive(clap::Args)]
pub struct IntegratorResolveArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    placement: Option<String>,
    #[arg(long)]
    max_slots: Option<u32>,
    #[arg(long)]
    max_retries: Option<u32>,
    #[arg(long)]
    base_branch: Option<String>,
    #[arg(long)]
    merge_strategy: Option<String>,
    #[arg(long)]
    publish_ontology_on_merge: Option<bool>,
    #[arg(long)]
    revoke_builder_on_closeout: Option<bool>,
}

#[derive(clap::Subcommand)]
pub enum IntegratorCmd {
    /// Resolve effective detached_integrator configuration from central config and overrides
    Resolve(Box<IntegratorResolveArgs>),
    /// Execute one durable Detached-Review Integrator tick
    Tick(Box<IntegratorTickArgs>),
    /// Verify strict canonical BIP-340 three-party separation
    VerifySeparation {
        #[arg(long)]
        builder_pubkey: String,
        #[arg(long)]
        reviewer_pubkey: String,
        #[arg(long)]
        integrator_pubkey: String,
    },
    /// Verify a JSON grant list against the AAF-01 Section 3.4 Detached-Review Integrator ceiling
    VerifyGrants {
        #[arg(long)]
        grants: PathBuf,
    },
    /// Read summary status from a private 0700 Detached-Review Integrator ledger directory
    LedgerStatus {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        max_retries: Option<u32>,
    },
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum ReviewFixCmd {
    /// Resolve effective review_fix listener configuration from central config and overrides
    Resolve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        placement: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        max_slots: Option<u32>,
        #[arg(long)]
        max_retries: Option<u32>,
        #[arg(long)]
        base_branch: Option<String>,
    },
    /// Execute one durable Review-Fix listener tick using real Git worktree, ledger, fixer, checks, and broker/handoff HTTP adapters
    Tick {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        placement: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        max_slots: Option<u32>,
        #[arg(long)]
        max_retries: Option<u32>,
        #[arg(long)]
        base_branch: Option<String>,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        repo_root: PathBuf,
        #[arg(long)]
        worktree_root: PathBuf,
        #[arg(long)]
        work_item: PathBuf,
        #[arg(long)]
        grants: PathBuf,
        #[arg(long)]
        enrollment: Option<PathBuf>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        reviewer_pubkey: String,
        #[arg(long)]
        fixer_pubkey: String,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        broker_endpoint: Option<String>,
        #[arg(long)]
        handoff_endpoint: Option<String>,
        #[arg(long)]
        allow_loopback_http: bool,
        #[arg(long)]
        fixer_executable: Option<String>,
        #[arg(long = "verify-cmd", allow_hyphen_values = true)]
        verify_cmd: Vec<String>,
        #[arg(long = "ontology-cmd", allow_hyphen_values = true)]
        ontology_cmd: Vec<String>,
        #[arg(long = "lean-drift-cmd", allow_hyphen_values = true)]
        lean_drift_cmd: Vec<String>,
        #[arg(long = "redact-env")]
        redact_envs: Vec<String>,
        #[arg(long, default_value_t = 300)]
        timeout_seconds: u64,
        #[arg(long)]
        recover_abandoned: bool,
    },
    /// Classify ticket ownership for Review-Fix routing
    Classify {
        #[arg(long)]
        input: PathBuf,
    },
    /// Verify a signed DSSE ReviewRecord verdict against distinct reviewer/fixer keys and full binding
    VerifyVerdict {
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        reviewer_pubkey: String,
        #[arg(long)]
        fixer_pubkey: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        repository: String,
        #[arg(long)]
        pr: u32,
        #[arg(long)]
        revision: i32,
        #[arg(long)]
        handoff_operation_id: String,
        #[arg(long)]
        task: String,
        #[arg(long)]
        head: String,
    },
    /// Verify a JSON grant list against the AAF-01 Section 3.3 Review-Fix ceiling
    VerifyGrants {
        #[arg(long)]
        grants: PathBuf,
    },
    /// Read summary status from a private 0700 Review-Fix retry ledger directory
    LedgerStatus {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        max_retries: Option<u32>,
    },
}

#[derive(clap::Args)]
pub struct DetachedTickArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    source_repo: PathBuf,
    #[arg(long)]
    scratch_root: PathBuf,
    #[arg(long)]
    base_branch: String,
    #[arg(long)]
    repository: String,
    #[arg(long)]
    pr_number: u32,
    #[arg(long)]
    project: String,
    #[arg(long)]
    reviewer_pubkey: String,
    #[arg(long)]
    key_file: PathBuf,
    #[arg(long)]
    enrollment: Option<PathBuf>,
    #[arg(long)]
    instructions: PathBuf,
    #[arg(long)]
    origin: Option<String>,
    #[arg(long)]
    tix_bin: Option<PathBuf>,
    #[arg(long)]
    harness: Option<String>,
    #[arg(long)]
    model: Option<String>,
    #[arg(long = "arg")]
    args: Vec<String>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    preset: Option<String>,
    #[arg(long, default_value_t = 900)]
    lease_seconds: i64,
    #[arg(long, default_value_t = 120)]
    timeout_seconds: u64,
}

#[derive(clap::Args)]
pub struct ReviewTickArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    listener_config: PathBuf,
    #[arg(long)]
    issuer_key_file: Option<PathBuf>,
    #[arg(long)]
    issuer_endpoint: Option<String>,
    #[arg(long)]
    allow_loopback_issuer_http: bool,
    #[arg(long)]
    workspace: PathBuf,
    #[arg(long)]
    diff: PathBuf,
    #[arg(long)]
    instructions: PathBuf,
    #[arg(long)]
    prompt_metadata: Option<PathBuf>,
    #[arg(long)]
    harness: Option<String>,
    #[arg(long)]
    mode: Option<String>,
    #[arg(long)]
    placement: Option<String>,
    #[arg(long)]
    model: Option<String>,
    #[arg(long = "arg")]
    args: Vec<String>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    preset: Option<String>,
    #[arg(long = "redact-env")]
    redact_envs: Vec<String>,
    #[arg(long, default_value_t = 120)]
    timeout_seconds: u64,
    #[arg(long)]
    shadow_timing: bool,
}

#[derive(clap::Subcommand)]
pub enum ReviewCmd {
    /// Resolve effective review listener configuration from central config and overrides
    Resolve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        placement: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        preset: Option<String>,
    },
    /// Execute one unified review listener tick using injected Layer 3 plugins on driver::tick
    Tick(Box<ReviewTickArgs>),
    /// Execute one detached-review-v1 acquire/decision tick inside a disposable checkout
    DetachedTick(Box<DetachedTickArgs>),
    /// Deterministically sign a canonical ReviewRecord JSON file with a private 0600 key file
    Sign {
        #[arg(long)]
        record: PathBuf,
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Verify a signed DSSE ReviewRecord envelope against an expected signer pubkey
    Verify {
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        expected_record_sha256: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum DriverCmd {
    /// Run one serial CI listener slot tick
    Tick {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        shadow_timing: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum EventCmd {
    /// Validate an approved pin and plan JSON pair and emit its canonical snapshot
    Snapshot {
        #[arg(long)]
        pin: PathBuf,
        #[arg(long)]
        plan: PathBuf,
    },
    /// Poll open same-repository pull requests and emit bridge envelopes
    Poll {
        #[arg(long)]
        repository: String,
        #[arg(long)]
        repository_id: i64,
        #[arg(long, default_value = "main")]
        base_branch: String,
        #[arg(long, default_value_t = 30)]
        per_page: u32,
        #[arg(long, default_value_t = 1)]
        revision: u64,
        #[arg(long, default_value = "https://api.github.com")]
        api_base: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        state_file: Option<PathBuf>,
        #[arg(long)]
        interval_secs: Option<u64>,
        #[arg(long)]
        max_iterations: Option<u64>,
        #[command(flatten)]
        app: GithubAppAuth,
    },
}

#[derive(clap::Args)]
pub struct GithubAppAuth {
    #[arg(long)]
    app_id: Option<u64>,
    #[arg(long)]
    installation_id: Option<u64>,
    #[arg(long)]
    private_key_path: Option<PathBuf>,
}

const INCOMPLETE_GITHUB_APP_AUTH: &str =
    "--app-id, --installation-id, and --private-key-path are required together";

impl GithubAppAuth {
    fn requested(&self) -> bool {
        self.app_id.is_some() || self.installation_id.is_some() || self.private_key_path.is_some()
    }

    fn resolve(&self, base: &str) -> Result<Option<Zeroizing<String>>, (u8, String)> {
        resolve_github_app_token(
            self.app_id,
            self.installation_id,
            self.private_key_path.as_deref(),
            base,
        )
    }
}

#[derive(clap::Subcommand)]
pub enum ShadowCmd {
    /// Evaluate a shadow gate over a JSON checks array (fails closed on empty/optional-only)
    EvaluateGate {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 1.0)]
        min_pass_rate: f64,
    },
    /// Validate shadow check identities are unique, prefixed, and disjoint from live/protected checks
    ValidateIdentities {
        #[arg(long)]
        input: PathBuf,
    },
    /// Validate a multi-pool shadow gate pin JSON file
    ValidateGatePin {
        #[arg(long)]
        pin: PathBuf,
    },
    /// Evaluate multi-pool results from a JSON file `{ "pin": ..., "pools": { "<id>": ... } }`
    EvaluatePools {
        #[arg(long)]
        input: PathBuf,
    },
    /// Verify one pool request against a live Tix origin
    VerifyPool {
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        trust_dir: PathBuf,
        #[arg(long)]
        tix: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Verify one command attempt against a live Tix origin
    VerifyAttempt {
        #[arg(long)]
        pin: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        tix: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Verify all pools fail-closed and publish one neutral shadow gate check run
    PublishGate {
        state: PathBuf,
        #[arg(long)]
        tix: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        publish: Option<PathBuf>,
        #[command(flatten)]
        app: GithubAppAuth,
        #[arg(long, default_value = "https://api.github.com")]
        api_base: String,
    },
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum ReleaseCmd {
    /// Compute the next semantic version from Angular commit messages
    Bump {
        #[arg(long)]
        version: String,
        #[arg(long = "message")]
        messages: Vec<String>,
    },
    /// Run offline fixture-backed self-check for release prepare/preview profile
    PrepareSelfCheck {
        #[arg(long, default_value = "prepare")]
        mode: String,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        phase_release_label: Option<String>,
        #[arg(long)]
        repo_root: Option<PathBuf>,
    },
    /// Run offline fixture-backed and SSH-tag self-check for release select/publish profile
    PublishSelfCheck {
        #[arg(long, default_value = "select")]
        mode: String,
        #[arg(long)]
        repo_root: Option<PathBuf>,
    },
    /// Verify a dep-info file against the covered git file list
    VerifyDepInfo {
        #[arg(long)]
        repo_root: PathBuf,
        #[arg(long)]
        dep_file: PathBuf,
        #[arg(long = "input")]
        inputs: Vec<String>,
    },
    /// Compute release version, notes, branch, and PR metadata offline
    ComputeNotes(Box<ReleaseComputeNotesArgs>),
    /// Compute virtual blob and tree SHAs without mutating repo_dir
    ComputeTreeSha(Box<ReleaseComputeTreeShaArgs>),
    /// Validate a release-preview PR offline against pinned release inputs
    VerifyPreview(Box<ReleaseVerifyPreviewArgs>),
    /// Prepare one release/vX.Y.Z branch (and optional labeled PR) idempotently
    Prepare {
        state: PathBuf,
        #[arg(long, default_value = ".")]
        repo_dir: PathBuf,
        #[arg(long, default_value = "https://api.github.com")]
        api_base: String,
    },
    /// Admit a release-preview webhook delivery from stdin (sig line + JSON body)
    AdmitPreview(Box<ReleaseAdmitPreviewArgs>),
    /// Durably supersede a stale release-preview request
    SupersedePreview(Box<ReleaseSupersedePreviewArgs>),
    /// Report a neutral shadow preview check run idempotently
    ReportPreview(Box<ReleaseReportPreviewArgs>),
    /// Build one locked CLI release binary target
    BuildTarget(Box<ReleaseBuildTargetArgs>),
    /// Build deterministic tix-agent-turn.zip plugin archive
    BundlePlugin(Box<ReleaseBundlePluginArgs>),
    /// Inventory exact release build or published assets
    InventoryAssets {
        #[arg(long)]
        assets_dir: PathBuf,
        #[arg(long)]
        include_statement: bool,
    },
    /// Sign a canonical Git annotated tag payload with an SSH private key
    SignTag(Box<ReleaseSignTagArgs>),
    /// Verify an SSH-signed Git annotated tag payload
    VerifyTag(Box<ReleaseVerifyTagArgs>),
    /// Verify Tix CI receipts and return original evidence JSON without archiving
    VerifyTixEvidence(Box<ReleaseVerifyTixEvidenceArgs>),
    /// Verify Tix CI receipts and write immutable private archive/original
    ArchiveEvidence(Box<ReleaseArchiveEvidenceArgs>),
    /// Export canonical statement.json and verify as consumer
    ExportStatement(Box<ReleaseExportStatementArgs>),
    /// Verify an exported statement.json directory natively against pinned assets and key
    VerifyStatement(Box<ReleaseVerifyStatementArgs>),
    /// Publish one immutable signed release with retry and single-publisher guard
    Publish(Box<ReleasePublishArgs>),
    /// Independently verify published release publicly and optionally against private archive
    VerifyRelease(Box<ReleaseVerifyReleaseArgs>),
    /// Check shadow/production target guard
    AssertTarget {
        #[arg(long)]
        repository: String,
        #[arg(long)]
        repository_id: i64,
        #[arg(long, default_value = "shadow")]
        mode: String,
    },
}
#[derive(clap::Args)]
pub struct ReleaseComputeNotesArgs {
    #[arg(long)]
    pub repo: String,
    #[arg(long)]
    pub base: String,
    #[arg(long)]
    pub releases: PathBuf,
    #[arg(long, default_value = ".")]
    pub repo_dir: PathBuf,
    #[arg(long)]
    pub allow_existing_tag: bool,
}

#[derive(clap::Args)]
pub struct ReleaseComputeTreeShaArgs {
    #[arg(long, default_value = ".")]
    pub repo_dir: PathBuf,
    #[arg(long)]
    pub base: String,
    #[arg(long)]
    pub notes_path: String,
    #[arg(long)]
    pub notes_file: PathBuf,
}

#[derive(clap::Args)]
pub struct ReleaseVerifyPreviewArgs {
    #[arg(long)]
    pub repo: String,
    #[arg(long)]
    pub base: String,
    #[arg(long)]
    pub tip: String,
    #[arg(long)]
    pub pull: PathBuf,
    #[arg(long)]
    pub releases: PathBuf,
    #[arg(long)]
    pub live_main: Option<String>,
    #[arg(long, default_value = ".")]
    pub repo_dir: PathBuf,
    #[arg(long)]
    pub working_tree: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct ReleaseAdmitPreviewArgs {
    pub state: PathBuf,
    #[arg(long)]
    pub tix: PathBuf,
    #[arg(long)]
    pub profile: Option<String>,
    #[arg(long)]
    pub origin: String,
    #[arg(long, default_value = "https://api.github.com")]
    pub api_base: String,
}

#[derive(clap::Args)]
pub struct ReleaseSupersedePreviewArgs {
    pub state: PathBuf,
    pub request_id: String,
    #[arg(long)]
    pub tix: PathBuf,
    #[arg(long)]
    pub profile: Option<String>,
    #[arg(long)]
    pub origin: String,
    #[arg(long, default_value = "https://api.github.com")]
    pub api_base: String,
}

#[derive(clap::Args)]
pub struct ReleaseReportPreviewArgs {
    pub state: PathBuf,
    #[arg(long)]
    pub tix: PathBuf,
    #[arg(long)]
    pub profile: Option<String>,
    #[arg(long)]
    pub origin: String,
    #[arg(long, default_value = ".")]
    pub repo_dir: PathBuf,
    #[arg(long, default_value = "https://api.github.com")]
    pub api_base: String,
}

#[derive(clap::Args)]
pub struct ReleaseBuildTargetArgs {
    #[arg(long)]
    pub target: String,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub repo_dir: PathBuf,
    #[arg(long)]
    pub out_dir: PathBuf,
    #[arg(long)]
    pub target_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct ReleaseBundlePluginArgs {
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub repo_dir: PathBuf,
    #[arg(long)]
    pub out_dir: PathBuf,
}

#[derive(clap::Args)]
pub struct ReleaseSignTagArgs {
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub tagger_name: String,
    #[arg(long)]
    pub tagger_email: String,
    #[arg(long)]
    pub timestamp: i64,
    #[arg(long)]
    pub message: String,
    #[arg(long)]
    pub key: PathBuf,
}

#[derive(clap::Args)]
pub struct ReleaseVerifyTagArgs {
    #[arg(long)]
    pub payload: PathBuf,
    #[arg(long)]
    pub signature: PathBuf,
    #[arg(long)]
    pub allowed_signers: PathBuf,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub principal: String,
}

#[derive(clap::Args)]
pub struct ReleaseVerifyTixEvidenceArgs {
    #[arg(long)]
    pub evidence: PathBuf,
    #[arg(long)]
    pub assets_dir: PathBuf,
    #[arg(long)]
    pub tix: PathBuf,
    #[arg(long)]
    pub origin: String,
    #[arg(long)]
    pub profile: Option<String>,
}

#[derive(clap::Args)]
pub struct ReleaseArchiveEvidenceArgs {
    #[arg(long)]
    pub evidence: PathBuf,
    #[arg(long)]
    pub assets_dir: PathBuf,
    #[arg(long)]
    pub archive_dir: PathBuf,
    #[arg(long)]
    pub tix: PathBuf,
    #[arg(long)]
    pub origin: String,
    #[arg(long)]
    pub profile: Option<String>,
}

#[derive(clap::Args)]
pub struct ReleaseExportStatementArgs {
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub repository: String,
    #[arg(long)]
    pub assets_dir: PathBuf,
    #[arg(long)]
    pub pin: PathBuf,
    #[arg(long)]
    pub out_dir: PathBuf,
    #[arg(long)]
    pub archive_dir: PathBuf,
    #[arg(long)]
    pub issuer: PathBuf,
    #[arg(long)]
    pub key: PathBuf,
    #[arg(long)]
    pub withhold_public_export: bool,
}

#[derive(clap::Args)]
pub struct ReleaseVerifyStatementArgs {
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub repository: String,
    #[arg(long)]
    pub assets_dir: PathBuf,
    #[arg(long)]
    pub pin: PathBuf,
    #[arg(long)]
    pub statement_dir: PathBuf,
}

#[derive(clap::Args)]
pub struct ReleasePublishArgs {
    #[arg(long)]
    pub repository: String,
    #[arg(long)]
    pub repository_id: i64,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub pull: i64,
    #[arg(long)]
    pub notes: PathBuf,
    #[arg(long)]
    pub assets_dir: PathBuf,
    #[arg(long)]
    pub statement_dir: PathBuf,
    #[arg(long)]
    pub pin: PathBuf,
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub token_file: PathBuf,
    #[arg(long, default_value = "https://api.github.com")]
    pub api_base: String,
    #[arg(long, default_value = "https://uploads.github.com")]
    pub upload_base: String,
    #[arg(long)]
    pub publisher_id: i64,
    #[arg(long)]
    pub publisher_login: String,
    #[arg(long)]
    pub tag_key: PathBuf,
    #[arg(long)]
    pub allowed_signers: PathBuf,
    #[arg(long)]
    pub tag_principal: String,
    #[arg(long, default_value = "Tix Release Bot")]
    pub tagger_name: String,
    #[arg(long, default_value = "release@tixology.invalid")]
    pub tagger_email: String,
    #[arg(long)]
    pub tag_timestamp: Option<i64>,
    #[arg(long, default_value = "shadow")]
    pub mode: String,
    #[arg(long)]
    pub repo_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct ReleaseVerifyReleaseArgs {
    #[arg(long)]
    pub repository: String,
    #[arg(long)]
    pub repository_id: i64,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub commit: String,
    #[arg(long)]
    pub pin: PathBuf,
    #[arg(long)]
    pub allowed_signers: PathBuf,
    #[arg(long)]
    pub tag_principal: String,
    #[arg(long)]
    pub publisher_id: i64,
    #[arg(long)]
    pub publisher_login: String,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    #[arg(long, default_value = "https://api.github.com")]
    pub api_base: String,
    #[arg(long)]
    pub tix_archive: Option<PathBuf>,
    #[arg(long)]
    pub repo_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ConvertArgs {
    /// Source repository root to convert (defaults to --repo or '.')
    #[arg(value_name = "ROOT")]
    pub root: Option<PathBuf>,
    /// Source repository root (alias for positional ROOT)
    #[arg(long)]
    pub repo: Option<PathBuf>,
    /// Convert only the named workflow file under .github/workflows/ (repeatable)
    #[arg(long = "workflow")]
    pub workflows: Vec<String>,
    /// Separate trusted policy JSON outside the source repository
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Output directory outside the source repository
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Verify output directory against an independently approved candidate digest
    #[arg(long)]
    pub verify: Option<String>,
    #[command(subcommand)]
    pub command: Option<ConvertCmd>,
}

#[derive(clap::Subcommand)]
pub enum ConvertCmd {
    /// Generate a read-only deterministic conversion preview for workflows
    Preview {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Convert only the named workflow file under .github/workflows/ (repeatable)
        #[arg(long = "workflow")]
        workflows: Vec<String>,
        /// Separate trusted policy JSON outside the source repository
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Output directory outside the source repository
        #[arg(long)]
        out: Option<PathBuf>,
        /// Verify output directory against an independently approved candidate digest
        #[arg(long)]
        verify: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum ImagesCmd {
    /// Verify every FROM instruction in a Dockerfile/Containerfile is digest-pinned
    ValidatePins { file: PathBuf },
    /// Validate Dockerfile pins and emit its recipe SHA-256 hex digest
    RecipeSha256 { file: PathBuf },
    /// Print the embedded image-policy.json schema contract
    Policy,
    /// Evaluate whether an admission object triggers on an event JSON object
    EvaluateTrigger {
        #[arg(long)]
        admission: PathBuf,
        #[arg(long)]
        event: PathBuf,
        #[arg(long)]
        workflow_index: Option<String>,
    },
    /// Verify a shadow image target is loopback or shadow.invalid
    AssertShadowTarget { target: String },
    /// Convert and verify ci-images.yml and macos-file-events.yml
    Convert {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long, default_value = images::DEFAULT_SHADOW_REPO)]
        shadow_repo: String,
        #[arg(long)]
        expected_head: Option<String>,
    },
    /// Run credential-isolated shadow image pipeline
    ImagePipeline {
        #[arg(long)]
        arch: String,
        #[arg(long, default_value = "all")]
        phase: String,
        #[arg(long, default_value = images::DOCKERFILE_REL)]
        recipe: PathBuf,
        #[arg(long, default_value = images::DEFAULT_SHADOW_REPO)]
        shadow_repo: String,
        #[arg(long)]
        runner_temp: Option<PathBuf>,
        #[arg(long, default_value = "shadow-ci")]
        actor: String,
        #[arg(long)]
        expected_digest: Option<String>,
    },
    /// Run amd64/arm64 shadow image matrix with fail_fast=false
    ImageMatrix {
        #[arg(long, default_value = images::DOCKERFILE_REL)]
        recipe: PathBuf,
        #[arg(long, default_value = images::DEFAULT_SHADOW_REPO)]
        shadow_repo: String,
        #[arg(long)]
        runner_temp: Option<PathBuf>,
        #[arg(long, default_value = "shadow-ci")]
        actor: String,
        #[arg(long = "arch")]
        arches: Vec<String>,
        #[arg(long)]
        previous: Option<PathBuf>,
    },
    /// Qualify native macOS Apple Silicon FSEvents watcher trials (5/5 required)
    QualifyMacos {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        expected_head: Option<String>,
        #[arg(long)]
        probe: Option<PathBuf>,
        #[arg(long)]
        skip_rust_setup: bool,
        #[arg(long, default_value_t = 900)]
        timeout: u64,
    },
}

#[derive(clap::Subcommand)]
pub enum MigrationCmd {
    /// Export the frozen source contract at a Git ref
    Inventory {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long, default_value = migration::evidence::DEFAULT_INVENTORY_BASE)]
        git_ref: String,
    },
    /// Summarize historical baseline CSV tables
    Report {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Verify sanitized MCI-03 live, billing, telemetry, and pin evidence
    EvidenceReport {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Run MCI-07 checks catalog (19 rows, 80 checkpoints)
    ChecksCatalog {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Verify MCI-07 actions-to-tix conversion keeps 19 rows missing with 0 unrunnable locks
    ChecksVerifyConversion {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Evaluate GitHub or Tix admission semantics on an event JSON file
    ChecksEvaluate {
        #[arg(long)]
        system: String,
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        event: PathBuf,
    },
    /// Compare Actions suite.log/result.md/artifact parity against a Tix archive
    ChecksCompareLogs {
        #[arg(long)]
        input: PathBuf,
    },
    /// Generate MCI-08 prepare/preview actions-to-tix policy
    PrepareProfile {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Inspect, convert, or verify MCI-09 release.yml profile
    PublishProfile {
        action: String,
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    /// Run MCI-11 combined 8-workflow conversion check (16 jobs, 33 rows, tamper/wave checks)
    ParityVerifyAll {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Run MCI-11 128-case (16x8) side-by-side event, concurrency, privilege, and check parity
    ParitySideBySide {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Run MCI-11 sample repository conversion, canary check, and v2->v1 rollback rehearsal
    ParityVerifySampleRepo,
    /// Run MCI-11 deterministic zero-gap rollback rehearsal
    ParityRehearseRollback {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        expected_sha: Option<String>,
        #[arg(long = "missing-asset")]
        missing_assets: Vec<String>,
        #[arg(long = "already-uploaded")]
        already_uploaded: Vec<String>,
        #[arg(long, default_value = "partial_draft")]
        remote_state: String,
    },
    /// Export sanitized live release attempts and jobs CSVs
    EvidenceExportLive {
        source: PathBuf,
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        api_base: Option<String>,
    },
    /// Export sanitized December 2026 Actions billing usage CSV
    EvidenceExportBilling {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        api_base: Option<String>,
    },
    /// Export pinned Git commits, toolchains, release assets, and runner config JSON
    EvidenceExportPins {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        supervisor: Option<PathBuf>,
        #[arg(long)]
        api_base: Option<String>,
    },
    /// Collect sanitized historical baseline attempts, jobs, and cancellations CSVs
    BaselineExport {
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        api_base: Option<String>,
    },
    /// Reconcile unsigned listener shadow event and cost JSONL files
    Observations {
        inventory: PathBuf,
        snapshot: PathBuf,
        inventory_sha256: String,
    },
    /// Freeze claimed attempts for one isolated Tix shadow request
    ClaimsFreeze {
        #[arg(long)]
        project: String,
        #[arg(long)]
        ticket: String,
        #[arg(long)]
        request: String,
        #[arg(long, default_value_t = 50)]
        page_size: usize,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        tix_bin: Option<PathBuf>,
        #[arg(long)]
        http_base_url: Option<String>,
    },
    /// Expand a GitHub Actions matrix JSON file
    ExpandMatrix {
        #[arg(long)]
        input: PathBuf,
    },
    /// Classify a GitHub Actions job JSON file (baseline.py)
    ClassifyJob {
        #[arg(long)]
        input: PathBuf,
    },
    /// Compute median/p95/max distribution over a JSON array of integer seconds
    Distribution {
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(clap::Subcommand)]
pub enum BridgeCmd {
    /// Run the 8-scenario SDK conformance suite across all 3 built-in bridge plugins
    Conformance,
    /// Compute a beads-sync SHA-256 identity digest
    BeadsDigest {
        #[arg(long)]
        domain: String,
        #[arg(long = "part")]
        parts: Vec<String>,
    },
    /// Run one locked queue-watcher poll reading/writing a private 0600 state file
    QueueWatcherPoll {
        #[arg(long)]
        state: PathBuf,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        rows: PathBuf,
        #[arg(long)]
        accepted: Option<PathBuf>,
        #[arg(long, default_value_t = 1800)]
        seconds: i64,
        #[arg(long, default_value_t = 3)]
        observations: i64,
        #[arg(long, default_value_t = 660)]
        max_gap: i64,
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
    write_json_line(&encoded)
}

fn write_json_line(encoded: &str) -> Result<(), (u8, String)> {
    use std::io::Write as _;

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{encoded}")
        .and_then(|()| stdout.flush())
        .map_err(|_| (1, "cannot write JSON to stdout".into()))
}

fn map_err(err: tixology_ci_ops::CiOpsError) -> (u8, String) {
    (err.exit_code(), err.to_string())
}

fn make_conformance_fixture(
    plugin: &impl TixPlugin,
    secret_key: &str,
    secret_ref: &str,
    payload: Value,
) -> BridgeConformanceFixture {
    let manifest = plugin.manifest();
    let mut secret_refs = BTreeMap::new();
    secret_refs.insert(secret_key.to_owned(), secret_ref.to_owned());
    let valid_config = PluginConfig {
        plugin_id: manifest.id.clone(),
        revision: 1,
        values: serde_json::Map::new(),
        secret_refs,
        granted_permissions: manifest.permissions.clone(),
    };
    let mut available_secrets = BTreeSet::new();
    available_secrets.insert(secret_ref.to_owned());
    let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    BridgeConformanceFixture {
        valid_config: valid_config.clone(),
        preflight_context: PreflightContext {
            plugin_id: manifest.id.clone(),
            platform: if cfg!(target_os = "macos") {
                PluginPlatform::Macos
            } else {
                PluginPlatform::Linux
            },
            expected_revision: 1,
            available_secrets,
            granted_permissions: manifest.permissions.clone(),
            config: valid_config,
        },
        envelope: BridgeEnvelope {
            delivery_id: format!("cli-conf-{}", manifest.id),
            revision: 1,
            source: manifest.id.clone(),
            event_type: "delivery".to_owned(),
            sequence: 1,
            payload_digest: sha256_hex(&payload_bytes),
            payload,
        },
        secret_canary: "CLI_CONFORMANCE_CANARY_0001".to_owned(),
    }
}

impl CiOpsCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Driver(DriverCmd::Tick {
                config,
                shadow_timing,
            }) => {
                let cfg = driver::load_host_config(config).map_err(map_err)?;
                let state_dir = cfg.state.clone();
                let mut host = driver::SubprocessDriverHost::new(cfg);
                let result =
                    driver::tick(&state_dir, &mut host, *shadow_timing).map_err(map_err)?;
                print_json(&result.unwrap_or(Value::Null))
            }
            Self::Event(EventCmd::Snapshot { pin, plan }) => {
                let pin_v = read_json(pin)?;
                let plan_v = read_json(plan)?;
                let (_target, ids) =
                    event::validate_approved(&pin_v, &plan_v, now_unix_secs()).map_err(map_err)?;
                let snap = event::build_snapshot(&pin_v, &plan_v).map_err(map_err)?;
                print_json(&json!({ "snapshot": snap, "checks": ids }))
            }
            Self::Event(EventCmd::Poll {
                repository,
                repository_id,
                base_branch,
                per_page,
                revision,
                api_base,
                token_file,
                state_file,
                interval_secs,
                max_iterations,
                app,
            }) => {
                if token_file.is_some() == app.requested() {
                    return Err((
                        2,
                        "use either --token-file or the GitHub App authentication flags".into(),
                    ));
                }
                if *revision == 0 {
                    return Err((2, "--revision must be positive".into()));
                }
                if interval_secs.is_some_and(|secs| !(1..=86_400).contains(&secs)) {
                    return Err((2, "--interval-secs must be between 1 and 86400".into()));
                }
                if *max_iterations == Some(0) {
                    return Err((2, "--max-iterations must be at least 1".into()));
                }
                if state_file.as_ref().is_some_and(|path| !path.is_absolute()) {
                    return Err((2, "--state-file must be an absolute path".into()));
                }
                let mut poller = GithubPrPoller::new(PollConfig {
                    repository: repository.clone(),
                    repository_id: *repository_id,
                    base_branch: base_branch.clone(),
                    per_page: *per_page,
                })
                .map_err(map_err)?;
                let base = validate_github_base_url(api_base)?;
                let resolve_app_token = |base: &str| {
                    app.resolve(base)?
                        .ok_or_else(|| (2, "GitHub authentication required".into()))
                };
                let mut token_resolved_at = Instant::now();
                let token = match token_file {
                    Some(path) => read_token_file(path)?,
                    None => resolve_app_token(&base)?,
                };
                let mut github = UreqGithubCheckApi::new(base, repository.clone(), token);
                let mut next_sequence = 1;
                let single_shot = interval_secs.is_none() && max_iterations.is_none();
                let mut remaining = *max_iterations;
                loop {
                    if !single_shot
                        && token_file.is_none()
                        && token_resolved_at.elapsed() >= Duration::from_secs(3000)
                    {
                        token_resolved_at = Instant::now();
                        github.token = resolve_app_token(&github.api_base)?;
                    }

                    if let Some(path) = state_file {
                        poller
                            .poll_open_pulls_locked(
                                path,
                                &mut github,
                                *revision,
                                &mut next_sequence,
                                |envelopes| {
                                    let encoded = serde_json::to_string(envelopes)?;
                                    write_json_line(&encoded).map_err(|(_, message)| {
                                        CiOpsError::new("io_error", message)
                                    })
                                },
                            )
                            .map_err(map_err)?;
                    } else {
                        let envelopes = poller
                            .poll_open_pulls(&mut github, *revision, &mut next_sequence)
                            .map_err(map_err)?;
                        if single_shot {
                            return print_json(&json!(envelopes));
                        }
                        let encoded = serde_json::to_string(&envelopes)
                            .map_err(|_| (1, "JSON serialization failed".into()))?;
                        write_json_line(&encoded)?;
                    }
                    if single_shot {
                        return Ok(());
                    }

                    if let Some(count) = &mut remaining {
                        *count -= 1;
                        if *count == 0 {
                            return Ok(());
                        }
                    }
                    if let Some(secs) = interval_secs {
                        std::thread::sleep(Duration::from_secs(*secs));
                    }
                }
            }
            Self::Shadow(cmd) => execute_shadow_cmd(cmd),
            Self::Release(cmd) => execute_release_cmd(cmd.as_ref()),
            Self::Convert(args) => {
                let (repo_path, workflows, policy, out, verify) = match &args.command {
                    Some(ConvertCmd::Preview {
                        repo,
                        workflows,
                        policy,
                        out,
                        verify,
                    }) => (repo.as_path(), workflows, policy, out, verify),
                    None => {
                        let repo_path = match (&args.root, &args.repo) {
                            (Some(_), Some(_)) => {
                                return Err((
                                    2,
                                    "Conversion refused. Check source or policy path.".to_owned(),
                                ));
                            }
                            (Some(r), None) => r.as_path(),
                            (None, Some(r)) => r.as_path(),
                            (None, None) => Path::new("."),
                        };
                        (
                            repo_path,
                            &args.workflows,
                            &args.policy,
                            &args.out,
                            &args.verify,
                        )
                    }
                };
                let wf_slice = if workflows.is_empty() {
                    None
                } else {
                    Some(workflows.as_slice())
                };
                let opts = convert::ConvertOptions {
                    workflows: wf_slice,
                    policy: policy.as_deref(),
                    out: out.as_deref(),
                    verify: verify.as_deref(),
                };
                let res = convert::convert_workflows_with_validator(repo_path, &opts, |ttl| {
                    tixology_workflow::Package::parse_turtle(ttl)
                        .map(|_| ())
                        .map_err(|_| "invalid generated workflow Turtle".to_owned())
                })
                .map_err(map_err)?;
                print_json(&res)
            }
            Self::Images(cmd) => execute_images_cmd(cmd),
            Self::Migration(cmd) => execute_migration_cmd(cmd),
            Self::Bridge(cmd) => match cmd {
                BridgeCmd::Conformance => {
                    let mut reports = Vec::new();

                    struct ConfGithub {
                        head: String,
                        base: String,
                        tree: String,
                    }
                    impl tixology_ci_ops::event::GithubApi for ConfGithub {
                        fn get(&mut self, path: &str) -> tixology_ci_ops::CiResult<Value> {
                            if path == "git/ref/heads/main" {
                                Ok(json!({ "object": { "type": "commit", "sha": self.base } }))
                            } else if path == format!("git/commits/{}", self.head) {
                                Ok(json!({ "sha": self.head, "tree": { "sha": self.tree } }))
                            } else if path == "pulls/7" {
                                Ok(json!({
                                    "number": 7,
                                    "state": "closed",
                                    "head": { "sha": self.head, "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
                                    "base": { "ref": "main", "sha": self.base, "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
                                }))
                            } else {
                                Err(tixology_ci_ops::CiOpsError::new("not_found", "gh miss"))
                            }
                        }
                    }
                    struct ConfTixCi {
                        frozen: Value,
                        state: String,
                        superseded_at: Option<i64>,
                    }
                    impl ConfTixCi {
                        fn view(&self) -> Value {
                            let req_id = self.frozen["request_id"].as_str().unwrap();
                            let mut dispatch = json!({
                                "state": self.state,
                                "checks": [{
                                    "operation_id": format!("{req_id}.0"),
                                    "check_id": "unit",
                                    "required": 1,
                                    "retry_authorized": 0,
                                    "state": if self.state == "superseded" { "cancelled" } else { "queued" },
                                    "attempt": if self.state == "superseded" { json!(1) } else { Value::Null },
                                    "run_id": if self.state == "superseded" {
                                        json!(sha256_hex(format!("ci-run:\"{req_id}.0\":1").as_bytes()))
                                    } else {
                                        Value::Null
                                    },
                                }]
                            });
                            if let Some(ts) = self.superseded_at {
                                dispatch["superseded_at"] = json!(ts);
                            }
                            json!({ "request": self.frozen, "dispatch": dispatch })
                        }
                    }
                    impl tixology_ci_ops::event::TixCiClient for ConfTixCi {
                        fn request_ci(
                            &mut self,
                            args: &[String],
                        ) -> tixology_ci_ops::CiResult<Value> {
                            match args.first().map(String::as_str) {
                                Some("inspect") => Ok(self.view()),
                                Some("supersede") => {
                                    self.state = "superseded".into();
                                    self.superseded_at = Some(1_700_000_100);
                                    Ok(self.view())
                                }
                                _ => Err(tixology_ci_ops::CiOpsError::new(
                                    "invalid_input",
                                    "bad ci op",
                                )),
                            }
                        }
                    }

                    let gh_secret = b"0123456789abcdef0123456789abcdef".to_vec();
                    let gh_clock = 1_700_000_000i64;
                    let base = "a".repeat(40);
                    let head = "b".repeat(40);
                    let tree = "c".repeat(40);
                    let plan = json!({
                        "repository": "Epiphytic/tixology",
                        "head": head,
                        "tree": tree,
                        "checks": [{ "check_id": "unit", "kind": "command" }],
                        "execution": { "approval": "op-sig-1" },
                        "execution_sha256": "d".repeat(64),
                        "policy_sha256": "e".repeat(64),
                    });
                    let pin = json!({
                        "project": "tixology",
                        "ticket": "task-1",
                        "revision": 1,
                        "plan_sha256": tixology_ci_ops::process::canonical_json_sha256(&plan).map_err(map_err)?,
                        "repository_id": 42,
                        "pr": 7,
                        "base": base,
                        "expires_at": gh_clock + 3600,
                    });
                    let frozen =
                        tixology_ci_ops::event::build_snapshot(&pin, &plan).map_err(map_err)?;
                    let req_id = frozen["request_id"].as_str().unwrap().to_owned();
                    let gh_event = json!({
                        "action": "supersede_stale",
                        "pin": pin,
                        "plan": plan,
                        "request_id": req_id,
                    });
                    let mut gh = GithubEventsBridge::new()
                        .map_err(|e| (1, e.to_string()))?
                        .with_webhook_secret(gh_secret.clone())
                        .with_clock(Box::new(move || gh_clock))
                        .with_backends(
                            Box::new(ConfGithub { head, base, tree }),
                            Box::new(ConfTixCi {
                                frozen,
                                state: "waiting_for_listener".into(),
                                superseded_at: None,
                            }),
                        );
                    let raw_body = serde_json::to_string(&gh_event).unwrap();
                    let sig = format!(
                        "sha256={}",
                        tixology_ci_ops::process::hmac_sha256_hex(&gh_secret, raw_body.as_bytes())
                    );
                    let gh_payload = json!({
                        "raw_body": raw_body,
                        "signature": sig,
                    });
                    let gh_fix = make_conformance_fixture(
                        &gh,
                        "webhook_secret_ref",
                        "secret://bridges/github-events/webhook",
                        gh_payload,
                    );
                    let gh_rep = run_bridge_conformance(&mut gh, &gh_fix);
                    assert_conformance_passed(&gh_rep).map_err(|e| (1, e.to_string()))?;
                    reports.push(gh_rep);

                    struct InMemoryBeadsBackend {
                        export: Value,
                        statuses: BTreeMap<String, Value>,
                        issues: BTreeMap<String, Value>,
                    }
                    impl beads_sync::BeadsBackend for InMemoryBeadsBackend {
                        fn tix(
                            &mut self,
                            args: &[String],
                            _body: Option<&Value>,
                        ) -> tixology_ci_ops::CiResult<Value> {
                            match args.first().map(String::as_str) {
                                Some("export") => Ok(self.export.clone()),
                                Some("status") => {
                                    let task = args.get(2).map(String::as_str).unwrap_or("");
                                    self.statuses.get(task).cloned().ok_or_else(|| {
                                        tixology_ci_ops::CiOpsError::new(
                                            "not_found",
                                            "task missing",
                                        )
                                    })
                                }
                                _ => Err(tixology_ci_ops::CiOpsError::new(
                                    "invalid_input",
                                    "unsupported tix op",
                                )),
                            }
                        }
                        fn bd(&mut self, args: &[String]) -> tixology_ci_ops::CiResult<Value> {
                            match args.first().map(String::as_str) {
                                Some("list") | Some("show") => {
                                    Ok(Value::Array(self.issues.values().cloned().collect()))
                                }
                                Some("create") => {
                                    let mut id = String::new();
                                    let mut title = String::new();
                                    let mut ext = String::new();
                                    for a in &args[1..] {
                                        if let Some(v) = a.strip_prefix("--id=") {
                                            id = v.to_owned();
                                        } else if let Some(v) = a.strip_prefix("--title=") {
                                            title = v.to_owned();
                                        } else if let Some(v) = a.strip_prefix("--external-ref=") {
                                            ext = v.to_owned();
                                        }
                                    }
                                    let row = json!({
                                        "id": id,
                                        "title": title,
                                        "status": "open",
                                        "external_ref": ext,
                                    });
                                    self.issues.insert(id, row.clone());
                                    Ok(row)
                                }
                                Some("update") => Ok(json!({ "updated": true })),
                                _ => Err(tixology_ci_ops::CiOpsError::new(
                                    "invalid_input",
                                    "unsupported bd op",
                                )),
                            }
                        }
                    }

                    let bd_origin = "https://tix.dev.epiphytic.org";
                    let bd_project = "tixology";
                    let bd_task = "conf-t1";
                    let mut statuses = BTreeMap::new();
                    statuses.insert(
                        bd_task.to_owned(),
                        json!({ "id": bd_task, "path": "/task/conf/conf-t1/", "status": "open" }),
                    );
                    let bd_backend = InMemoryBeadsBackend {
                        export: json!({
                            "@graph": [{
                                "urn:tixology:vocab:id": [bd_task],
                                "urn:tixology:vocab:path": ["/task/conf/conf-t1/"],
                                "urn:tixology:vocab:title": ["Conf task"],
                            }]
                        }),
                        statuses,
                        issues: BTreeMap::new(),
                    };
                    let mut bd = BeadsSyncBridge::new()
                        .map_err(|e| (1, e.to_string()))?
                        .with_backend(Box::new(bd_backend));
                    let bd_payload = json!({
                        "config": {
                            "origin": bd_origin,
                            "project": bd_project,
                            "scope": "/task/conf/",
                            "tracker": "/tmp/tracker",
                            "prefix": "tix",
                        },
                        "check_only": false,
                    });
                    let bd_fix = make_conformance_fixture(
                        &bd,
                        "signer_ref",
                        "secret://bridges/beads-sync/signer",
                        bd_payload,
                    );
                    let bd_rep = run_bridge_conformance(&mut bd, &bd_fix);
                    assert_conformance_passed(&bd_rep).map_err(|e| (1, e.to_string()))?;
                    reports.push(bd_rep);

                    let mut qw = QueueWatcherBridge::new().map_err(|e| (1, e.to_string()))?;
                    let qw_payload = json!({
                        "rows": [{
                            "id": "conf-q1",
                            "eligible": true,
                            "next_action": "claim",
                            "blockers": [],
                            "lease": null,
                            "resumable": false,
                            "observed_at": 1000,
                            "work_revision": 1,
                            "node_version": 1,
                            "downstream_count": 1,
                            "role": "builder",
                        }]
                    });
                    let qw_fix = make_conformance_fixture(
                        &qw,
                        "signer_ref",
                        "secret://bridges/queue-watcher/signer",
                        qw_payload,
                    );
                    let qw_rep = run_bridge_conformance(&mut qw, &qw_fix);
                    assert_conformance_passed(&qw_rep).map_err(|e| (1, e.to_string()))?;
                    reports.push(qw_rep);

                    let val = serde_json::to_value(&reports)
                        .map_err(|_| (1, "serialization failed".to_owned()))?;
                    print_json(&json!({ "ok": true, "reports": val }))
                }
                BridgeCmd::BeadsDigest { domain, parts } => {
                    let mut dom = domain.as_bytes().to_vec();
                    dom.push(0);
                    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
                    let digest = beads_sync::beads_digest(&dom, &refs);
                    print_json(&json!({ "digest": digest }))
                }
                BridgeCmd::QueueWatcherPoll {
                    state,
                    scope,
                    rows,
                    accepted,
                    seconds,
                    observations,
                    max_gap,
                } => {
                    let rules = Rules {
                        seconds: *seconds,
                        observations: *observations,
                        max_gap: *max_gap,
                    }
                    .validate()
                    .map_err(map_err)?;
                    let rows_v = read_json(rows)?;
                    let row_list = rows_v
                        .as_array()
                        .ok_or_else(|| (2, "rows must be a JSON array".to_owned()))?;
                    let mut acc_map: BTreeMap<String, Option<i64>> = BTreeMap::new();
                    if let Some(acc_path) = accepted {
                        let acc_v = read_json(acc_path)?;
                        if let Some(obj) = acc_v.as_object() {
                            for (k, v) in obj {
                                acc_map.insert(k.clone(), v.as_i64());
                            }
                        }
                    }
                    let out = queue_watcher::run_locked_poll(
                        state,
                        scope,
                        row_list,
                        &acc_map,
                        rules,
                        |_| {
                            Ok(
                                "Model unavailable. Ask the operator to check eligibility and capacity."
                                    .to_owned(),
                            )
                        },
                    )
                    .map_err(map_err)?;
                    print_json(&out)
                }
            },
            Self::Review(cmd) => execute_review_cmd(cmd),
            Self::ReviewFix(cmd) => execute_review_fix_cmd(cmd),
            Self::Integrator(cmd) => execute_integrator_cmd(cmd),
            Self::ReleaseAgent(cmd) => execute_release_agent_cmd(cmd),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewListenerRuntimeConfig {
    origin: String,
    project: String,
    listener: String,
    generation: i64,
    actor: String,
    audience: String,
    state: PathBuf,
    listener_key_file: PathBuf,
    #[serde(default)]
    issuer_key_file: Option<PathBuf>,
}

fn validate_review_origin(raw: &str) -> Result<String, (u8, String)> {
    let parsed =
        Url::parse(raw).map_err(|_| (2, "invalid review listener origin URL".to_owned()))?;
    let is_loopback_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("127.0.0.1") | Some("::1") | Some("[::1]")
        )
        && parsed.port().is_some();
    if (parsed.scheme() != "https" && !is_loopback_http)
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err((
            2,
            "review listener origin must be a bare https URL or loopback http://127.0.0.1:<port>"
                .to_owned(),
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

fn read_bounded_file(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>, (u8, String)> {
    let mut file = File::open(path).map_err(|_| (2, format!("cannot open {label} file")))?;
    let meta = file
        .metadata()
        .map_err(|_| (2, format!("cannot inspect {label} file")))?;
    if !meta.file_type().is_file() {
        return Err((2, format!("{label} path must be a regular file")));
    }
    if meta.len() > limit as u64 {
        return Err((2, format!("{label} file exceeds {limit} byte limit")));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((limit + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|_| (2, format!("cannot read {label} file")))?;
    if buf.len() > limit {
        return Err((2, format!("{label} file exceeds {limit} byte limit")));
    }
    Ok(buf)
}

fn resolve_redaction_env_literals(names: &[String]) -> Result<Vec<Vec<u8>>, (u8, String)> {
    let mut literals = Vec::with_capacity(names.len());
    for env_name in names {
        match std::env::var(env_name) {
            Ok(val) if !val.is_empty() => literals.push(val.into_bytes()),
            Ok(_) => {
                return Err((2, format!("redaction env var '{env_name}' is empty")));
            }
            Err(std::env::VarError::NotPresent) => {
                return Err((2, format!("redaction env var '{env_name}' is not set")));
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err((
                    2,
                    format!("redaction env var '{env_name}' is not valid UTF-8"),
                ));
            }
        }
    }
    Ok(literals)
}

fn read_private_key_hex(path: &Path) -> Result<Zeroizing<String>, (u8, String)> {
    let bytes = open_private_read(path, 4096).map_err(map_err)?;
    let raw = std::str::from_utf8(&bytes)
        .map_err(|_| (2, "private key file must be valid UTF-8".to_owned()))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            2,
            "private key file must contain 64 hex characters".to_owned(),
        ));
    }
    Ok(Zeroizing::new(trimmed.to_ascii_lowercase()))
}

struct LoadedReviewRuntime {
    config: ReviewListenerRuntimeConfig,
    issuer_key: Option<Zeroizing<String>>,
    listener_key: Zeroizing<String>,
}

fn load_review_runtime_config(
    path: &Path,
    cli_issuer_key_file: Option<&Path>,
    issuer_endpoint: Option<&str>,
) -> Result<LoadedReviewRuntime, (u8, String)> {
    let raw = open_private_read(path, 65536).map_err(map_err)?;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        (
            2,
            "review listener runtime config must be valid UTF-8".to_owned(),
        )
    })?;
    let mut cfg: ReviewListenerRuntimeConfig = serde_json::from_str(text)
        .map_err(|_| (2, "invalid review listener runtime config JSON".to_owned()))?;
    cfg.origin = validate_review_origin(&cfg.origin)?;
    for p in [&cfg.state, &cfg.listener_key_file] {
        if !p.is_absolute() {
            return Err((
                2,
                "review listener state and key file paths must be absolute".to_owned(),
            ));
        }
    }
    if cfg.generation <= 0 {
        return Err((2, "review listener generation must be positive".to_owned()));
    }
    let effective_issuer_key_file = match (cli_issuer_key_file, cfg.issuer_key_file.as_deref()) {
        (Some(cli_p), Some(_)) if issuer_endpoint.is_some() => {
            let _ = cli_p;
            return Err((
                2,
                "specify only one of --issuer-key-file or --issuer-endpoint".to_owned(),
            ));
        }
        (Some(cli_p), _) => Some(cli_p),
        (None, Some(cfg_p)) => Some(cfg_p),
        (None, None) => None,
    };
    if effective_issuer_key_file.is_some() == issuer_endpoint.is_some() {
        return Err((
            2,
            "exactly one of --issuer-key-file (or runtime issuer_key_file) or --issuer-endpoint is required".to_owned(),
        ));
    }
    let listener_key = read_private_key_hex(&cfg.listener_key_file)?;
    let listener_pub = tixology_identity::public_key(&listener_key)
        .map_err(|_| (2, "invalid listener signing key".to_owned()))?;
    let issuer_key = if let Some(issuer_path) = effective_issuer_key_file {
        if !issuer_path.is_absolute() {
            return Err((2, "issuer key file path must be absolute".to_owned()));
        }
        let ik = read_private_key_hex(issuer_path)?;
        let issuer_pub = tixology_identity::public_key(&ik)
            .map_err(|_| (2, "invalid issuer signing key".to_owned()))?;
        if listener_pub == issuer_pub {
            return Err((
                2,
                "listener and issuer signing keys must belong to distinct principals".to_owned(),
            ));
        }
        Some(ik)
    } else {
        None
    };
    Ok(LoadedReviewRuntime {
        config: cfg,
        issuer_key,
        listener_key,
    })
}

struct HttpRemoteAssignmentIssuer {
    agent: ureq::Agent,
    endpoint: String,
    listener_secret_hex: Zeroizing<String>,
    cached_principal: std::cell::RefCell<Option<String>>,
}

impl HttpRemoteAssignmentIssuer {
    fn new(
        endpoint: String,
        allow_loopback_http: bool,
        listener_secret_hex: Zeroizing<String>,
    ) -> CiResult<Self> {
        let parsed =
            parse_broker_endpoint_url(&endpoint, allow_loopback_http)?.ok_or_else(|| {
                CiOpsError::new(
                    "invalid_config",
                    "unix:// issuer transport is not supported by HttpRemoteAssignmentIssuer",
                )
            })?;
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build(),
        );
        Ok(Self {
            agent,
            endpoint: parsed.as_str().trim_end_matches('/').to_owned(),
            listener_secret_hex,
            cached_principal: std::cell::RefCell::new(None),
        })
    }

    fn request_signed(&self, assignment: &Value) -> CiResult<(String, Value)> {
        let resp = signed_json_http_call(
            &self.agent,
            &self.endpoint,
            "POST",
            "/v1/ci/sign-assignment",
            Some(&json!({ "assignment": assignment })),
            Some(&self.listener_secret_hex),
        )?;
        let issuer_principal = resp
            .get("issuer_principal")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_json", "missing issuer_principal"))?
            .to_owned();
        let issuer_signed = resp
            .get("issuer")
            .cloned()
            .ok_or_else(|| CiOpsError::new("invalid_json", "missing issuer signature"))?;
        let listener_pub = tixology_identity::public_key(&self.listener_secret_hex)
            .map_err(|_| CiOpsError::new("invalid_config", "invalid listener signing key"))?;
        if issuer_principal == listener_pub {
            return Err(CiOpsError::new(
                "refused",
                "remote issuer principal matches listener principal",
            ));
        }
        *self.cached_principal.borrow_mut() = Some(issuer_principal.clone());
        Ok((issuer_principal, issuer_signed))
    }
}

impl tixology_ci_ops::review::AssignmentIssuer for HttpRemoteAssignmentIssuer {
    fn issuer_principal_hex(&self) -> CiResult<String> {
        if let Some(p) = self.cached_principal.borrow().clone() {
            return Ok(p);
        }
        let resp = signed_json_http_call(
            &self.agent,
            &self.endpoint,
            "GET",
            "/v1/ci/issuer-principal",
            None,
            Some(&self.listener_secret_hex),
        )?;
        let principal = resp
            .get("issuer_principal")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_json", "missing issuer_principal"))?
            .to_owned();
        *self.cached_principal.borrow_mut() = Some(principal.clone());
        Ok(principal)
    }

    fn sign_issuer_assignment(&self, assignment: &Value) -> CiResult<Value> {
        let (_principal, issuer_signed) = self.request_signed(assignment)?;
        Ok(issuer_signed)
    }
}

struct HttpCiServerClient {
    agent: ureq::Agent,
    origin: String,
    project: String,
    listener_secret_hex: Zeroizing<String>,
}

impl HttpCiServerClient {
    fn new(origin: String, project: String, listener_secret_hex: Zeroizing<String>) -> Self {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .http_status_as_error(false)
                .build(),
        );
        Self {
            agent,
            origin,
            project,
            listener_secret_hex,
        }
    }

    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        let url = format!("{}/projects/{}{}", self.origin, self.project, route);
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let mut nonce_raw = [0u8; 16];
        getrandom::fill(&mut nonce_raw)
            .map_err(|_| CiOpsError::new("io_error", "failed to generate request nonce"))?;
        let nonce = hex::encode(nonce_raw);
        let auth = tixology_identity::sign(
            &self.listener_secret_hex,
            &url,
            method,
            &body_bytes,
            now_unix_secs(),
            &nonce,
        )
        .map_err(|_| CiOpsError::new("refused", "failed to sign HTTP request"))?;

        let mut resp = match method {
            "GET" => self
                .agent
                .get(&url)
                .header("Authorization", &auth)
                .call()
                .map_err(|_| CiOpsError::retryable("disconnected", "server GET request failed"))?,
            "POST" => self
                .agent
                .post(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(&body_bytes)
                .map_err(|_| CiOpsError::retryable("disconnected", "server POST request failed"))?,
            _ => {
                return Err(CiOpsError::new(
                    "invalid_input",
                    "unsupported HTTP method for CI server client",
                ));
            }
        };

        let status = resp.status().as_u16();
        let raw = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::retryable("disconnected", "failed reading server response"))?;
        if (200..300).contains(&status) {
            return serde_json::from_slice(&raw)
                .map_err(|_| CiOpsError::new("invalid_json", "server returned invalid JSON"));
        }
        let code = match status {
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            409 => "conflict",
            500..=599 => "disconnected",
            _ => "http_error",
        };
        let msg = format!("server {method} {route} returned HTTP {status}");
        if (500..=599).contains(&status) {
            Err(CiOpsError::retryable(code, msg))
        } else {
            Err(CiOpsError::new(code, msg))
        }
    }
}

impl CiServerClient for HttpCiServerClient {
    fn ready(&mut self, listener: &str, generation: i64) -> CiResult<Value> {
        self.call(
            "POST",
            "/ci/ready",
            Some(&json!({ "listener": listener, "generation": generation })),
        )
    }

    fn claim(&mut self, signed: &Value) -> CiResult<Value> {
        self.call("POST", "/ci/claim", Some(signed))
    }

    fn update_state(&mut self, run_id: &str, generation: i64, state: &str) -> CiResult<()> {
        let _ = self.call(
            "POST",
            "/ci/update",
            Some(&json!({ "run_id": run_id, "generation": generation, "state": state })),
        )?;
        Ok(())
    }

    fn post_log(&self, body: &Value) -> CiResult<Value> {
        self.call("POST", "/ci/log", Some(body))
    }

    fn submit_receipt(&mut self, receipt: &Value) -> CiResult<Value> {
        self.call("POST", "/ci/receipts", Some(receipt))
    }

    fn dispatch_status(&self, ticket: &str, request_id: &str) -> CiResult<Value> {
        self.call(
            "GET",
            &format!("/tasks/{ticket}/ci/requests/{request_id}/dispatch"),
            None,
        )
    }
}

fn current_platform() -> PluginPlatform {
    if cfg!(target_os = "macos") {
        PluginPlatform::Macos
    } else if cfg!(target_os = "windows") {
        PluginPlatform::Windows
    } else {
        PluginPlatform::Linux
    }
}

fn build_harness_for_review(
    central: &tixology_config_core::model::CentralConfig,
    resolved: &tixology_ci_ops::review::ResolvedReviewConfig,
    profile: Option<&str>,
    preset: Option<&str>,
    timeout_seconds: u32,
) -> Result<(HarnessAdapter<SystemHarnessBackend>, PreflightContext), (u8, String)> {
    let kind = HarnessKind::parse(&resolved.harness).map_err(|e| (2, e.to_string()))?;
    let mut harness_cfg = tixology_plugin_harness::resolve_harness_config(
        central,
        Some(kind.as_str()),
        profile,
        preset,
        None,
    )
    .map_err(|e| (2, e.to_string()))?;
    harness_cfg.model = resolved.model.clone();
    harness_cfg.args = resolved.args.clone();
    harness_cfg.placement = resolved.placement.clone();
    harness_cfg.timeout_seconds = timeout_seconds.max(1);

    let manifest = tixology_plugin_harness::manifest(kind);
    let plugin_cfg = harness_cfg.to_plugin_config(1, manifest.permissions.clone());
    let mut available_secrets = BTreeSet::new();
    for v in plugin_cfg.secret_refs.values() {
        available_secrets.insert(v.clone());
    }
    let preflight_ctx = PreflightContext {
        plugin_id: manifest.id,
        platform: current_platform(),
        expected_revision: 1,
        available_secrets,
        granted_permissions: manifest.permissions,
        config: plugin_cfg,
    };
    let adapter = HarnessAdapter::new(kind, harness_cfg, SystemHarnessBackend::default(), None)
        .map_err(|e| (2, e.to_string()))?;
    Ok((adapter, preflight_ctx))
}

#[allow(clippy::too_many_arguments)]
fn execute_review_cmd(cmd: &ReviewCmd) -> Result<(), (u8, String)> {
    match cmd {
        ReviewCmd::Resolve {
            config,
            overlay,
            no_overlay,
            harness,
            mode,
            placement,
            model,
            args,
            profile,
            preset,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewConfigOverrides {
                harness: harness.clone(),
                mode: mode.clone(),
                placement: placement.clone(),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: None,
            };
            let resolved =
                resolve_review_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let kind = HarnessKind::parse(&resolved.harness).map_err(|e| (2, e.to_string()))?;
            let manifest = tixology_plugin_harness::manifest(kind);
            print_json(&json!({
                "ok": true,
                "listener": resolved,
                "plugin": {
                    "id": manifest.id,
                    "kind": manifest.kind,
                    "version": manifest.version,
                }
            }))
        }
        ReviewCmd::Tick(tick_args) => {
            let ReviewTickArgs {
                config,
                overlay,
                no_overlay,
                listener_config,
                issuer_key_file,
                issuer_endpoint,
                allow_loopback_issuer_http,
                workspace,
                diff,
                instructions,
                prompt_metadata,
                harness,
                mode,
                placement,
                model,
                args,
                profile,
                preset,
                redact_envs,
                timeout_seconds,
                shadow_timing,
            } = tick_args.as_ref();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewConfigOverrides {
                harness: harness.clone(),
                mode: mode.clone(),
                placement: placement.clone(),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: None,
            };
            let resolved =
                resolve_review_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let LoadedReviewRuntime {
                config: runtime,
                issuer_key,
                listener_key,
            } = load_review_runtime_config(
                listener_config,
                issuer_key_file.as_deref(),
                issuer_endpoint.as_deref(),
            )?;
            let diff_bytes = read_bounded_file(diff, MAX_REVIEW_DIFF_BYTES, "review diff")?;
            let instr_bytes = read_bounded_file(
                instructions,
                MAX_REVIEW_INSTRUCTIONS_BYTES,
                "review instructions",
            )?;
            let instr_text = String::from_utf8(instr_bytes)
                .map_err(|_| (2, "review instructions file must be valid UTF-8".to_owned()))?;
            let metadata = match prompt_metadata {
                Some(p) => {
                    let meta_bytes =
                        read_bounded_file(p, MAX_REVIEW_METADATA_BYTES, "review metadata")?;
                    serde_json::from_slice(&meta_bytes)
                        .map_err(|_| (2, "invalid review metadata JSON".to_owned()))?
                }
                None => json!({}),
            };
            let redaction_literals = resolve_redaction_env_literals(redact_envs)?;

            let timeout = Duration::from_secs((*timeout_seconds).max(1));
            let (adapter, harness_pctx) = build_harness_for_review(
                &loaded.config,
                &resolved,
                profile.as_deref(),
                preset.as_deref(),
                timeout.as_secs().min(u32::MAX as u64) as u32,
            )?;

            let mut devcontainer_holder = None;
            let mut sandbox_ctx_holder = None;
            let mut gcp_holder = None;
            let mut cloud_ctx_holder = None;

            match resolved.placement.as_str() {
                "local" => {}
                "devcontainer" => {
                    let sb_cfg = tixology_plugin_sandbox_devcontainer::resolve_devcontainer_config(
                        &loaded.config,
                        None,
                    )
                    .map_err(|e| (2, e.to_string()))?;
                    if sb_cfg.image_digest == "sha256:placeholder" {
                        return Err((
                            2,
                            "sandboxes.devcontainer.image_digest is still set to unusable placeholder"
                                .to_owned(),
                        ));
                    }
                    let smanifest = tixology_plugin_sandbox_devcontainer::manifest();
                    let pcfg = sb_cfg.to_plugin_config(1, smanifest.permissions.clone());
                    sandbox_ctx_holder = Some(PreflightContext {
                        plugin_id: smanifest.id,
                        platform: current_platform(),
                        expected_revision: 1,
                        available_secrets: BTreeSet::new(),
                        granted_permissions: smanifest.permissions,
                        config: pcfg,
                    });
                    devcontainer_holder = Some(
                        tixology_plugin_sandbox_devcontainer::DevcontainerPlugin::with_system_podman(
                            sb_cfg,
                        )
                        .map_err(|e| (2, e.to_string()))?,
                    );
                }
                "gcp" => {
                    let gcp_cfg =
                        tixology_plugin_cloud_gcp::resolve_gcp_config(&loaded.config, None)
                            .map_err(|e| (2, e.to_string()))?;
                    if gcp_cfg.project_id == "placeholder-project" {
                        return Err((
                            2,
                            "clouds.gcp.project_id is still set to unusable placeholder".to_owned(),
                        ));
                    }
                    let cmanifest = tixology_plugin_cloud_gcp::manifest();
                    let pcfg = gcp_cfg.to_plugin_config(1, cmanifest.permissions.clone());
                    let mut available = BTreeSet::new();
                    for v in pcfg.secret_refs.values() {
                        available.insert(v.clone());
                    }
                    cloud_ctx_holder = Some(PreflightContext {
                        plugin_id: cmanifest.id,
                        platform: current_platform(),
                        expected_revision: 1,
                        available_secrets: available,
                        granted_permissions: cmanifest.permissions,
                        config: pcfg,
                    });
                    gcp_holder = Some(
                        tixology_plugin_cloud_gcp::GcpPlugin::new(gcp_cfg)
                            .map_err(|e| (2, e.to_string()))?,
                    );
                }
                other => {
                    return Err((
                        2,
                        format!(
                            "live remote backend is not configured for review placement '{other}'"
                        ),
                    ));
                }
            }

            let cloud_opt = match (&gcp_holder, &cloud_ctx_holder) {
                (Some(c), Some(ctx)) => {
                    Some((c as &dyn tixology_plugin_sdk::CloudPlugin, ctx.clone()))
                }
                _ => None,
            };
            let sandbox_opt = match (&mut devcontainer_holder, &sandbox_ctx_holder) {
                (Some(s), Some(ctx)) => Some((s as &mut dyn SandboxPlugin, ctx.clone())),
                _ => None,
            };

            let state_dir = runtime.state.clone();
            let mut server =
                HttpCiServerClient::new(runtime.origin, runtime.project, listener_key.clone());
            let ctx = driver::HostContext {
                listener: runtime.listener,
                generation: runtime.generation,
                actor: runtime.actor,
                audience: runtime.audience,
                project: server.project.clone(),
                review_enabled: true,
            };
            let remote_issuer_holder = match issuer_endpoint.as_deref() {
                Some(ep) => Some(
                    HttpRemoteAssignmentIssuer::new(
                        ep.to_owned(),
                        *allow_loopback_issuer_http,
                        listener_key.clone(),
                    )
                    .map_err(map_err)?,
                ),
                None => None,
            };
            let remote_issuer_opt = remote_issuer_holder
                .as_ref()
                .map(|r| r as &dyn tixology_ci_ops::review::AssignmentIssuer);
            let runner = LocalProcessReviewRunner;
            let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
                ctx,
                resolved,
                harness: &adapter,
                harness_preflight_ctx: harness_pctx,
                cloud: cloud_opt,
                sandbox: sandbox_opt,
                server: &mut server,
                runner: &runner,
                workspace_path: workspace.clone(),
                diff_bytes,
                instructions: instr_text,
                prompt_metadata: metadata,
                redaction_literals,
                timeout,
                issuer_secret_hex: issuer_key
                    .as_ref()
                    .map(|k| (**k).clone())
                    .unwrap_or_default(),
                remote_issuer: remote_issuer_opt,
                listener_secret_hex: (*listener_key).clone(),
                fixed_timestamps: None,
            })
            .map_err(map_err)?;

            let result = driver::tick(&state_dir, &mut host, *shadow_timing).map_err(map_err)?;
            let artifacts = host.take_artifacts();
            match result {
                None => print_json(&Value::Null),
                Some(res) => print_json(&json!({
                    "result": res,
                    "artifacts": artifacts,
                })),
            }
        }
        ReviewCmd::DetachedTick(boxed) => {
            let _signal_guard = SignalCancelGuard::install();
            let DetachedTickArgs {
                config,
                overlay,
                no_overlay,
                source_repo,
                scratch_root,
                base_branch,
                repository,
                pr_number,
                project,
                reviewer_pubkey,
                key_file,
                enrollment,
                instructions,
                origin,
                tix_bin,
                harness,
                model,
                args,
                profile,
                preset,
                lease_seconds,
                timeout_seconds,
            } = boxed.as_ref();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewConfigOverrides {
                harness: harness.clone(),
                mode: Some("auto".to_owned()),
                placement: Some("local".to_owned()),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: None,
            };
            let resolved =
                resolve_review_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let listener_secret = read_private_key_hex(key_file)?;
            // S7: Verify --key-file derived pubkey matches --reviewer-pubkey and enrollment
            // BEFORE calling any server endpoint or acquiring a review lease!
            let derived_rev_hex =
                tixology_identity::public_key(&listener_secret).map_err(|_| {
                    (
                        2,
                        "invalid_pubkey: failed to derive pubkey from --key-file".to_owned(),
                    )
                })?;
            let derived_rev_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                    &derived_rev_hex,
                )
                .map_err(|_| {
                    (
                        2,
                        "invalid_pubkey: derived reviewer pubkey is invalid".to_owned(),
                    )
                })?;
            let arg_rev_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                    reviewer_pubkey,
                )
                .map_err(|_| (2, "invalid_pubkey: --reviewer-pubkey is invalid".to_owned()))?;
            if derived_rev_bytes != arg_rev_bytes {
                return Err((
                    2,
                    "signer_key_mismatch: --key-file public key does not match --reviewer-pubkey"
                        .to_owned(),
                ));
            }
            if let Some(enroll_path) = enrollment {
                let raw = read_bounded_file(enroll_path, 64 * 1024, "enrollment JSON")?;
                let enr: tixology_agentd::detached_integrator::DetachedIntegratorEnrollment =
                    serde_json::from_slice(&raw)
                        .map_err(|_| (2, "invalid DetachedIntegratorEnrollment JSON".to_owned()))?;
                enr.validate().map_err(|e| (2, e.to_string()))?;
                let enr_rev_bytes =
                    tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                        &enr.reviewer_npub,
                    )
                    .map_err(|_| {
                        (
                            2,
                            "enrollment_mismatch: invalid enrollment reviewer_npub".to_owned(),
                        )
                    })?;
                if derived_rev_bytes != enr_rev_bytes {
                    return Err((
                        2,
                        "enrollment_mismatch: --key-file public key does not match enrollment reviewer_npub"
                            .to_owned(),
                    ));
                }
            }
            let instr_text = fs::read_to_string(instructions).map_err(|_| {
                (
                    2,
                    "cannot read detached review instructions file".to_owned(),
                )
            })?;
            let bin = match tix_bin {
                Some(p) => p.to_string_lossy().into_owned(),
                None => std::env::current_exe()
                    .map_err(|_| (2, "cannot resolve current tix binary path".to_owned()))?
                    .to_string_lossy()
                    .into_owned(),
            };
            let mut cli_prefix = vec![bin];
            if let Some(orig) = origin {
                cli_prefix.push("--origin".to_owned());
                cli_prefix.push(orig.clone());
            }
            cli_prefix.push("--project".to_owned());
            cli_prefix.push(project.clone());
            // R5: When --origin is provided without a --tix-bin override, authenticate ALL
            // server calls directly with --key-file (NIP-98, max_redirects(0), 30s timeout).
            // When --tix-bin IS used, verify ambient signer pubkey matches --key-file BEFORE acquire!
            let mut server: Box<dyn DetachedReviewServerClient> =
                if let (Some(orig), None) = (origin.as_deref(), tix_bin.as_ref()) {
                    Box::new(
                        HttpDetachedReviewServerClient::new(orig, project, listener_secret.clone())
                            .map_err(map_err)?,
                    )
                } else {
                    verify_subprocess_signer_matches(&cli_prefix, &derived_rev_bytes)?;
                    Box::new(SubprocessDetachedReviewClient { cli: cli_prefix })
                };
            let (adapter, preflight_ctx) = build_harness_for_review(
                &loaded.config,
                &resolved,
                profile.as_deref(),
                preset.as_deref(),
                (*timeout_seconds).min(u32::MAX as u64) as u32,
            )?;
            let runner = LocalProcessReviewRunner;
            let mut is_cancelled = || SignalCancelGuard::is_cancelled();
            let outcome = run_detached_review_tick(DetachedReviewTickParams {
                project: project.clone(),
                repository: repository.clone(),
                base_branch: base_branch.clone(),
                pr_number: *pr_number,
                resolved,
                reviewer_pubkey: reviewer_pubkey.clone(),
                listener_secret_hex: listener_secret.to_string(),
                harness: &adapter,
                harness_preflight_ctx: preflight_ctx,
                runner: &runner,
                server: server.as_mut(),
                source_repo: source_repo.clone(),
                scratch_root: scratch_root.clone(),
                instructions: instr_text,
                lease_seconds: *lease_seconds,
                timeout: Duration::from_secs(*timeout_seconds),
                redaction_literals: vec![],
                now_secs: now_unix_secs().max(0) as u64,
                cancelled: Some(&mut is_cancelled),
            })
            .map_err(map_err)?;
            let out_val = serde_json::to_value(&outcome)
                .map_err(|_| (1, "serialization failed".to_owned()))?;
            print_json(&out_val)
        }
        ReviewCmd::Sign { record, key_file } => {
            let val = read_json(record)?;
            let mut rec: ReviewRecord = serde_json::from_value(val)
                .map_err(|_| (2, "invalid ReviewRecord JSON".to_owned()))?;
            rec.canonicalize();
            let secret = read_private_key_hex(key_file)?;
            let env = sign_review_record_deterministic(&secret, &rec)
                .map_err(|e| (2, format!("failed to sign ReviewRecord: {e}")))?;
            let text = String::from_utf8(env)
                .map_err(|_| (1, "signed envelope is not valid UTF-8".to_owned()))?;
            println!("{text}");
            Ok(())
        }
        ReviewCmd::Verify {
            envelope,
            pubkey,
            expected_record_sha256,
        } => {
            let bytes = fs::read(envelope)
                .map_err(|_| (2, "cannot read signed ReviewRecord envelope".to_owned()))?;
            let verified = verify_review_record(&bytes, pubkey)
                .map_err(|e| (2, format!("ReviewRecord verification failed: {e}")))?;
            if let Some(expected) = expected_record_sha256
                && verified.record_sha256() != expected
            {
                return Err((2, "ReviewRecord SHA-256 mismatch".to_owned()));
            }
            print_json(&json!({
                "ok": true,
                "record_sha256": verified.record_sha256(),
                "signer": verified.signer_key(),
                "record": verified.record(),
            }))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantEntryInput {
    tree: String,
    branch: String,
    actions: Vec<String>,
}

struct DurableRetryLedgerStore(tixology_agentd::review_fix::RetryLedger);

impl DurableRetryLedgerStore {
    fn to_attempt_key(key: &RetryAttemptKey) -> tixology_agentd::review_fix::AttemptKey {
        tixology_agentd::review_fix::AttemptKey {
            task_id: key.task_id.clone(),
            handoff_operation_id: key.handoff_operation_id.clone(),
            artifact_head: key.artifact_head.clone(),
            verdict_sha256: key.verdict_sha256.clone(),
        }
    }

    fn map_bucket(bucket: RetryBucket) -> tixology_agentd::review_fix::AttemptBucket {
        match bucket {
            RetryBucket::Fix => tixology_agentd::review_fix::AttemptBucket::Fix,
            RetryBucket::ApproveDelivery => {
                tixology_agentd::review_fix::AttemptBucket::ApproveDelivery
            }
        }
    }

    fn map_reservation(res: tixology_agentd::review_fix::Reservation) -> RetryReservation {
        match res {
            tixology_agentd::review_fix::Reservation::Reserved { attempt } => {
                RetryReservation::Reserved { attempt }
            }
            tixology_agentd::review_fix::Reservation::AlreadyCompleted { attempt, outcome } => {
                RetryReservation::AlreadyCompleted {
                    attempt,
                    action: outcome.action,
                }
            }
            tixology_agentd::review_fix::Reservation::InFlight { attempt } => {
                RetryReservation::InFlight { attempt }
            }
            tixology_agentd::review_fix::Reservation::RetryCapExceeded {
                attempts_used, ..
            } => RetryReservation::RetryCapExceeded { attempts_used },
        }
    }
}

impl RetryStateStore for DurableRetryLedgerStore {
    fn reserve(&self, key: &RetryAttemptKey, now_secs: u64) -> CiResult<RetryReservation> {
        self.reserve_in_bucket(key, RetryBucket::Fix, now_secs)
    }

    fn reserve_in_bucket(
        &self,
        key: &RetryAttemptKey,
        bucket: RetryBucket,
        now_secs: u64,
    ) -> CiResult<RetryReservation> {
        let res = self
            .0
            .reserve_in_bucket(
                &Self::to_attempt_key(key),
                Self::map_bucket(bucket),
                now_secs,
            )
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))?;
        Ok(Self::map_reservation(res))
    }

    fn release_in_flight(&self, key: &RetryAttemptKey, now_secs: u64) -> CiResult<()> {
        self.0
            .release_in_flight(&Self::to_attempt_key(key), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn record_pushed_head(
        &self,
        key: &RetryAttemptKey,
        pushed_head: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.0
            .record_pushed_head(&Self::to_attempt_key(key), pushed_head, now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn pushed_head(&self, key: &RetryAttemptKey) -> Option<String> {
        self.0
            .pushed_head(&Self::to_attempt_key(key))
            .ok()
            .flatten()
    }

    fn complete(&self, key: &RetryAttemptKey, action: &str, now_secs: u64) -> CiResult<()> {
        self.0
            .complete(
                &Self::to_attempt_key(key),
                tixology_agentd::review_fix::RecordedOutcome {
                    action: action.to_owned(),
                    resulting_head: None,
                    summary: action.to_owned(),
                },
                now_secs,
            )
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn record_failure(&self, key: &RetryAttemptKey, code: &str, now_secs: u64) -> CiResult<()> {
        self.0
            .record_failure(&Self::to_attempt_key(key), code, now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn attempts_used(&self, task_id: &str) -> u32 {
        self.0
            .attempts_used_in_bucket(task_id, tixology_agentd::review_fix::AttemptBucket::Fix)
            .unwrap_or(0)
    }
}

fn signed_json_http_call(
    agent: &ureq::Agent,
    base_url: &str,
    method: &str,
    route: &str,
    body: Option<&Value>,
    signer_secret: Option<&Zeroizing<String>>,
) -> CiResult<Value> {
    let url = format!("{}{route}", base_url.trim_end_matches('/'));
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let auth_header = match signer_secret {
        Some(secret) => {
            let mut nonce_raw = [0u8; 16];
            getrandom::fill(&mut nonce_raw)
                .map_err(|_| CiOpsError::new("io_error", "failed to generate request nonce"))?;
            let nonce = hex::encode(nonce_raw);
            Some(
                tixology_identity::sign(secret, &url, method, &body_bytes, now_unix_secs(), &nonce)
                    .map_err(|_| CiOpsError::new("refused", "failed to sign HTTP request"))?,
            )
        }
        None => None,
    };
    let mut resp = match method {
        "GET" => {
            let mut req = agent.get(&url);
            if let Some(ref auth) = auth_header {
                req = req.header("Authorization", auth);
            }
            req.call()
                .map_err(|_| CiOpsError::retryable("disconnected", "HTTP GET request failed"))?
        }
        "POST" => {
            let mut req = agent.post(&url).header("Content-Type", "application/json");
            if let Some(ref auth) = auth_header {
                req = req.header("Authorization", auth);
            }
            req.send(&body_bytes)
                .map_err(|_| CiOpsError::retryable("disconnected", "HTTP POST request failed"))?
        }
        _ => {
            return Err(CiOpsError::new(
                "invalid_input",
                "unsupported HTTP method for review-fix adapter",
            ));
        }
    };
    let status = resp.status().as_u16();
    let raw = resp
        .body_mut()
        .with_config()
        .limit(2 * 1024 * 1024)
        .read_to_vec()
        .map_err(|_| CiOpsError::retryable("disconnected", "failed reading HTTP response"))?;
    if (200..300).contains(&status) {
        return serde_json::from_slice(&raw).map_err(|_| {
            CiOpsError::new("invalid_json", "adapter endpoint returned invalid JSON")
        });
    }
    let code = if (500..=599).contains(&status) {
        "disconnected"
    } else {
        "http_error"
    };
    let msg = format!("{method} {route} returned HTTP {status}");
    if (500..=599).contains(&status) {
        Err(CiOpsError::retryable(code, msg))
    } else {
        Err(CiOpsError::new(code, msg))
    }
}

/// Honest HTTP/JSON adapter for the cross-wave `AAF-05` push/PR broker.
/// Intentionally exposes NO merge or tag-push method.
/// Delivers real verified `git bundle` bytes and never follows redirects.
struct HttpPrBrokerClient {
    agent: ureq::Agent,
    endpoint: Option<String>,
    repository: String,
    signer_secret: Option<Zeroizing<String>>,
}

impl HttpPrBrokerClient {
    fn new(
        endpoint: Option<String>,
        repository: String,
        allow_loopback_http: bool,
        signer_secret: Option<Zeroizing<String>>,
    ) -> CiResult<Self> {
        let validated = match endpoint {
            Some(ep) => {
                let parsed = parse_broker_endpoint_url(&ep, allow_loopback_http)?;
                match parsed {
                    Some(url) => Some(url.as_str().trim_end_matches('/').to_owned()),
                    None => {
                        return Err(CiOpsError::new(
                            "broker_unconfigured",
                            "unix:// broker transport is not yet implemented in this HTTP adapter (planned for AAF-05)",
                        ));
                    }
                }
            }
            None => None,
        };
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build(),
        );
        Ok(Self {
            agent,
            endpoint: validated,
            repository,
            signer_secret,
        })
    }

    fn require_endpoint(&self) -> CiResult<&str> {
        self.endpoint.as_deref().ok_or_else(|| {
            CiOpsError::new(
                "broker_unconfigured",
                "AAF-05 push/PR broker endpoint is not configured",
            )
        })
    }

    fn require_signer(&self) -> CiResult<&Zeroizing<String>> {
        self.signer_secret.as_ref().ok_or_else(|| {
            CiOpsError::new(
                "invalid_config",
                "review-fix HTTP broker calls require --key-file authentication",
            )
        })
    }

    fn create_verified_bundle(
        wt: &tixology_ci_ops::review_fix::WorktreeHandle,
        head: &str,
    ) -> CiResult<Vec<u8>> {
        use std::io::Read as _;
        let tmp_dir = tempfile::tempdir()?;
        let bundle_path = tmp_dir.path().join("fix.bundle");
        let bundle_str = bundle_path
            .to_str()
            .ok_or_else(|| CiOpsError::new("invalid_input", "bundle path not valid UTF-8"))?;
        let mut env = BTreeMap::new();
        for key in ["PATH", "HOME", "USER", "LANG", "TMPDIR"] {
            if let Ok(v) = std::env::var(key) {
                env.insert(key.to_owned(), v);
            }
        }
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());

        // SF5: Ensure the preserved `rf/*` branch points at the exact verified `head`
        // (even if the fixer committed on detached HEAD or switched branches).
        let target_ref = if let Some(ref created_branch) = wt.created_branch {
            if !created_branch.starts_with("rf/") {
                return Err(CiOpsError::new(
                    "invalid_input",
                    "created worktree branch must be scoped to rf/",
                ));
            }
            let full_ref = format!("refs/heads/{created_branch}");
            let cur = run_with_deadline(
                "git",
                &["rev-parse".into(), "--verify".into(), full_ref.clone()],
                &ProcessOptions {
                    cwd: Some(&wt.path),
                    env: Some(&env),
                    clear_env: true,
                    stdin: None,
                    timeout: Duration::from_secs(15),
                    cancel_grace: Duration::from_secs(5),
                    max_output_bytes: 16 * 1024,
                },
                None,
            )?;
            let cur_sha = String::from_utf8_lossy(&cur.stdout).trim().to_owned();
            if cur.status != 0 || cur_sha != head {
                let upd = run_with_deadline(
                    "git",
                    &[
                        "branch".into(),
                        "-f".into(),
                        created_branch.clone(),
                        head.to_owned(),
                    ],
                    &ProcessOptions {
                        cwd: Some(&wt.path),
                        env: Some(&env),
                        clear_env: true,
                        stdin: None,
                        timeout: Duration::from_secs(15),
                        cancel_grace: Duration::from_secs(5),
                        max_output_bytes: 16 * 1024,
                    },
                    None,
                )?;
                if upd.status != 0 {
                    return Err(CiOpsError::new(
                        "git_failed",
                        format!("failed to update '{created_branch}' to verified HEAD {head}"),
                    ));
                }
            }
            full_ref
        } else {
            "HEAD".to_owned()
        };

        // SF3: prefer incremental bundle <initial>..<head>; if rewritten (amend/rebase),
        // bundle from git merge-base <initial> <head> so the bundle stays small even on
        // large repos; fall back to full HEAD only if there is no common ancestor.
        let mut args = vec!["bundle".into(), "create".into(), bundle_str.to_owned()];
        let is_ancestor = run_with_deadline(
            "git",
            &[
                "merge-base".into(),
                "--is-ancestor".into(),
                wt.initial_head.clone(),
                head.to_owned(),
            ],
            &ProcessOptions {
                cwd: Some(&wt.path),
                env: Some(&env),
                clear_env: true,
                stdin: None,
                timeout: Duration::from_secs(30),
                cancel_grace: Duration::from_secs(5),
                max_output_bytes: 16 * 1024,
            },
            None,
        )
        .ok()
        .is_some_and(|o| o.status == 0 && wt.initial_head != head);
        if is_ancestor {
            args.push(format!("{}..{target_ref}", wt.initial_head));
        } else {
            let merge_base = run_with_deadline(
                "git",
                &[
                    "merge-base".into(),
                    wt.initial_head.clone(),
                    head.to_owned(),
                ],
                &ProcessOptions {
                    cwd: Some(&wt.path),
                    env: Some(&env),
                    clear_env: true,
                    stdin: None,
                    timeout: Duration::from_secs(30),
                    cancel_grace: Duration::from_secs(5),
                    max_output_bytes: 16 * 1024,
                },
                None,
            )
            .ok()
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_owned();
                (o.status == 0 && !s.is_empty() && s != head).then_some(s)
            });
            if let Some(mb) = merge_base {
                args.push(format!("{mb}..{target_ref}"));
            } else {
                args.push(target_ref);
            }
        }
        let create_out = run_with_deadline(
            "git",
            &args,
            &ProcessOptions {
                cwd: Some(&wt.path),
                env: Some(&env),
                clear_env: true,
                stdin: None,
                timeout: Duration::from_secs(60),
                cancel_grace: Duration::from_secs(5),
                max_output_bytes: 64 * 1024,
            },
            None,
        )?;
        if create_out.status != 0
            || create_out.timed_out
            || create_out.cancelled
            || create_out.truncated
        {
            return Err(CiOpsError::new(
                "git_failed",
                format!("git bundle create failed (status {})", create_out.status),
            ));
        }
        let verify_out = run_with_deadline(
            "git",
            &["bundle".into(), "verify".into(), bundle_str.to_owned()],
            &ProcessOptions {
                cwd: Some(&wt.path),
                env: Some(&env),
                clear_env: true,
                stdin: None,
                timeout: Duration::from_secs(30),
                cancel_grace: Duration::from_secs(5),
                max_output_bytes: 64 * 1024,
            },
            None,
        )?;
        if verify_out.status != 0 || verify_out.timed_out || verify_out.cancelled {
            return Err(CiOpsError::new(
                "git_failed",
                format!("git bundle verify failed (status {})", verify_out.status),
            ));
        }
        let mut bytes = Vec::new();
        File::open(&bundle_path)?
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(CiOpsError::new(
                "invalid_input",
                "git bundle exceeds 16 MiB transport limit",
            ));
        }
        Ok(bytes)
    }
}

impl PrBrokerClient for HttpPrBrokerClient {
    fn ensure_configured(&self) -> CiResult<()> {
        let _ = self.require_endpoint()?;
        let _ = self.require_signer()?;
        Ok(())
    }

    fn push_branch(
        &self,
        wt: &tixology_ci_ops::review_fix::WorktreeHandle,
        branch: &str,
        head: &str,
    ) -> CiResult<()> {
        use base64::Engine as _;
        let ep = self.require_endpoint()?;
        let signer = self.require_signer()?;
        let bundle_bytes = Self::create_verified_bundle(wt, head)?;
        let bundle_sha256 = sha256_hex(&bundle_bytes);
        let bundle_base64 = base64::engine::general_purpose::STANDARD.encode(&bundle_bytes);
        let val = signed_json_http_call(
            &self.agent,
            ep,
            "POST",
            "/v1/push",
            Some(&json!({
                "repository": self.repository,
                "branch": branch,
                "expected_old_head": wt.initial_head,
                "head": head,
                "bundle_base64": bundle_base64,
                "bundle_sha256": bundle_sha256,
            })),
            Some(signer),
        )?;
        let confirmed = val
            .get("confirmed")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || val
                .get("object_stored")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let resp_head = val.get("head").and_then(Value::as_str);
        if !confirmed || resp_head != Some(head) {
            return Err(CiOpsError::new(
                "push_unconfirmed",
                "broker did not confirm durable storage of expected head commit",
            ));
        }
        Ok(())
    }

    fn upsert_pr(
        &self,
        item: &ReviewFixWorkItem,
        branch: &str,
        head: &str,
        title: &str,
        body: &str,
    ) -> CiResult<PrUpsertResult> {
        let ep = self.require_endpoint()?;
        let signer = self.require_signer()?;
        let val = signed_json_http_call(
            &self.agent,
            ep,
            "POST",
            "/v1/pulls/upsert",
            Some(&json!({
                "task_id": item.snapshot.task_id,
                "repository": item.repository,
                "branch": branch,
                "head": head,
                "title": title,
                "body": body,
                "pr_number": item.pr_number,
            })),
            Some(signer),
        )?;
        serde_json::from_value(val)
            .map_err(|_| CiOpsError::new("invalid_json", "invalid PrUpsertResult from broker"))
    }

    fn check_required_ci(&self, pr_number: u32, head: &str) -> CiResult<CiStatusReport> {
        let ep = self.require_endpoint()?;
        let signer = self.require_signer()?;
        let route = format!("/v1/pulls/{pr_number}/ci?head={head}");
        let val = signed_json_http_call(&self.agent, ep, "GET", &route, None, Some(signer))?;
        let report: CiStatusReport = serde_json::from_value(val)
            .map_err(|_| CiOpsError::new("invalid_json", "invalid CiStatusReport from broker"))?;
        if matches!(report.state, CiCheckState::Passed) && report.required_checks.is_empty() {
            return Err(CiOpsError::new(
                "invalid_json",
                "broker reported passed CI with empty required_checks",
            ));
        }
        Ok(report)
    }
}

/// Honest HTTP/JSON adapter for the cross-wave `AAF-03` review-handoff service.
/// Never follows redirects.
struct HttpReviewHandoffClient {
    agent: ureq::Agent,
    endpoint: Option<String>,
    signer_secret: Option<Zeroizing<String>>,
}

impl HttpReviewHandoffClient {
    fn new(
        endpoint: Option<String>,
        allow_loopback_http: bool,
        signer_secret: Option<Zeroizing<String>>,
    ) -> CiResult<Self> {
        let validated = match endpoint {
            Some(ep) => {
                let parsed = parse_broker_endpoint_url(&ep, allow_loopback_http)?;
                match parsed {
                    Some(url) => Some(url.as_str().trim_end_matches('/').to_owned()),
                    None => {
                        return Err(CiOpsError::new(
                            "handoff_unconfigured",
                            "unix:// handoff transport is not yet implemented in this HTTP adapter (planned for AAF-03)",
                        ));
                    }
                }
            }
            None => None,
        };
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build(),
        );
        Ok(Self {
            agent,
            endpoint: validated,
            signer_secret,
        })
    }

    fn require_endpoint(&self) -> CiResult<&str> {
        self.endpoint.as_deref().ok_or_else(|| {
            CiOpsError::new(
                "handoff_unconfigured",
                "AAF-03 review handoff endpoint is not configured",
            )
        })
    }

    fn require_signer(&self) -> CiResult<&Zeroizing<String>> {
        self.signer_secret.as_ref().ok_or_else(|| {
            CiOpsError::new(
                "invalid_config",
                "review-fix HTTP handoff calls require --key-file authentication",
            )
        })
    }
}

impl ReviewHandoffClient for HttpReviewHandoffClient {
    fn ensure_configured(&self) -> CiResult<()> {
        let _ = self.require_endpoint()?;
        let _ = self.require_signer()?;
        Ok(())
    }

    fn resubmit_for_review(
        &self,
        task_id: &str,
        handoff_operation_id: &str,
        new_head: &str,
        evidence: &str,
    ) -> CiResult<String> {
        let ep = self.require_endpoint()?;
        let signer = self.require_signer()?;
        let val = signed_json_http_call(
            &self.agent,
            ep,
            "POST",
            "/v1/review-handoff/resubmit",
            Some(&json!({
                "task_id": task_id,
                "handoff_operation_id": handoff_operation_id,
                "new_head": new_head,
                "evidence": evidence,
            })),
            Some(signer),
        )?;
        val.get("resubmit_operation_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                CiOpsError::new(
                    "invalid_json",
                    "handoff response missing resubmit_operation_id",
                )
            })
    }

    fn record_escalation(
        &self,
        task_id: &str,
        reason: EscalationReason,
        redacted_detail: &str,
    ) -> CiResult<()> {
        let ep = self.require_endpoint()?;
        let signer = self.require_signer()?;
        let _ = signed_json_http_call(
            &self.agent,
            ep,
            "POST",
            "/v1/review-handoff/escalate",
            Some(&json!({
                "task_id": task_id,
                "reason": reason,
                "detail": redacted_detail,
            })),
            Some(signer),
        )?;
        Ok(())
    }
}

type GrantTupleList = Vec<(String, String, Vec<String>)>;

fn load_and_validate_review_fix_grants(path: &Path) -> Result<GrantTupleList, (u8, String)> {
    let bytes = read_bounded_file(path, 64 * 1024, "grants JSON")?;
    let typed: Vec<tixology_agentd::review_fix::TreeGrant> =
        serde_json::from_slice(&bytes).map_err(|_| (2, "invalid grants JSON".to_owned()))?;
    tixology_agentd::review_fix::validate_review_fix_grants(&typed)
        .map_err(|e| (2, e.to_string()))?;
    let entries: Vec<GrantEntryInput> =
        serde_json::from_slice(&bytes).map_err(|_| (2, "invalid grants JSON".to_owned()))?;
    Ok(entries
        .into_iter()
        .map(|g| (g.tree, g.branch, g.actions))
        .collect())
}

fn resolve_review_fix_max_retries_from_config(
    config: Option<&Path>,
    overlay: Option<&Path>,
    no_overlay: bool,
    explicit: Option<u32>,
) -> Result<u32, (u8, String)> {
    if let Some(m) = explicit {
        return Ok(m);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let loaded =
        load_workspace_config(&cwd, config, overlay, !no_overlay, &CliOverrides::default())
            .map_err(|e| (2, e.to_string()))?;
    Ok(loaded
        .config
        .listeners
        .review_fix
        .as_ref()
        .map_or(3, |rf| rf.max_retries))
}

struct OverrideExecutableHarness {
    manifest: tixology_plugin_sdk::PluginManifest,
    mapping: tixology_plugin_sdk::HarnessEventMapping,
    executable: String,
    args: Vec<String>,
}

impl TixPlugin for OverrideExecutableHarness {
    fn manifest(&self) -> &tixology_plugin_sdk::PluginManifest {
        &self.manifest
    }

    fn validate_config(
        &self,
        _config: &PluginConfig,
    ) -> Result<(), tixology_plugin_sdk::PluginError> {
        Ok(())
    }

    fn preflight(
        &self,
        ctx: &PreflightContext,
    ) -> Result<tixology_plugin_sdk::PreflightReport, tixology_plugin_sdk::PluginError> {
        Ok(tixology_plugin_sdk::PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks: Vec::new(),
        })
    }

    fn health(&self) -> tixology_plugin_sdk::HealthStatus {
        tixology_plugin_sdk::HealthStatus {
            state: tixology_plugin_sdk::HealthState::Healthy,
            message: "override executable ready".into(),
            active_handles: 0,
            revision: 1,
        }
    }

    fn shutdown(&mut self) -> Result<(), tixology_plugin_sdk::PluginError> {
        Ok(())
    }
}

impl tixology_plugin_sdk::HarnessPlugin for OverrideExecutableHarness {
    fn event_mapping(&self) -> &tixology_plugin_sdk::HarnessEventMapping {
        &self.mapping
    }

    fn render_hook_config(
        &self,
        _config: &PluginConfig,
    ) -> Result<tixology_plugin_sdk::HookBundle, tixology_plugin_sdk::PluginError> {
        Ok(tixology_plugin_sdk::HookBundle {
            format: "json".into(),
            files: BTreeMap::new(),
            digest_sha256: "0".repeat(64),
        })
    }

    fn launch_command(
        &self,
        spec: &tixology_plugin_sdk::TurnLaunchSpec,
    ) -> Result<tixology_plugin_sdk::LaunchPlan, tixology_plugin_sdk::PluginError> {
        Ok(tixology_plugin_sdk::LaunchPlan {
            delivery_id: spec.delivery_id.clone(),
            executable: self.executable.clone(),
            args: self.args.clone(),
            env_refs: BTreeMap::new(),
            replayed: false,
            digest_sha256: sha256_hex(spec.delivery_id.as_bytes()),
        })
    }
}

fn build_harness_for_review_fix(
    central: &tixology_config_core::model::CentralConfig,
    resolved: &tixology_ci_ops::review_fix::ResolvedReviewFixConfig,
    profile: Option<&str>,
    preset: Option<&str>,
    timeout_seconds: u32,
) -> Result<(HarnessAdapter<SystemHarnessBackend>, PreflightContext), (u8, String)> {
    let kind = HarnessKind::parse(&resolved.harness).map_err(|e| (2, e.to_string()))?;
    let mut harness_cfg = tixology_plugin_harness::resolve_harness_config(
        central,
        Some(kind.as_str()),
        profile,
        preset,
        None,
    )
    .map_err(|e| (2, e.to_string()))?;
    harness_cfg.model = resolved.model.clone();
    harness_cfg.args = resolved.args.clone();
    harness_cfg.placement = resolved.placement.clone();
    harness_cfg.timeout_seconds = timeout_seconds.max(1);
    let manifest = tixology_plugin_harness::manifest(kind);
    let plugin_cfg = harness_cfg.to_plugin_config(1, manifest.permissions.clone());
    let mut available_secrets = BTreeSet::new();
    for v in plugin_cfg.secret_refs.values() {
        available_secrets.insert(v.clone());
    }
    let preflight_ctx = PreflightContext {
        plugin_id: manifest.id,
        platform: current_platform(),
        expected_revision: 1,
        available_secrets,
        granted_permissions: manifest.permissions,
        config: plugin_cfg,
    };
    let adapter = HarnessAdapter::new(kind, harness_cfg, SystemHarnessBackend::default(), None)
        .map_err(|e| (2, e.to_string()))?;
    Ok((adapter, preflight_ctx))
}

fn execute_review_fix_cmd(cmd: &ReviewFixCmd) -> Result<(), (u8, String)> {
    match cmd {
        ReviewFixCmd::Resolve {
            config,
            overlay,
            no_overlay,
            harness,
            placement,
            model,
            args,
            profile,
            preset,
            max_slots,
            max_retries,
            base_branch,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewFixConfigOverrides {
                harness: harness.clone(),
                placement: placement.clone(),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: *max_slots,
                max_retries: *max_retries,
                base_branch: base_branch.clone(),
            };
            let resolved =
                resolve_review_fix_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let kind = HarnessKind::parse(&resolved.harness).map_err(|e| (2, e.to_string()))?;
            let manifest = tixology_plugin_harness::manifest(kind);
            print_json(&json!({
                "ok": true,
                "listener": resolved,
                "plugin": {
                    "id": manifest.id,
                    "kind": manifest.kind,
                    "version": manifest.version,
                }
            }))
        }
        ReviewFixCmd::Tick {
            config,
            overlay,
            no_overlay,
            harness,
            placement,
            model,
            args,
            profile,
            preset,
            max_slots,
            max_retries,
            base_branch,
            state_dir,
            repo_root,
            worktree_root,
            work_item,
            grants,
            enrollment,
            project,
            reviewer_pubkey,
            fixer_pubkey,
            key_file,
            broker_endpoint,
            handoff_endpoint,
            allow_loopback_http,
            fixer_executable,
            verify_cmd,
            ontology_cmd,
            lean_drift_cmd,
            redact_envs,
            timeout_seconds,
            recover_abandoned,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewFixConfigOverrides {
                harness: harness.clone(),
                placement: placement.clone(),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: *max_slots,
                max_retries: *max_retries,
                base_branch: base_branch.clone(),
            };
            let resolved =
                resolve_review_fix_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let grant_tuples = load_and_validate_review_fix_grants(grants)?;

            // NB3: require --key-file and derive canonical BIP-340 pubkey before any work.
            let key_path = key_file.as_ref().ok_or_else(|| {
                (
                    2,
                    "invalid_config: review-fix tick requires --key-file to authenticate signer identity"
                        .to_owned(),
                )
            })?;
            let signer_secret = read_private_key_hex(key_path)?;
            let derived_fixer_hex =
                tixology_identity::public_key(&signer_secret).map_err(|_| {
                    (
                        2,
                        "invalid_pubkey: failed to derive pubkey from --key-file".to_owned(),
                    )
                })?;
            let derived_fixer_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                    &derived_fixer_hex,
                )
                .map_err(|_| {
                    (
                        2,
                        "invalid_pubkey: derived signer pubkey is invalid".to_owned(),
                    )
                })?;
            let arg_fixer_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(fixer_pubkey)
                    .map_err(|_| (2, "invalid_pubkey: --fixer-pubkey is invalid".to_owned()))?;
            if derived_fixer_bytes != arg_fixer_bytes {
                return Err((
                    2,
                    "signer_key_mismatch: --key-file public key does not match --fixer-pubkey"
                        .to_owned(),
                ));
            }
            let arg_reviewer_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                    reviewer_pubkey,
                )
                .map_err(|_| (2, "invalid_pubkey: --reviewer-pubkey is invalid".to_owned()))?;

            let mut effective_max_retries = resolved.max_retries;
            let mut enrollment_project = None;
            if let Some(enroll_path) = enrollment {
                let raw = read_bounded_file(enroll_path, 64 * 1024, "enrollment JSON")?;
                let enr: tixology_agentd::review_fix::ReviewFixEnrollment =
                    serde_json::from_slice(&raw)
                        .map_err(|_| (2, "invalid ReviewFixEnrollment JSON".to_owned()))?;
                enr.validate().map_err(|e| (2, e.to_string()))?;
                let enr_fixer_bytes =
                    tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                        &enr.fixer_npub,
                    )
                    .map_err(|_| {
                        (
                            2,
                            "enrollment_mismatch: invalid enrollment fixer_npub".to_owned(),
                        )
                    })?;
                let enr_reviewer_bytes =
                    tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                        &enr.reviewer_npub,
                    )
                    .map_err(|_| {
                        (
                            2,
                            "enrollment_mismatch: invalid enrollment reviewer_npub".to_owned(),
                        )
                    })?;
                let enr_integrator_bytes =
                    tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                        &enr.integrator_npub,
                    )
                    .map_err(|_| {
                        (
                            2,
                            "enrollment_mismatch: invalid enrollment integrator_npub".to_owned(),
                        )
                    })?;
                if enr_fixer_bytes != derived_fixer_bytes {
                    return Err((
                        2,
                        "enrollment_mismatch: --key-file does not match enrollment fixer_npub"
                            .to_owned(),
                    ));
                }
                if enr_reviewer_bytes != arg_reviewer_bytes {
                    return Err((
                        2,
                        "enrollment_mismatch: --reviewer-pubkey does not match enrollment reviewer_npub"
                            .to_owned(),
                    ));
                }
                if enr_integrator_bytes == derived_fixer_bytes {
                    return Err((
                        2,
                        "forbidden_self_merge: enrollment integrator_npub matches fixer key"
                            .to_owned(),
                    ));
                }
                if let Some(explicit_proj) = project
                    && explicit_proj != &enr.project
                {
                    return Err((
                        2,
                        "enrollment_mismatch: --project does not match enrollment project"
                            .to_owned(),
                    ));
                }
                effective_max_retries = effective_max_retries.min(enr.max_retries);
                enrollment_project = Some(enr.project);
            }
            let effective_project = project.clone().or(enrollment_project).ok_or_else(|| {
                (
                    2,
                    "review-fix tick requires --project or --enrollment".to_owned(),
                )
            })?;
            let item_bytes = read_bounded_file(work_item, 256 * 1024, "work item JSON")?;
            let item: ReviewFixWorkItem = serde_json::from_slice(&item_bytes)
                .map_err(|_| (2, "invalid ReviewFixWorkItem JSON".to_owned()))?;
            let redaction_literals = resolve_redaction_env_literals(redact_envs)?;
            let timeout = Duration::from_secs((*timeout_seconds).max(1));

            let effective_broker = broker_endpoint.clone().or(resolved.broker_endpoint.clone());
            let broker = HttpPrBrokerClient::new(
                effective_broker,
                item.repository.clone(),
                *allow_loopback_http,
                Some(signer_secret.clone()),
            )
            .map_err(map_err)?;
            let handoff = HttpReviewHandoffClient::new(
                handoff_endpoint.clone(),
                *allow_loopback_http,
                Some(signer_secret),
            )
            .map_err(map_err)?;

            // NS2: install real OS signal cancellation guard (SIGINT/SIGTERM/SIGHUP).
            let _sig_guard = SignalCancelGuard::install();
            let verifier = CommandVerificationRunner {
                command: if verify_cmd.is_empty() {
                    None
                } else {
                    Some(verify_cmd.clone())
                },
                timeout,
                redaction_literals: redaction_literals.clone(),
                cancel_check: Some(SignalCancelGuard::is_cancelled),
            };
            let ontology = CommandOntologyReconciler {
                ontology_command: if ontology_cmd.is_empty() {
                    None
                } else {
                    Some(ontology_cmd.clone())
                },
                lean_drift_command: if lean_drift_cmd.is_empty() {
                    None
                } else {
                    Some(lean_drift_cmd.clone())
                },
                timeout,
                redaction_literals: redaction_literals.clone(),
                cancel_check: Some(SignalCancelGuard::is_cancelled),
            };

            // NS9 + NB4: fail closed before opening ledger / launching harness / reserving retries.
            broker.ensure_configured().map_err(map_err)?;
            handoff.ensure_configured().map_err(map_err)?;
            verifier.ensure_configured().map_err(map_err)?;
            ontology.ensure_configured().map_err(map_err)?;

            let ledger =
                tixology_agentd::review_fix::RetryLedger::open(state_dir, effective_max_retries)
                    .map_err(|e| (2, e.to_string()))?;
            if *recover_abandoned {
                let now = u64::try_from(now_unix_secs()).unwrap_or(0);
                let _ = ledger
                    .recover_abandoned(now)
                    .map_err(|e| (2, e.to_string()))?;
            }
            let retry_store = DurableRetryLedgerStore(ledger);
            let (adapter, preflight_ctx) = build_harness_for_review_fix(
                &loaded.config,
                &resolved,
                profile.as_deref(),
                preset.as_deref(),
                timeout.as_secs().min(u32::MAX as u64) as u32,
            )?;
            let override_harness = fixer_executable
                .as_ref()
                .map(|exe| OverrideExecutableHarness {
                    manifest: adapter.manifest().clone(),
                    mapping: tixology_plugin_sdk::HarnessPlugin::event_mapping(&adapter).clone(),
                    executable: exe.clone(),
                    args: resolved.args.clone(),
                });
            let active_harness: &dyn tixology_plugin_sdk::HarnessPlugin = match override_harness {
                Some(ref h) => h,
                None => {
                    adapter
                        .preflight(&preflight_ctx)
                        .map_err(|e| (2, format!("harness preflight failed: {}", e.message)))?;
                    &adapter
                }
            };
            let wt_mgr = LocalGitWorktreeManager::with_base_branch(
                repo_root.clone(),
                worktree_root.clone(),
                &resolved.base_branch,
            )
            .map_err(map_err)?;
            let fixer = ProcessFixExecutor {
                executable_override: fixer_executable.clone(),
                timeout,
                redaction_literals: redaction_literals.clone(),
                extra_env: BTreeMap::new(),
            };
            let ctx = ReviewFixContext {
                project: effective_project,
                model: resolved.model,
                args: resolved.args,
                fixer_pubkey: derived_fixer_hex,
                reviewer_pubkey: reviewer_pubkey.clone(),
                fixer_signer_ref: resolved.signer_ref,
                reviewer_signer_ref: loaded.config.listeners.review.signer_ref,
                integrator_signer_ref: tixology_ci_ops::review_fix::INTEGRATOR_ROLE_SIGNER_REF
                    .to_owned(),
                base_branch: resolved.base_branch,
                max_retries: effective_max_retries,
                redaction_literals,
            };
            let outcome: ReviewFixOutcome = run_review_fix_tick(
                &ctx,
                active_harness,
                &grant_tuples,
                &item,
                &wt_mgr,
                &fixer,
                &ontology,
                &verifier,
                &broker,
                &handoff,
                &retry_store,
                &mut SignalCancelGuard::is_cancelled,
            )
            .map_err(map_err)?;
            print_json(&json!({
                "ok": true,
                "outcome": outcome,
            }))
        }
        ReviewFixCmd::Classify { input } => {
            let bytes = read_bounded_file(input, 64 * 1024, "ticket snapshot")?;
            let snapshot: TicketSnapshot = serde_json::from_slice(&bytes)
                .map_err(|_| (2, "invalid TicketSnapshot JSON".to_owned()))?;
            let ownership = classify_ticket_ownership(&snapshot);
            print_json(&json!({
                "ok": true,
                "task_id": snapshot.task_id,
                "result": ownership,
            }))
        }
        ReviewFixCmd::VerifyVerdict {
            envelope,
            reviewer_pubkey,
            fixer_pubkey,
            project,
            repository,
            pr,
            revision,
            handoff_operation_id,
            task,
            head,
        } => {
            let bytes = read_bounded_file(envelope, 128 * 1024, "ReviewRecord envelope")?;
            let binding = ExpectedVerdictBinding {
                project,
                repository,
                pr: *pr,
                revision: *revision,
                handoff_operation_id,
                task_id: task,
                head,
            };
            let verified = verify_consumed_verdict(&bytes, reviewer_pubkey, fixer_pubkey, &binding)
                .map_err(map_err)?;
            print_json(&json!({
                "ok": true,
                "record_sha256": verified.record_sha256,
                "signer": verified.signer_pubkey,
                "verdict": verified.record.verdict,
                "project": verified.record.project,
                "repository": verified.record.repository,
                "pr": verified.record.pr,
                "revision": verified.record.revision,
                "request_id": verified.record.request_id,
                "ticket": verified.record.ticket,
                "head": verified.record.head,
            }))
        }
        ReviewFixCmd::VerifyGrants { grants } => {
            let tuples = load_and_validate_review_fix_grants(grants)?;
            print_json(&json!({
                "ok": true,
                "count": tuples.len(),
            }))
        }
        ReviewFixCmd::LedgerStatus {
            state_dir,
            config,
            overlay,
            no_overlay,
            max_retries,
        } => {
            let effective_retries = resolve_review_fix_max_retries_from_config(
                config.as_deref(),
                overlay.as_deref(),
                *no_overlay,
                *max_retries,
            )?;
            let ledger =
                tixology_agentd::review_fix::RetryLedger::open(state_dir, effective_retries)
                    .map_err(|e| (2, e.to_string()))?;
            let summary = ledger.summary().map_err(|e| (2, e.to_string()))?;
            print_json(&json!({
                "ok": true,
                "summary": summary,
            }))
        }
    }
}

/// Verify that a subprocess `tix` invocation's active signer matches the canonical
/// BIP-340 pubkey derived from `--key-file` before sending any mutation (`R5`).
fn verify_subprocess_signer_matches(
    cli_prefix: &[String],
    expected_pubkey_bytes: &[u8; 32],
) -> Result<(), (u8, String)> {
    let mut args: Vec<String> = cli_prefix[1..].to_vec();
    args.push("whoami".to_owned());
    let opts = ProcessOptions {
        cwd: None,
        env: None,
        clear_env: false,
        stdin: None,
        timeout: Duration::from_secs(30),
        cancel_grace: Duration::ZERO,
        max_output_bytes: 64 * 1024,
    };
    let out = run_with_deadline(&cli_prefix[0], &args, &opts, None)
        .map_err(|e| (2, format!("signer_key_mismatch: failed to run whoami: {e}")))?;
    if out.timed_out || out.cancelled || out.status != 0 {
        return Err((
            2,
            format!(
                "signer_key_mismatch: subprocess whoami failed before request: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let candidate = if let Ok(val) = serde_json::from_str::<Value>(&text) {
        val.get("pubkey")
            .or_else(|| val.get("principal"))
            .or_else(|| val.get("npub"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    } else {
        text.trim().to_owned()
    };
    let actual_bytes = tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
        &candidate,
    )
    .map_err(|_| {
        (
            2,
            "signer_key_mismatch: could not decode active signer pubkey from subprocess whoami"
                .to_owned(),
        )
    })?;
    if actual_bytes != *expected_pubkey_bytes {
        return Err((
            2,
            "signer_key_mismatch: subprocess ambient signer pubkey does not match --key-file"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Authenticated HTTP client for `detached-review-v1` server calls using NIP-98
/// `Authorization` signed by `--key-file`, `.max_redirects(0)`, and 30s timeouts (`R5`).
struct HttpDetachedReviewServerClient {
    agent: ureq::Agent,
    base_url: String,
    signer_secret: Zeroizing<String>,
}

impl HttpDetachedReviewServerClient {
    fn new(origin: &str, project: &str, signer_secret: Zeroizing<String>) -> CiResult<Self> {
        let sample = tixology_identity::client::project_url(origin, project, "/tasks")
            .map_err(|e| CiOpsError::new("invalid_config", e))?;
        let base_url = sample
            .as_str()
            .strip_suffix("/tasks")
            .ok_or_else(|| CiOpsError::new("invalid_config", "unexpected project URL shape"))?
            .to_owned();
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build(),
        );
        Ok(Self {
            agent,
            base_url,
            signer_secret,
        })
    }

    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        signed_json_http_call(
            &self.agent,
            &self.base_url,
            method,
            route,
            body,
            Some(&self.signer_secret),
        )
    }
}

impl DetachedReviewServerClient for HttpDetachedReviewServerClient {
    fn queue(&mut self, after: Option<&str>) -> CiResult<Value> {
        let route = match after {
            Some(cursor) => format!("/tasks/detached-review/queue?after={cursor}"),
            None => "/tasks/detached-review/queue".to_owned(),
        };
        self.call("GET", &route, None)
    }

    fn inspect(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/detached-review"), None)
    }

    fn acquire(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/acquire"),
            Some(body),
        )
    }

    fn decide(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/decision"),
            Some(body),
        )
    }

    fn inspect_receipt(&self, task_id: &str, operation_id: &str) -> CiResult<Value> {
        self.call(
            "GET",
            &format!("/tasks/{task_id}/detached-review/receipts/{operation_id}"),
            None,
        )
    }
}

struct SubprocessDetachedReviewClient {
    cli: Vec<String>,
}

impl SubprocessDetachedReviewClient {
    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        let mut args: Vec<String> = self.cli[1..].to_vec();
        args.extend(["request".into(), method.into(), route.into()]);
        let stdin_bytes = if let Some(b) = body {
            args.push("--json".into());
            args.push("-".into());
            Some(serde_json::to_vec(b)?)
        } else {
            None
        };
        let opts = ProcessOptions {
            cwd: None,
            env: None,
            clear_env: false,
            stdin: stdin_bytes.as_deref(),
            timeout: Duration::from_secs(60),
            cancel_grace: Duration::ZERO,
            max_output_bytes: 4 * 1024 * 1024,
        };
        let out = run_with_deadline(&self.cli[0], &args, &opts, None)?;
        if out.timed_out || out.cancelled || out.status != 0 {
            return Err(CiOpsError::new(
                "server_error",
                format!(
                    "tix request {method} {route} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|_| CiOpsError::new("invalid_json", "invalid JSON response from tix request"))
    }
}

impl DetachedReviewServerClient for SubprocessDetachedReviewClient {
    fn queue(&mut self, after: Option<&str>) -> CiResult<Value> {
        let route = match after {
            Some(cursor) => format!("/tasks/detached-review/queue?after={cursor}"),
            None => "/tasks/detached-review/queue".to_owned(),
        };
        self.call("GET", &route, None)
    }

    fn inspect(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/detached-review"), None)
    }

    fn acquire(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/acquire"),
            Some(body),
        )
    }

    fn decide(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/decision"),
            Some(body),
        )
    }

    fn inspect_receipt(&self, task_id: &str, operation_id: &str) -> CiResult<Value> {
        self.call(
            "GET",
            &format!("/tasks/{task_id}/detached-review/receipts/{operation_id}"),
            None,
        )
    }
}

struct AgentdIntegratorStore {
    ledger: tixology_agentd::detached_integrator::IntegratorLedger,
}

impl AgentdIntegratorStore {
    fn map_key(key: &IntegratorKey) -> tixology_agentd::detached_integrator::IntegratorAttemptKey {
        tixology_agentd::detached_integrator::IntegratorAttemptKey {
            task_id: key.task_id.clone(),
            handoff_operation_id: key.handoff_operation_id.clone(),
            artifact_head: key.artifact_head.clone(),
            revision: key.revision,
        }
    }

    fn map_handoff_in(
        h: &RevocationHandoff,
    ) -> tixology_agentd::detached_integrator::StoredRevocationHandoff {
        tixology_agentd::detached_integrator::StoredRevocationHandoff {
            builder_pubkey: h.builder_pubkey.clone(),
            task_id: h.task_id.clone(),
            closeout_merge_commit: h.closeout_merge_commit.clone(),
            handoff_operation_id: h.handoff_operation_id.clone(),
        }
    }

    fn map_handoff_out(
        h: tixology_agentd::detached_integrator::StoredRevocationHandoff,
    ) -> RevocationHandoff {
        RevocationHandoff {
            builder_pubkey: h.builder_pubkey,
            task_id: h.task_id,
            closeout_merge_commit: h.closeout_merge_commit,
            handoff_operation_id: h.handoff_operation_id,
        }
    }

    fn map_steps_in(
        s: &IntegratorStepState,
    ) -> tixology_agentd::detached_integrator::StepCheckpoints {
        tixology_agentd::detached_integrator::StepCheckpoints {
            pre_merge_base_tip: s.pre_merge_base_tip.clone(),
            merged_commit: s.merged_commit.clone(),
            merge_recorded: s.merge_recorded,
            ontology_published: s.ontology_published,
            closeout_operation_id: s.closeout_operation_id.clone(),
            closed_out: s.closed_out,
            disposition_applied: s.disposition_applied,
            disposition_operation_id: s.disposition_operation_id.clone(),
            revocation_requested: s.revocation_requested,
            revocation_handoff_operation_id: s.revocation_handoff_operation_id.clone(),
            revocation_handoff: s.revocation_handoff.as_ref().map(Self::map_handoff_in),
            revocation_recorded: s.revocation_recorded,
            cleaned_up: s.cleaned_up,
            cleanup_recorded: s.cleanup_recorded,
        }
    }

    fn map_steps_out(
        s: tixology_agentd::detached_integrator::StepCheckpoints,
    ) -> IntegratorStepState {
        IntegratorStepState {
            pre_merge_base_tip: s.pre_merge_base_tip,
            merged_commit: s.merged_commit,
            merge_recorded: s.merge_recorded,
            ontology_published: s.ontology_published,
            closeout_operation_id: s.closeout_operation_id,
            closed_out: s.closed_out,
            disposition_applied: s.disposition_applied,
            disposition_operation_id: s.disposition_operation_id,
            revocation_requested: s.revocation_requested,
            revocation_handoff_operation_id: s.revocation_handoff_operation_id,
            revocation_handoff: s.revocation_handoff.map(Self::map_handoff_out),
            revocation_recorded: s.revocation_recorded,
            cleaned_up: s.cleaned_up,
            cleanup_recorded: s.cleanup_recorded,
        }
    }
}

impl IntegratorStateStore for AgentdIntegratorStore {
    fn reserve(&mut self, key: &IntegratorKey, now_secs: u64) -> CiResult<IntegratorReservation> {
        let res = self
            .ledger
            .reserve(&Self::map_key(key), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))?;
        Ok(match res {
            tixology_agentd::detached_integrator::IntegratorReservation::Reserved {
                attempt,
                checkpoints,
            } => IntegratorReservation::Reserved {
                attempt,
                steps: Self::map_steps_out(checkpoints),
            },
            tixology_agentd::detached_integrator::IntegratorReservation::AlreadyCompleted {
                attempt,
                outcome,
            } => IntegratorReservation::AlreadyCompleted {
                attempt,
                action: outcome.action,
                merge_commit: outcome.merge_commit,
                revocation_handoff: outcome.revocation_handoff.map(Self::map_handoff_out),
            },
            tixology_agentd::detached_integrator::IntegratorReservation::InFlight { attempt } => {
                IntegratorReservation::InFlight { attempt }
            }
            tixology_agentd::detached_integrator::IntegratorReservation::RetryCapExceeded {
                attempts_used,
                max_retries,
                ..
            } => IntegratorReservation::RetryCapExceeded {
                attempts_used,
                max_retries,
            },
        })
    }

    fn release_in_flight(&mut self, key: &IntegratorKey, now_secs: u64) -> CiResult<()> {
        self.ledger
            .release_in_flight(&Self::map_key(key), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn save_steps(
        &mut self,
        key: &IntegratorKey,
        steps: &IntegratorStepState,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .update_checkpoints(&Self::map_key(key), Self::map_steps_in(steps), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn complete(
        &mut self,
        key: &IntegratorKey,
        action: &str,
        merge_commit: Option<String>,
        summary: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.complete_with_handoff(key, action, merge_commit, None, summary, now_secs)
    }

    fn complete_with_handoff(
        &mut self,
        key: &IntegratorKey,
        action: &str,
        merge_commit: Option<String>,
        revocation_handoff: Option<RevocationHandoff>,
        summary: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .complete(
                &Self::map_key(key),
                tixology_agentd::detached_integrator::RecordedIntegratorOutcome {
                    action: action.to_owned(),
                    merge_commit,
                    revocation_handoff: revocation_handoff.as_ref().map(Self::map_handoff_in),
                    summary: summary.to_owned(),
                },
                now_secs,
            )
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn record_failure(&mut self, key: &IntegratorKey, code: &str, now_secs: u64) -> CiResult<()> {
        self.ledger
            .record_failure(&Self::map_key(key), code, now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }
}

struct SubprocessIntegratorServerClient {
    cli: Vec<String>,
}

impl SubprocessIntegratorServerClient {
    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        let mut args: Vec<String> = self.cli[1..].to_vec();
        args.extend(["request".into(), method.into(), route.into()]);
        let stdin_bytes = if let Some(b) = body {
            args.push("--json".into());
            args.push("-".into());
            Some(serde_json::to_vec(b)?)
        } else {
            None
        };
        let opts = ProcessOptions {
            cwd: None,
            env: None,
            clear_env: false,
            stdin: stdin_bytes.as_deref(),
            timeout: Duration::from_secs(60),
            cancel_grace: Duration::ZERO,
            max_output_bytes: 4 * 1024 * 1024,
        };
        let out = run_with_deadline(&self.cli[0], &args, &opts, None)?;
        if out.timed_out || out.cancelled || out.status != 0 {
            return Err(CiOpsError::new(
                "server_error",
                format!(
                    "tix request {method} {route} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|_| CiOpsError::new("invalid_json", "invalid JSON response from tix request"))
    }
}

impl IntegratorServerClient for SubprocessIntegratorServerClient {
    fn poll_queue(&mut self, after: Option<&str>) -> CiResult<Value> {
        let route = match after {
            Some(cursor) => format!("/tasks/detached-review/queue?after={cursor}"),
            None => "/tasks/detached-review/queue".to_owned(),
        };
        self.call("GET", &route, None)
    }

    fn inspect_detached_review(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/detached-review"), None)
    }

    fn inspect_effective_revision(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/revision/effective"), None)
    }

    fn inspect_task_status(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/status"), None)
    }

    fn closeout(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/closeout"),
            Some(body),
        )
    }

    fn invalidate_acceptance(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/invalidate-acceptance"),
            Some(body),
        )
    }

    fn resume(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/resume"),
            Some(body),
        )
    }

    fn retire(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/retire"),
            Some(body),
        )
    }

    fn inspect_receipt(&self, task_id: &str, operation_id: &str) -> CiResult<Value> {
        self.call(
            "GET",
            &format!("/tasks/{task_id}/detached-review/receipts/{operation_id}"),
            None,
        )
    }

    fn inspect_dependents(&self, task_id: &str) -> CiResult<Vec<Value>> {
        // B7: Call the real `POST /graph/dependencies` route with `include_completed: true`
        // and propagate all HTTP/server errors (never swallow 404/5xx into an empty list).
        let body = json!({
            "task": task_id,
            "direction": "downstream",
            "depth": 1,
            "limit": 100,
            "include_completed": true,
        });
        let val = self.call("POST", "/graph/dependencies", Some(&body))?;
        let rows = val
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                CiOpsError::new(
                    "invalid_graph_response",
                    "POST /graph/dependencies response missing 'rows' array",
                )
            })?;
        Ok(rows)
    }
}

/// Authenticated HTTP client for Tix server calls using NIP-98 `Authorization`,
/// `.max_redirects(0)`, and bounded 30s timeouts (`B4`, `B7`).
struct HttpIntegratorServerClient {
    agent: ureq::Agent,
    base_url: String,
    signer_secret: Zeroizing<String>,
}

impl HttpIntegratorServerClient {
    fn new(origin: &str, project: &str, signer_secret: Zeroizing<String>) -> CiResult<Self> {
        // Validate origin/project strictly with canonical identity helper.
        let sample = tixology_identity::client::project_url(origin, project, "/tasks")
            .map_err(|e| CiOpsError::new("invalid_config", e))?;
        let base_url = sample
            .as_str()
            .strip_suffix("/tasks")
            .ok_or_else(|| CiOpsError::new("invalid_config", "unexpected project URL shape"))?
            .to_owned();
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build(),
        );
        Ok(Self {
            agent,
            base_url,
            signer_secret,
        })
    }

    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        signed_json_http_call(
            &self.agent,
            &self.base_url,
            method,
            route,
            body,
            Some(&self.signer_secret),
        )
    }
}

impl IntegratorServerClient for HttpIntegratorServerClient {
    fn poll_queue(&mut self, after: Option<&str>) -> CiResult<Value> {
        let route = match after {
            Some(cursor) => format!("/tasks/detached-review/queue?after={cursor}"),
            None => "/tasks/detached-review/queue".to_owned(),
        };
        self.call("GET", &route, None)
    }

    fn inspect_detached_review(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/detached-review"), None)
    }

    fn inspect_effective_revision(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/revision/effective"), None)
    }

    fn inspect_task_status(&self, task_id: &str) -> CiResult<Value> {
        self.call("GET", &format!("/tasks/{task_id}/status"), None)
    }

    fn closeout(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/closeout"),
            Some(body),
        )
    }

    fn invalidate_acceptance(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/invalidate-acceptance"),
            Some(body),
        )
    }

    fn resume(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/resume"),
            Some(body),
        )
    }

    fn retire(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.call(
            "POST",
            &format!("/tasks/{task_id}/detached-review/retire"),
            Some(body),
        )
    }

    fn inspect_receipt(&self, task_id: &str, operation_id: &str) -> CiResult<Value> {
        self.call(
            "GET",
            &format!("/tasks/{task_id}/detached-review/receipts/{operation_id}"),
            None,
        )
    }

    fn inspect_dependents(&self, task_id: &str) -> CiResult<Vec<Value>> {
        let body = json!({
            "task": task_id,
            "direction": "downstream",
            "depth": 1,
            "limit": 100,
            "include_completed": true,
        });
        let val = self.call("POST", "/graph/dependencies", Some(&body))?;
        let rows = val
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                CiOpsError::new(
                    "invalid_graph_response",
                    "POST /graph/dependencies response missing 'rows' array",
                )
            })?;
        Ok(rows)
    }
}

struct HttpIntegratorMergeClient {
    agent: ureq::Agent,
    endpoint: String,
    signer_secret: Zeroizing<String>,
    verifier: LocalReadOnlyGitVerifier,
}

impl HttpIntegratorMergeClient {
    fn new(
        endpoint: Url,
        signer_secret: Zeroizing<String>,
        verifier: LocalReadOnlyGitVerifier,
    ) -> Self {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build(),
        );
        Self {
            agent,
            endpoint: endpoint.as_str().trim_end_matches('/').to_owned(),
            signer_secret,
            verifier,
        }
    }
}

impl IntegratorMergeClient for HttpIntegratorMergeClient {
    fn fetch_base(&mut self, base_branch: &str) -> CiResult<()> {
        self.verifier.fetch_base(base_branch)
    }

    fn fetch_commit(&mut self, base_branch: &str, commit: &str) -> CiResult<()> {
        self.verifier.fetch_commit(base_branch, commit)
    }

    fn resolve_base_tip(&self, base_branch: &str) -> CiResult<Option<String>> {
        Ok(Some(self.verifier.resolve_base_tip(base_branch)?))
    }

    fn inspect_pr_head_and_checks(&self, pr_number: u32) -> CiResult<CiStatusReport> {
        let route = format!("/prs/{pr_number}/status");
        let val = signed_json_http_call(
            &self.agent,
            &self.endpoint,
            "GET",
            &route,
            None,
            Some(&self.signer_secret),
        )?;
        serde_json::from_value(val)
            .map_err(|_| CiOpsError::new("invalid_json", "invalid PR status JSON"))
    }

    fn inspect_pr_changed_files(&self, pr_number: u32) -> CiResult<Vec<String>> {
        let route = format!("/prs/{pr_number}/files");
        let val = signed_json_http_call(
            &self.agent,
            &self.endpoint,
            "GET",
            &route,
            None,
            Some(&self.signer_secret),
        )?;
        let arr = if let Some(a) = val.as_array() {
            a
        } else if let Some(a) = val.get("files").and_then(Value::as_array) {
            a
        } else {
            return Err(CiOpsError::new(
                "invalid_json",
                "PR changed files response must be a JSON array or { files: [...] }",
            ));
        };
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            let s = entry.as_str().ok_or_else(|| {
                CiOpsError::new("invalid_json", "PR changed file entry must be a string")
            })?;
            out.push(s.to_owned());
        }
        Ok(out)
    }

    fn inspect_merge_status(&self, pr_number: u32) -> CiResult<Option<MergeBrokerStatus>> {
        let route = format!("/prs/{pr_number}/merge");
        match signed_json_http_call(
            &self.agent,
            &self.endpoint,
            "GET",
            &route,
            None,
            Some(&self.signer_secret),
        ) {
            Ok(val) => {
                let merged = val.get("merged").and_then(Value::as_bool).unwrap_or(false);
                let head_sha = val
                    .get("head_sha")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let merge_commit = val
                    .get("merge_commit")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Ok(Some(MergeBrokerStatus {
                    merged,
                    head_sha,
                    merge_commit,
                }))
            }
            Err(e) if e.message.contains("HTTP 404") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn merge_head_conditional(
        &mut self,
        pr_number: u32,
        match_head_commit: &str,
        strategy: &str,
    ) -> CiResult<String> {
        let (mc, _) =
            self.merge_head_conditional_with_status(pr_number, match_head_commit, strategy)?;
        Ok(mc)
    }

    fn merge_head_conditional_with_status(
        &mut self,
        pr_number: u32,
        match_head_commit: &str,
        strategy: &str,
    ) -> CiResult<(String, Option<MergeBrokerStatus>)> {
        let route = format!("/prs/{pr_number}/merge");
        let body = json!({
            "match_head_commit": match_head_commit,
            "strategy": strategy,
        });
        let val = signed_json_http_call(
            &self.agent,
            &self.endpoint,
            "POST",
            &route,
            Some(&body),
            Some(&self.signer_secret),
        )?;
        let merge_commit = val
            .get("merge_commit")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                CiOpsError::new("invalid_json", "merge response missing merge_commit")
            })?;
        let merged_flag = val.get("merged").and_then(Value::as_bool);
        let head_sha = val.get("head_sha").and_then(Value::as_str);
        if merged_flag == Some(false) {
            return Err(CiOpsError::new(
                "merge_failed",
                "merge broker reported merged=false",
            ));
        }
        if let Some(h) = head_sha
            && h != match_head_commit
        {
            return Err(CiOpsError::new(
                "merge_head_mismatch",
                "merge broker returned head_sha different from match_head_commit",
            ));
        }
        let status = match (merged_flag, head_sha) {
            (Some(merged), Some(h)) => Some(MergeBrokerStatus {
                merged,
                head_sha: h.to_owned(),
                merge_commit: Some(merge_commit.clone()),
            }),
            _ => None,
        };
        Ok((merge_commit, status))
    }

    fn verify_merge_on_base(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
    ) -> CiResult<String> {
        self.verifier
            .verify_landing(artifact_head, merge_commit, base_branch)
    }

    fn verify_merge_on_base_with_broker(
        &self,
        artifact_head: &str,
        merge_commit: &str,
        base_branch: &str,
        broker: Option<&MergeBrokerStatus>,
        pre_merge_base_tip: Option<&str>,
    ) -> CiResult<String> {
        self.verifier.verify_landing_with_broker_and_pre_base(
            artifact_head,
            merge_commit,
            base_branch,
            broker,
            pre_merge_base_tip,
        )
    }
}

struct SubprocessOntologyPublisher {
    cli: Vec<String>,
    repo_root: PathBuf,
    state_dir: PathBuf,
    allow_non_official_origin: bool,
}

impl IntegratorOntologyClient for SubprocessOntologyPublisher {
    fn publish_post_merge(&mut self, merge_commit: &str) -> CiResult<Value> {
        let mut args: Vec<String> = self.cli[1..].to_vec();
        args.extend([
            "ontology".into(),
            "batch".into(),
            "tick".into(),
            "--state-dir".into(),
            self.state_dir.to_string_lossy().into_owned(),
            "--tip".into(),
            merge_commit.to_owned(),
            "--repo".into(),
            self.repo_root.to_string_lossy().into_owned(),
        ]);
        if self.allow_non_official_origin {
            args.push("--allow-non-official-origin".into());
        }
        let opts = ProcessOptions {
            cwd: None,
            env: None,
            clear_env: false,
            stdin: None,
            timeout: Duration::from_secs(180),
            cancel_grace: Duration::ZERO,
            max_output_bytes: 2 * 1024 * 1024,
        };
        let out = run_with_deadline(&self.cli[0], &args, &opts, None)?;
        if out.timed_out || out.cancelled || out.status != 0 {
            return Err(CiOpsError::new(
                "ontology_publish_failed",
                format!(
                    "tix ontology batch tick failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|_| CiOpsError::new("invalid_json", "invalid ontology batch tick JSON"))
    }
}

fn has_partial_integrator_checkpoints(
    cp: &tixology_agentd::detached_integrator::StepCheckpoints,
) -> bool {
    cp.merge_recorded
        || cp.closed_out
        || cp.disposition_applied
        || cp.disposition_operation_id.is_some()
        || cp.revocation_requested
        || cp.revocation_recorded
        || cp.cleaned_up
        || cp.cleanup_recorded
}

fn load_and_validate_integrator_grants(path: &Path) -> Result<GrantTupleList, (u8, String)> {
    let raw = fs::read_to_string(path).map_err(|_| (2, "cannot read grants file".to_owned()))?;
    let typed: Vec<tixology_agentd::review_fix::TreeGrant> =
        serde_json::from_str(&raw).map_err(|_| (2, "invalid grants JSON".to_owned()))?;
    tixology_agentd::detached_integrator::validate_detached_integrator_grants(&typed)
        .map_err(|e| (2, e.to_string()))?;
    let out = typed
        .into_iter()
        .map(|g| {
            let tree = match g.tree {
                tixology_agentd::review_fix::TreeKind::Task => "task",
                tixology_agentd::review_fix::TreeKind::Spec => "spec",
                tixology_agentd::review_fix::TreeKind::History => "history",
            }
            .to_owned();
            let actions = g
                .actions
                .into_iter()
                .map(|a| {
                    match a {
                        tixology_agentd::review_fix::GrantAction::Read => "read",
                        tixology_agentd::review_fix::GrantAction::Claim => "claim",
                        tixology_agentd::review_fix::GrantAction::Suggest => "suggest",
                        tixology_agentd::review_fix::GrantAction::Write => "write",
                        tixology_agentd::review_fix::GrantAction::Approve => "approve",
                        tixology_agentd::review_fix::GrantAction::SecretsManage => "secrets_manage",
                        tixology_agentd::review_fix::GrantAction::Append => "append",
                    }
                    .to_owned()
                })
                .collect();
            (tree, g.branch, actions)
        })
        .collect();
    Ok(out)
}

fn execute_integrator_cmd(cmd: &IntegratorCmd) -> Result<(), (u8, String)> {
    match cmd {
        IntegratorCmd::Resolve(boxed) => {
            let IntegratorResolveArgs {
                config,
                overlay,
                no_overlay,
                placement,
                max_slots,
                max_retries,
                base_branch,
                merge_strategy,
                publish_ontology_on_merge,
                revoke_builder_on_closeout,
            } = boxed.as_ref();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = DetachedIntegratorConfigOverrides {
                placement: placement.clone(),
                max_slots: *max_slots,
                max_retries: *max_retries,
                base_branch: base_branch.clone(),
                merge_strategy: merge_strategy.clone(),
                publish_ontology_on_merge: *publish_ontology_on_merge,
                revoke_builder_on_closeout: *revoke_builder_on_closeout,
            };
            let resolved =
                resolve_detached_integrator_config(&loaded.config, &overrides).map_err(map_err)?;
            let val = serde_json::to_value(&resolved)
                .map_err(|_| (1, "serialization failed".to_owned()))?;
            print_json(&val)
        }
        IntegratorCmd::Tick(boxed) => {
            let _signal_guard = SignalCancelGuard::install();
            let IntegratorTickArgs {
                config,
                overlay,
                no_overlay,
                state_dir,
                repo_root,
                work_item,
                from_queue,
                grants,
                integrator_pubkey,
                key_file,
                enrollment,
                cleanup_root,
                execute_revoke,
                merge_endpoint,
                allow_loopback_http,
                origin,
                project,
                tix_bin,
                ontology_state_dir,
                allow_non_official_origin,
                recover_abandoned,
            } = boxed.as_ref();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let resolved = resolve_detached_integrator_config(
                &loaded.config,
                &DetachedIntegratorConfigOverrides::default(),
            )
            .map_err(map_err)?;
            let grant_tuples = load_and_validate_integrator_grants(grants)?;

            // B4: Require --key-file and derive canonical BIP-340 pubkey matching
            // --integrator-pubkey and optional --enrollment BEFORE any broker or server call.
            let signer_secret = read_private_key_hex(key_file)?;
            let derived_int_hex = tixology_identity::public_key(&signer_secret).map_err(|_| {
                (
                    2,
                    "invalid_pubkey: failed to derive pubkey from --key-file".to_owned(),
                )
            })?;
            let derived_int_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                    &derived_int_hex,
                )
                .map_err(|_| {
                    (
                        2,
                        "invalid_pubkey: derived integrator pubkey is invalid".to_owned(),
                    )
                })?;
            let arg_int_bytes =
                tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                    integrator_pubkey,
                )
                .map_err(|_| {
                    (
                        2,
                        "invalid_pubkey: --integrator-pubkey is invalid".to_owned(),
                    )
                })?;
            if derived_int_bytes != arg_int_bytes {
                return Err((
                    2,
                    "signer_key_mismatch: --key-file public key does not match --integrator-pubkey"
                        .to_owned(),
                ));
            }
            let mut trusted_reviewer_pubkey: Option<String> = None;
            let mut trusted_release_agent_pubkey: Option<String> = None;
            if let Some(enroll_path) = enrollment {
                let raw = read_bounded_file(enroll_path, 64 * 1024, "enrollment JSON")?;
                let enr: tixology_agentd::detached_integrator::DetachedIntegratorEnrollment =
                    serde_json::from_slice(&raw)
                        .map_err(|_| (2, "invalid DetachedIntegratorEnrollment JSON".to_owned()))?;
                enr.validate().map_err(|e| (2, e.to_string()))?;
                let enr_int_bytes =
                    tixology_identity::evidence::checks::decode_canonical_bip340_pubkey(
                        &enr.integrator_npub,
                    )
                    .map_err(|_| {
                        (
                            2,
                            "enrollment_mismatch: invalid enrollment integrator_npub".to_owned(),
                        )
                    })?;
                if derived_int_bytes != enr_int_bytes {
                    return Err((
                        2,
                        "enrollment_mismatch: --key-file public key does not match enrollment integrator_npub"
                            .to_owned(),
                    ));
                }
                trusted_reviewer_pubkey = Some(enr.reviewer_npub);
                trusted_release_agent_pubkey = Some(enr.builder_npub);
            }

            let bin = match tix_bin {
                Some(p) => p.to_string_lossy().into_owned(),
                None => std::env::current_exe()
                    .map_err(|_| (2, "cannot resolve current tix binary path".to_owned()))?
                    .to_string_lossy()
                    .into_owned(),
            };
            let mut cli_prefix = vec![bin];
            if let Some(orig) = origin {
                cli_prefix.push("--origin".to_owned());
                cli_prefix.push(orig.clone());
            }
            if let Some(proj) = project {
                cli_prefix.push("--project".to_owned());
                cli_prefix.push(proj.clone());
            }

            // B4 / R5: When --origin and --project are provided without a --tix-bin override,
            // send NIP-98 signed HTTP requests directly with --key-file, max_redirects(0),
            // and bounded timeouts. Otherwise verify ambient subprocess signer matches --key-file!
            let mut server: Box<dyn IntegratorServerClient> =
                if let (Some(orig), Some(proj), None) =
                    (origin.as_deref(), project.as_deref(), tix_bin.as_ref())
                {
                    Box::new(
                        HttpIntegratorServerClient::new(orig, proj, signer_secret.clone())
                            .map_err(map_err)?,
                    )
                } else {
                    verify_subprocess_signer_matches(&cli_prefix, &derived_int_bytes)?;
                    Box::new(SubprocessIntegratorServerClient {
                        cli: cli_prefix.clone(),
                    })
                };

            let ledger = tixology_agentd::detached_integrator::IntegratorLedger::open(
                state_dir,
                resolved.max_retries,
            )
            .map_err(|e| (2, e.to_string()))?;

            // R6: Paginate across ALL detached-review queue pages with cycle protection.
            let poll_all_queue_pages =
                |srv: &mut dyn IntegratorServerClient| -> Result<Vec<Value>, (u8, String)> {
                    let mut all = Vec::new();
                    let mut cursor: Option<String> = None;
                    let mut seen = BTreeSet::new();
                    for _ in 0..100 {
                        let q = srv.poll_queue(cursor.as_deref()).map_err(map_err)?;
                        let reviews =
                            q.get("reviews").and_then(Value::as_array).ok_or_else(|| {
                                (2, "queue response missing reviews array".to_owned())
                            })?;
                        all.extend(reviews.iter().cloned());
                        let next = q
                            .get("next_cursor")
                            .or_else(|| q.get("next"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        match next {
                            Some(n) if seen.insert(n.clone()) => cursor = Some(n),
                            _ => break,
                        }
                    }
                    Ok(all)
                };

            // S5 / R6 / R7: Wire --from-queue across ALL pages; resume partial ledger checkpoints
            // even after the item leaves the `accepted` queue.
            let item: CloseoutWorkItem = if let Some(wi_path) = work_item {
                let item_raw = fs::read_to_string(wi_path)
                    .map_err(|_| (2, "cannot read integrator work item file".to_owned()))?;
                let parsed: CloseoutWorkItem = serde_json::from_str(&item_raw)
                    .map_err(|_| (2, "invalid integrator work item JSON".to_owned()))?;
                if *from_queue {
                    let attempt_key = tixology_agentd::detached_integrator::IntegratorAttemptKey {
                        task_id: parsed.task_id.clone(),
                        handoff_operation_id: parsed.handoff_operation_id.clone(),
                        artifact_head: parsed.artifact_head.clone(),
                        revision: parsed.revision,
                    };
                    let has_partial = ledger
                        .checkpoints_for(&attempt_key)
                        .map_err(|e| (2, e.to_string()))?
                        .is_some_and(|cp| has_partial_integrator_checkpoints(&cp));
                    if !has_partial {
                        let reviews = poll_all_queue_pages(server.as_mut())?;
                        let present = reviews.iter().any(|row| {
                            row["task_id"] == parsed.task_id
                                && row["handoff_operation_id"] == parsed.handoff_operation_id
                        });
                        if !present {
                            return print_json(&json!({
                                "outcome": "idle",
                                "reason": "work_item_not_in_queue",
                            }));
                        }
                    }
                    let _status = server
                        .inspect_task_status(&parsed.task_id)
                        .map_err(map_err)?;
                }
                parsed
            } else if *from_queue {
                let reviews = poll_all_queue_pages(server.as_mut())?;
                let next_row = reviews.iter().find(|row| {
                    let st = row["state"].as_str().unwrap_or("");
                    if st != "accepted" && st != "held" {
                        return false;
                    }
                    let owner = row["owner"].as_str().unwrap_or("");
                    let reviewer = row["reviewer"].as_str().unwrap_or("");
                    verify_three_party_separation(owner, reviewer, integrator_pubkey).is_ok()
                });
                let Some(row) = next_row else {
                    return print_json(&json!({ "outcome": "idle" }));
                };
                let tid = row["task_id"].as_str().unwrap_or("");
                let task_status = server.inspect_task_status(tid).map_err(map_err)?;
                return print_json(&json!({
                    "outcome": "queued",
                    "task_id": tid,
                    "handoff_operation_id": row["handoff_operation_id"],
                    "state": row["state"],
                    "revision": row["revision"],
                    "artifact_head": row["artifact_head"],
                    "task_status": task_status,
                    "detail": "pass --work-item with the reviewer-signed DSSE ReviewRecord envelope and PR metadata to execute integration",
                }));
            } else {
                return Err((
                    2,
                    "either --work-item or --from-queue is required for integrator tick".to_owned(),
                ));
            };

            // R15: Validate --cleanup-root BEFORE reserving or merging whenever
            // credential_dir or slot_worktree is present on the work item.
            if item.credential_dir.is_some() || item.slot_worktree.is_some() {
                validate_cleanup_root(cleanup_root.as_deref(), repo_root).map_err(map_err)?;
            }

            let endpoint_str = merge_endpoint
                .as_deref()
                .or(resolved.merge_endpoint.as_deref())
                .ok_or_else(|| {
                    (
                        2,
                        "merge_endpoint is required for integrator tick".to_owned(),
                    )
                })?;
            let parsed_ep = parse_broker_endpoint_url(endpoint_str, *allow_loopback_http)
                .map_err(map_err)?
                .ok_or_else(|| (2, "HTTP/HTTPS merge_endpoint is required".to_owned()))?;
            if *recover_abandoned {
                let _ = ledger
                    .recover_abandoned(now_unix_secs().max(0) as u64)
                    .map_err(|e| (2, e.to_string()))?;
            }
            let mut store = AgentdIntegratorStore { ledger };
            let mut merger = HttpIntegratorMergeClient::new(
                parsed_ep,
                signer_secret,
                LocalReadOnlyGitVerifier {
                    repo_path: repo_root.clone(),
                },
            );
            let ont_dir = ontology_state_dir
                .clone()
                .unwrap_or_else(|| state_dir.join("ontology"));
            let mut ontology = SubprocessOntologyPublisher {
                cli: cli_prefix.clone(),
                repo_root: repo_root.clone(),
                state_dir: ont_dir,
                allow_non_official_origin: *allow_non_official_origin,
            };
            let revoke_cli = cli_prefix.clone();
            let mut cleanup = LocalSlotCleanupClient {
                repo_root: repo_root.clone(),
                cleanup_root: cleanup_root.clone(),
                revoke_fn: Box::new(move |builder_pubkey: &str| {
                    let mut args: Vec<String> = revoke_cli[1..].to_vec();
                    args.extend([
                        "subagent".into(),
                        "revoke".into(),
                        builder_pubkey.to_owned(),
                    ]);
                    let opts = ProcessOptions {
                        cwd: None,
                        env: None,
                        clear_env: false,
                        stdin: None,
                        timeout: Duration::from_secs(60),
                        cancel_grace: Duration::ZERO,
                        max_output_bytes: 256 * 1024,
                    };
                    let out = run_with_deadline(&revoke_cli[0], &args, &opts, None)?;
                    if out.timed_out || out.cancelled || out.status != 0 {
                        return Err(CiOpsError::new(
                            "revoke_failed",
                            format!(
                                "tix subagent revoke failed: {}",
                                String::from_utf8_lossy(&out.stderr).trim()
                            ),
                        ));
                    }
                    Ok(json!({ "revoked": true, "builder_pubkey": builder_pubkey }))
                }),
            };
            let mut is_cancelled = || SignalCancelGuard::is_cancelled();
            let outcome = run_detached_integrator_tick(
                tixology_ci_ops::detached_integrator::IntegratorTickParams {
                    config: &resolved,
                    grants: &grant_tuples,
                    integrator_pubkey,
                    item: &item,
                    store: &mut store,
                    server: server.as_mut(),
                    merger: &mut merger,
                    ontology: &mut ontology,
                    cleanup: &mut cleanup,
                    now_secs: now_unix_secs().max(0) as u64,
                    execute_direct_revoke: *execute_revoke,
                    trusted_reviewer_pubkey: trusted_reviewer_pubkey.as_deref(),
                    trusted_release_agent_pubkey: trusted_release_agent_pubkey.as_deref(),
                    cancelled: Some(&mut is_cancelled),
                },
            )
            .map_err(map_err)?;
            let val = serde_json::to_value(&outcome)
                .map_err(|_| (1, "serialization failed".to_owned()))?;
            print_json(&val)
        }
        IntegratorCmd::VerifySeparation {
            builder_pubkey,
            reviewer_pubkey,
            integrator_pubkey,
        } => {
            verify_three_party_separation(builder_pubkey, reviewer_pubkey, integrator_pubkey)
                .map_err(map_err)?;
            print_json(&json!({ "ok": true, "three_party_disjoint": true }))
        }
        IntegratorCmd::VerifyGrants { grants } => {
            let tuples = load_and_validate_integrator_grants(grants)?;
            print_json(&json!({ "ok": true, "count": tuples.len() }))
        }
        IntegratorCmd::LedgerStatus {
            state_dir,
            config,
            overlay,
            no_overlay,
            max_retries,
        } => {
            let retries = match max_retries {
                Some(r) => *r,
                None => {
                    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                    let loaded = load_workspace_config(
                        &cwd,
                        config.as_deref(),
                        overlay.as_deref(),
                        !*no_overlay,
                        &CliOverrides::default(),
                    )
                    .map_err(|e| (2, e.to_string()))?;
                    loaded
                        .config
                        .listeners
                        .detached_integrator
                        .map_or(3, |di| di.max_retries)
                }
            };
            let ledger =
                tixology_agentd::detached_integrator::IntegratorLedger::open(state_dir, retries)
                    .map_err(|e| (2, e.to_string()))?;
            let summary = ledger.summary().map_err(|e| (2, e.to_string()))?;
            print_json(&json!({ "ok": true, "summary": summary }))
        }
    }
}

struct AgentdReleaseStore {
    ledger: tixology_agentd::release_agent::ReleaseLedger,
}

impl AgentdReleaseStore {
    fn map_key(
        key: &tixology_ci_ops::release_agent::ReleaseKey,
    ) -> tixology_agentd::release_agent::ReleaseAttemptKey {
        tixology_agentd::release_agent::ReleaseAttemptKey {
            tag: key.tag.clone(),
            commit: key.commit.clone(),
            release_ticket_id: key.release_ticket_id.clone(),
            revision: key.revision,
        }
    }

    fn to_agentd_state(
        s: &tixology_ci_ops::release_agent::ReleaseStepState,
    ) -> tixology_agentd::release_agent::ReleaseStepCheckpoints {
        tixology_agentd::release_agent::ReleaseStepCheckpoints {
            work_kind: s.work_kind.clone(),
            release_notes_pr_number: s.release_notes_pr_number,
            release_notes_branch: s.release_notes_branch.clone(),
            pr_review_request_id: s.pr_review_request_id.clone(),
            _legacy_pr_review_accepted: None,
            merge_commit: s.merge_commit.clone(),
            workflow_verified: s.workflow_verified,
            tag_sha: s.tag_sha.clone(),
            release_id: s.release_id,
            statement_sha256: s.statement_sha256.clone(),
            asset_digests: s.asset_digests.clone(),
            published: s.published,
            provenance_verified: s.provenance_verified,
            local_cli_installed: s.local_cli_installed,
            local_cli_tix_version: s.local_cli_tix_version.clone(),
            local_cli_tixology_version: s.local_cli_tixology_version.clone(),
            evidence_recorded: s.evidence_recorded,
            closed_out: s.closed_out,
        }
    }

    fn from_agentd_state(
        s: tixology_agentd::release_agent::ReleaseStepCheckpoints,
    ) -> tixology_ci_ops::release_agent::ReleaseStepState {
        tixology_ci_ops::release_agent::ReleaseStepState {
            work_kind: s.work_kind,
            release_notes_pr_number: s.release_notes_pr_number,
            release_notes_branch: s.release_notes_branch,
            pr_review_request_id: s.pr_review_request_id,
            merge_commit: s.merge_commit,
            workflow_verified: s.workflow_verified,
            tag_sha: s.tag_sha,
            release_id: s.release_id,
            statement_sha256: s.statement_sha256,
            asset_digests: s.asset_digests,
            published: s.published,
            provenance_verified: s.provenance_verified,
            local_cli_installed: s.local_cli_installed,
            local_cli_tix_version: s.local_cli_tix_version,
            local_cli_tixology_version: s.local_cli_tixology_version,
            evidence_recorded: s.evidence_recorded,
            closed_out: s.closed_out,
        }
    }
}

impl tixology_ci_ops::release_agent::ReleaseStateStore for AgentdReleaseStore {
    fn reserve(
        &mut self,
        key: &tixology_ci_ops::release_agent::ReleaseKey,
        now_secs: u64,
    ) -> CiResult<tixology_ci_ops::release_agent::ReleaseStoreReservation> {
        use tixology_agentd::release_agent::ReleaseReservation;
        use tixology_ci_ops::release_agent::ReleaseStoreReservation;
        match self
            .ledger
            .reserve(&Self::map_key(key), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))?
        {
            ReleaseReservation::Reserved {
                attempt,
                checkpoints,
            } => Ok(ReleaseStoreReservation::Reserved {
                attempt,
                checkpoints: Self::from_agentd_state(checkpoints),
            }),
            ReleaseReservation::AlreadyCompleted { attempt, outcome } => {
                Ok(ReleaseStoreReservation::AlreadyCompleted {
                    attempt,
                    summary: outcome.summary,
                })
            }
            ReleaseReservation::InFlight { attempt } => {
                Ok(ReleaseStoreReservation::InFlight { attempt })
            }
            ReleaseReservation::RetryCapExceeded {
                tag,
                attempts_used,
                max_retries,
            } => Ok(ReleaseStoreReservation::RetryCapExceeded {
                tag,
                attempts_used,
                max_retries,
            }),
        }
    }

    fn release_waiting_pr_review(
        &mut self,
        key: &tixology_ci_ops::release_agent::ReleaseKey,
        state: &tixology_ci_ops::release_agent::ReleaseStepState,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .release_waiting_pr_review(&Self::map_key(key), Self::to_agentd_state(state), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn release_waiting(
        &mut self,
        key: &tixology_ci_ops::release_agent::ReleaseKey,
        state: &tixology_ci_ops::release_agent::ReleaseStepState,
        reason_code: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .release_waiting(
                &Self::map_key(key),
                Self::to_agentd_state(state),
                reason_code,
                now_secs,
            )
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn update_checkpoints(
        &mut self,
        key: &tixology_ci_ops::release_agent::ReleaseKey,
        state: &tixology_ci_ops::release_agent::ReleaseStepState,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .update_checkpoints(&Self::map_key(key), Self::to_agentd_state(state), now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn complete(
        &mut self,
        key: &tixology_ci_ops::release_agent::ReleaseKey,
        tag_sha: Option<String>,
        release_id: Option<i64>,
        statement_sha256: Option<String>,
        summary: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .complete(
                &Self::map_key(key),
                tixology_agentd::release_agent::RecordedReleaseOutcome {
                    action: "published_and_verified".into(),
                    tag: key.tag.clone(),
                    tag_sha,
                    release_id,
                    statement_sha256,
                    summary: summary.to_owned(),
                },
                now_secs,
            )
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }

    fn record_failure(
        &mut self,
        key: &tixology_ci_ops::release_agent::ReleaseKey,
        failure_code: &str,
        now_secs: u64,
    ) -> CiResult<()> {
        self.ledger
            .record_failure(&Self::map_key(key), failure_code, now_secs)
            .map_err(|e| CiOpsError::new("ledger_error", e.to_string()))
    }
}

fn short_branch_name(branch: &str) -> &str {
    branch
        .strip_prefix("refs/remotes/origin/")
        .or_else(|| branch.strip_prefix("origin/"))
        .or_else(|| branch.strip_prefix("refs/heads/"))
        .unwrap_or(branch)
}

fn normalized_egress_set(origins: &[String]) -> BTreeSet<String> {
    origins
        .iter()
        .map(|o| o.trim_end_matches('/').to_ascii_lowercase())
        .collect()
}

fn validate_enrollment_matches_config(
    enr: &tixology_agentd::release_agent::ReleaseAgentEnrollment,
    resolved: &tixology_ci_ops::release_agent::ResolvedReleaseAgentConfig,
) -> Result<(), (u8, String)> {
    if enr.placement != resolved.placement {
        return Err((
            2,
            format!(
                "enrollment_config_mismatch: placement '{}' != config '{}'",
                enr.placement, resolved.placement
            ),
        ));
    }
    if enr.network_isolation_mode != resolved.network_isolation_mode {
        return Err((
            2,
            format!(
                "enrollment_config_mismatch: network_isolation_mode '{}' != config '{}'",
                enr.network_isolation_mode, resolved.network_isolation_mode
            ),
        ));
    }
    if enr.signer_ref != resolved.signer_ref {
        return Err((
            2,
            "enrollment_config_mismatch: signer_ref differs from config".to_owned(),
        ));
    }
    if enr.tag_key_ref != resolved.tag_key_ref {
        return Err((
            2,
            "enrollment_config_mismatch: tag_key_ref differs from config".to_owned(),
        ));
    }
    if enr.release_mode != resolved.release_mode {
        return Err((
            2,
            format!(
                "enrollment_config_mismatch: release_mode '{}' != config '{}'",
                enr.release_mode, resolved.release_mode
            ),
        ));
    }
    if !enr.repository.eq_ignore_ascii_case(&resolved.repository)
        || enr.repository_id != resolved.repository_id
    {
        return Err((
            2,
            "enrollment_config_mismatch: repository or repository_id differs from config"
                .to_owned(),
        ));
    }
    if normalized_egress_set(&enr.egress_allowlist)
        != normalized_egress_set(&resolved.egress_allowlist)
    {
        return Err((
            2,
            "enrollment_config_mismatch: egress_allowlist differs from config".to_owned(),
        ));
    }
    if enr.max_retries != resolved.max_retries {
        return Err((
            2,
            format!(
                "enrollment_config_mismatch: max_retries {} != config {}",
                enr.max_retries, resolved.max_retries
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleasePlacementAttestation {
    placement: String,
    network_isolation_mode: String,
    egress_allowlist: Vec<String>,
    host_or_guest_id: String,
    dedicated_host: bool,
    shared_worktree_or_pool: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_digest: Option<String>,
    issued_at_secs: u64,
    expires_at_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    devcontainer: Option<tixology_plugin_sandbox_devcontainer::config::DevcontainerResolvedConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    localvm: Option<LocalVmAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kubernetes_namespace: Option<String>,
}

#[derive(Debug, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalVmMountAttestation {
    source: String,
    target: String,
    sha256: String,
}

#[derive(Debug, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalVmAttestation {
    network_isolated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_segment: Option<String>,
    #[serde(default)]
    mounts: Vec<LocalVmMountAttestation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPlacementAttestation {
    payload: ReleasePlacementAttestation,
    provisioner_pubkey: String,
    signature_hex: String,
}

fn decode_xonly_pubkey_bytes(raw: &str) -> Result<[u8; 32], (u8, String)> {
    use nostr::FromBech32;
    let trimmed = raw.trim();
    if trimmed.starts_with("npub1") {
        let pk = nostr::PublicKey::from_bech32(trimmed)
            .map_err(|_| (2, "invalid_pubkey: malformed npub".to_owned()))?;
        return Ok(pk.to_bytes());
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed)
            .map_err(|_| (2, "invalid_pubkey: malformed hex pubkey".to_owned()))?;
        return bytes
            .try_into()
            .map_err(|_| (2, "invalid_pubkey: expected 32-byte key".to_owned()));
    }
    Err((2, "invalid_pubkey: expected npub or 64-char hex".to_owned()))
}

fn parse_sha256_digest_bytes(raw: &str) -> Result<[u8; 32], (u8, String)> {
    let hex_str = raw.strip_prefix("sha256:").ok_or_else(|| {
        (
            2,
            "placement_attestation_invalid: image_digest must start with 'sha256:'".to_owned(),
        )
    })?;
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            2,
            "placement_attestation_invalid: image_digest must be sha256:<64-hex>".to_owned(),
        ));
    }
    let bytes = hex::decode(hex_str).map_err(|_| {
        (
            2,
            "placement_attestation_invalid: invalid image_digest hex".to_owned(),
        )
    })?;
    bytes.try_into().map_err(|_| {
        (
            2,
            "placement_attestation_invalid: image_digest must be 32 bytes".to_owned(),
        )
    })
}

const MAX_PLACEMENT_ATTESTATION_TTL_SECS: u64 = 24 * 3600;

fn os_hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid writable storage of size buf.len().
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let len = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).trim().to_owned()
}

fn sha256_file_bytes(path: &Path) -> Result<[u8; 32], (u8, String)> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path).map_err(|e| {
        (
            2,
            format!(
                "localvm_image_unreadable: cannot open attested image {}: {e}",
                path.display()
            ),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            (
                2,
                format!(
                    "localvm_image_unreadable: cannot read attested image {}: {e}",
                    path.display()
                ),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn validate_placement_attestation(
    path: &Path,
    expected_provisioner_key: &str,
    enrollment: &tixology_agentd::release_agent::ReleaseAgentEnrollment,
    expected_host_id: Option<&str>,
    resolved: &tixology_ci_ops::release_agent::ResolvedReleaseAgentConfig,
    now_secs: u64,
) -> Result<(), (u8, String)> {
    use k256::schnorr::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
    use sha2::{Digest, Sha256};

    let raw = read_bounded_file(path, 64 * 1024, "placement attestation JSON")?;
    let signed: SignedPlacementAttestation = serde_json::from_slice(&raw)
        .map_err(|e| (2, format!("invalid signed placement attestation JSON: {e}")))?;

    let expected_prov_bytes = decode_xonly_pubkey_bytes(expected_provisioner_key)?;
    let claimed_prov_bytes = decode_xonly_pubkey_bytes(&signed.provisioner_pubkey)?;
    let release_bytes = decode_xonly_pubkey_bytes(&enrollment.release_agent_npub)?;
    if claimed_prov_bytes == release_bytes || expected_prov_bytes == release_bytes {
        return Err((
            2,
            "attestation_self_signed_forbidden: provisioner_pubkey must differ from release_agent_npub".to_owned(),
        ));
    }
    // V3-4: Reject any provisioner pubkey reused from another fleet role.
    for (role, peer_npub) in &enrollment.other_role_npubs {
        let peer_bytes = decode_xonly_pubkey_bytes(peer_npub)?;
        if claimed_prov_bytes == peer_bytes || expected_prov_bytes == peer_bytes {
            return Err((
                2,
                format!(
                    "attestation_peer_signer_forbidden: provisioner_pubkey must not reuse peer role '{role}'"
                ),
            ));
        }
    }
    if claimed_prov_bytes != expected_prov_bytes {
        return Err((
            2,
            "attestation_provisioner_mismatch: attestation signer does not match expected provisioner pubkey".to_owned(),
        ));
    }
    let sig_bytes = hex::decode(signed.signature_hex.trim()).map_err(|_| {
        (
            2,
            "attestation_signature_invalid: signature_hex is not valid hex".to_owned(),
        )
    })?;
    let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| {
        (
            2,
            "attestation_signature_invalid: expected 64-byte BIP-340 signature".to_owned(),
        )
    })?;
    let vk = VerifyingKey::from_bytes(&claimed_prov_bytes).map_err(|_| {
        (
            2,
            "attestation_provisioner_invalid: invalid BIP-340 verifying key".to_owned(),
        )
    })?;
    let payload_val = serde_json::to_value(&signed.payload).map_err(|_| {
        (
            2,
            "attestation_payload_invalid: serialization failed".to_owned(),
        )
    })?;
    let canonical_payload =
        tixology_ci_ops::process::python_compact_ascii_json(&payload_val).map_err(map_err)?;
    let mut hasher = Sha256::new();
    hasher.update(b"tixology-release-placement-attestation-v1\0");
    hasher.update(canonical_payload.as_bytes());
    let digest = hasher.finalize();
    vk.verify_prehash(&digest, &sig).map_err(|_| {
        (
            2,
            "attestation_signature_invalid: BIP-340 signature verification failed".to_owned(),
        )
    })?;

    let att = &signed.payload;
    if att.host_or_guest_id.trim().is_empty() {
        return Err((
            2,
            "placement_attestation_invalid: host_or_guest_id must not be empty".to_owned(),
        ));
    }
    if att.expires_at_secs <= att.issued_at_secs
        || att.issued_at_secs > now_secs
        || now_secs >= att.expires_at_secs
    {
        return Err((
            2,
            "placement_attestation_expired: attestation timestamp window is invalid or expired"
                .to_owned(),
        ));
    }
    if att.expires_at_secs - att.issued_at_secs > MAX_PLACEMENT_ATTESTATION_TTL_SECS {
        return Err((
            2,
            "placement_attestation_ttl_exceeded: attestation lifetime exceeds 24h maximum"
                .to_owned(),
        ));
    }
    if let Some(exp_host) = expected_host_id {
        if att.host_or_guest_id != exp_host {
            return Err((
                2,
                format!(
                    "host_id_mismatch: attested host_or_guest_id '{}' != expected '{exp_host}'",
                    att.host_or_guest_id
                ),
            ));
        }
    } else if resolved.network_isolation_mode == "dedicated-host" {
        let actual_host = os_hostname();
        if actual_host.is_empty() || att.host_or_guest_id != actual_host {
            return Err((
                2,
                format!(
                    "host_id_mismatch: attested host_or_guest_id '{}' != local hostname '{actual_host}'",
                    att.host_or_guest_id
                ),
            ));
        }
    }
    if att.placement != resolved.placement
        || att.network_isolation_mode != resolved.network_isolation_mode
    {
        return Err((
            2,
            "placement_attestation_mismatch: placement or network_isolation_mode differs from resolved config".to_owned(),
        ));
    }
    if normalized_egress_set(&att.egress_allowlist)
        != normalized_egress_set(&resolved.egress_allowlist)
    {
        return Err((
            2,
            "placement_attestation_mismatch: egress_allowlist differs from resolved config"
                .to_owned(),
        ));
    }
    if att.shared_worktree_or_pool {
        return Err((
            2,
            "shared_host_forbidden: release-agent must not execute in a shared builder/pool worktree".to_owned(),
        ));
    }
    match resolved.network_isolation_mode.as_str() {
        "dedicated-host" => {
            if !att.dedicated_host {
                return Err((
                    2,
                    "placement_attestation_invalid: dedicated-host isolation requires dedicated_host=true".to_owned(),
                ));
            }
        }
        "devcontainer-egress-fence" => {
            let dc = att.devcontainer.as_ref().ok_or_else(|| {
                (
                    2,
                    "placement_attestation_invalid: devcontainer profile attestation required"
                        .to_owned(),
                )
            })?;
            tixology_plugin_sandbox_devcontainer::config::validate_release_agent_devcontainer_profile(
                dc,
                &resolved.egress_allowlist,
            )
            .map_err(|e| (2, format!("devcontainer_isolation_invalid: {}", e.message)))?;
        }
        "localvm-isolated" => {
            let lvm = att.localvm.as_ref().ok_or_else(|| {
                (
                    2,
                    "placement_attestation_invalid: localvm isolation attestation required"
                        .to_owned(),
                )
            })?;
            let img_path = att.image_path.clone().ok_or_else(|| {
                (
                    2,
                    "placement_attestation_invalid: localvm attestation requires image_path"
                        .to_owned(),
                )
            })?;
            let img_digest_raw = att.image_digest.as_deref().ok_or_else(|| {
                (
                    2,
                    "placement_attestation_invalid: localvm attestation requires image_digest"
                        .to_owned(),
                )
            })?;
            let image_sha256 = parse_sha256_digest_bytes(img_digest_raw)?;
            // V3-4: Stream-hash actual image file on disk and assert exact SHA-256 match.
            let actual_image_sha = sha256_file_bytes(&img_path)?;
            if actual_image_sha != image_sha256 {
                return Err((
                    2,
                    "localvm_image_digest_mismatch: attested image file SHA-256 does not match image_digest".to_owned(),
                ));
            }
            let network = if lvm.network_isolated {
                match lvm.network_segment.as_deref() {
                    Some(seg) => tixology_agent_localvm::Network::Isolated {
                        segment: seg.to_owned(),
                    },
                    None => tixology_agent_localvm::Network::Disconnected,
                }
            } else {
                tixology_agent_localvm::Network::TrustedNat
            };
            let mut mounts = Vec::with_capacity(lvm.mounts.len());
            for m in &lvm.mounts {
                let bytes = hex::decode(m.sha256.strip_prefix("sha256:").unwrap_or(&m.sha256))
                    .map_err(|_| {
                        (
                            2,
                            "placement_attestation_invalid: invalid localvm mount sha256 hex"
                                .to_owned(),
                        )
                    })?;
                let sha256: [u8; 32] = bytes.try_into().map_err(|_| {
                    (
                        2,
                        "placement_attestation_invalid: localvm mount sha256 must be 32 bytes"
                            .to_owned(),
                    )
                })?;
                mounts.push(tixology_agent_localvm::Mount {
                    source: m.source.clone(),
                    target: m.target.clone(),
                    sha256,
                });
            }
            let params = tixology_plugin_sandbox_localvm::adapter::LocalVmWorkloadParams {
                host: att.host_or_guest_id.clone(),
                image: img_path,
                image_sha256,
                export_root: None,
                mounts,
                network,
                disk_mib: 4096,
                memory_mib: 2048,
                vcpus: 2,
                capabilities: BTreeSet::new(),
                cost: 1,
                max_cost: 10,
                max_concurrency: 1,
                provision_until_ms: 10_000,
                guest_expiry_ms: 20_000,
            };
            tixology_plugin_sandbox_localvm::adapter::validate_release_agent_localvm_isolation(
                &params,
                &resolved.egress_allowlist,
            )
            .map_err(|e| (2, format!("localvm_isolation_invalid: {}", e.message)))?;
        }
        "kubernetes-network-policy" => {
            let ns = att.kubernetes_namespace.as_deref().ok_or_else(|| {
                (
                    2,
                    "placement_attestation_invalid: kubernetes_namespace attestation required"
                        .to_owned(),
                )
            })?;
            let _policy = tixology_plugin_sandbox_kubernetes::adapter::build_release_agent_network_policy_spec(
                ns,
                &resolved.egress_allowlist,
            )
            .map_err(|e| (2, format!("kubernetes_isolation_invalid: {}", e.message)))?;
        }
        other => {
            return Err((
                2,
                format!("placement_attestation_invalid: unknown network_isolation_mode '{other}'"),
            ));
        }
    }
    Ok(())
}

fn verify_tracker_signer_identity(
    tix: &Path,
    origin: &str,
    profile: Option<&str>,
    expected_npub: &str,
) -> Result<(), (u8, String)> {
    let mut args = vec!["--origin".to_owned(), origin.to_owned()];
    if let Some(p) = profile {
        args.push("--profile".to_owned());
        args.push(p.to_owned());
    }
    args.push("whoami".to_owned());
    let res = run_with_deadline(
        &tix.to_string_lossy(),
        &args,
        &ProcessOptions {
            timeout: Duration::from_secs(15),
            ..Default::default()
        },
        None,
    )
    .map_err(map_err)?;
    if res.timed_out || res.status != 0 {
        return Err((
            2,
            "signer_key_mismatch: failed to query tracker signer identity via whoami".to_owned(),
        ));
    }
    let val: Value = serde_json::from_slice(&res.stdout).map_err(|_| {
        (
            2,
            "signer_key_mismatch: whoami output is not valid JSON".to_owned(),
        )
    })?;
    let actual_npub = val.get("npub").and_then(Value::as_str).ok_or_else(|| {
        (
            2,
            "signer_key_mismatch: whoami JSON missing npub".to_owned(),
        )
    })?;
    if !actual_npub.eq_ignore_ascii_case(expected_npub) {
        return Err((
            2,
            format!(
                "signer_key_mismatch: tracker signer npub '{actual_npub}' does not match enrollment release_agent_npub '{expected_npub}'"
            ),
        ));
    }
    Ok(())
}

fn grant_covers_ticket_write(grants: &[ReleaseGrantTuple], ticket_branch: &str) -> bool {
    grants.iter().any(|(tree, branch, actions)| {
        tree == "task"
            && ticket_branch.starts_with(branch.as_str())
            && actions.iter().any(|a| a == "write")
    })
}

fn verify_ticket_branch_matches_status(
    tix: &Path,
    origin: &str,
    profile: Option<&str>,
    ticket_id: &str,
    expected_branch: &str,
    grants: &[ReleaseGrantTuple],
) -> Result<(), (u8, String)> {
    if !tixology_ci_ops::release_agent::is_valid_release_ticket_id(ticket_id) {
        return Err((
            2,
            "invalid_ticket_id: release_ticket_id must match ^[A-Za-z0-9][A-Za-z0-9._:-]*$"
                .to_owned(),
        ));
    }
    if !tixology_identity::is_release_tracking_task_branch(expected_branch) {
        return Err((
            2,
            "forbidden_ticket_branch: ticket branch is outside canonical release-tracking roots"
                .to_owned(),
        ));
    }
    if !grant_covers_ticket_write(grants, expected_branch) {
        return Err((
            2,
            format!(
                "forbidden_ticket_branch: release-agent grants do not cover WRITE on '{expected_branch}'"
            ),
        ));
    }
    let mut args = vec!["--origin".to_owned(), origin.to_owned()];
    if let Some(p) = profile {
        args.push("--profile".to_owned());
        args.push(p.to_owned());
    }
    args.extend(["status".to_owned(), "--".to_owned(), ticket_id.to_owned()]);
    let res = run_with_deadline(
        &tix.to_string_lossy(),
        &args,
        &ProcessOptions {
            timeout: Duration::from_secs(15),
            ..Default::default()
        },
        None,
    )
    .map_err(map_err)?;
    if res.timed_out || res.status != 0 {
        return Err((
            2,
            format!("ticket_status_failed: unable to verify ticket path for '{ticket_id}'"),
        ));
    }
    let val: Value = serde_json::from_slice(&res.stdout).map_err(|_| {
        (
            2,
            "ticket_status_invalid: tix status output is not valid JSON".to_owned(),
        )
    })?;
    let actual_path = val
        .get("task")
        .and_then(|t| t.get("path"))
        .or_else(|| val.get("path"))
        .or_else(|| val.get("branch"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                2,
                "ticket_status_invalid: tix status JSON missing task path".to_owned(),
            )
        })?;
    let norm_actual = if actual_path.ends_with('/') {
        actual_path.to_owned()
    } else {
        format!("{actual_path}/")
    };
    let norm_expected = if expected_branch.ends_with('/') {
        expected_branch.to_owned()
    } else {
        format!("{expected_branch}/")
    };
    if norm_actual != norm_expected {
        return Err((
            2,
            format!(
                "ticket_branch_mismatch: ticket '{ticket_id}' actual path '{norm_actual}' != work item '{norm_expected}'"
            ),
        ));
    }
    Ok(())
}

fn verify_comment_receipt_stdout(stdout: &[u8]) -> CiResult<()> {
    let text = std::str::from_utf8(stdout).map_err(|_| {
        CiOpsError::new(
            "tracker_write_invalid",
            "tix comment stdout is not valid UTF-8",
        )
    })?;
    if text.trim().is_empty() {
        return Err(CiOpsError::new(
            "tracker_write_invalid",
            "tix comment returned empty stdout without a receipt",
        ));
    }
    let val: Value = serde_json::from_str(text).map_err(|_| {
        CiOpsError::new(
            "tracker_write_invalid",
            "tix comment stdout is not valid JSON",
        )
    })?;
    let has_seq = val
        .get("sequence")
        .and_then(Value::as_i64)
        .is_some_and(|n| n > 0);
    let has_id = ["id", "comment_id", "event_id"].iter().any(|k| {
        val.get(*k).is_some_and(|v| {
            v.as_i64().is_some_and(|n| n > 0) || v.as_str().is_some_and(|s| !s.trim().is_empty())
        })
    });
    if !has_seq && !has_id {
        return Err(CiOpsError::new(
            "tracker_write_invalid",
            "tix comment receipt JSON missing valid sequence or id",
        ));
    }
    Ok(())
}

struct LiveReleaseWatchClient {
    github: UreqReleaseGithubClient,
    base_branch: String,
}

impl tixology_ci_ops::release_agent::ReleaseWatchClient for LiveReleaseWatchClient {
    fn check_commit_on_base_branch(
        &mut self,
        commit: &str,
    ) -> CiResult<tixology_ci_ops::release_agent::ReleaseWorkflowStatus> {
        let base_short = short_branch_name(&self.base_branch).to_owned();
        let cmp = self
            .github
            .get_json(&format!("compare/{commit}...{base_short}"))?;
        let cmp_status = cmp.get("status").and_then(Value::as_str).unwrap_or("");
        if cmp_status != "identical" && cmp_status != "ahead" {
            return Ok(tixology_ci_ops::release_agent::ReleaseWorkflowStatus {
                passed: false,
                commit: commit.to_owned(),
                run_id: None,
                detail: format!(
                    "commit {commit} is not on base branch '{base_short}' (compare status='{cmp_status}')"
                ),
            });
        }
        Ok(tixology_ci_ops::release_agent::ReleaseWorkflowStatus {
            passed: true,
            commit: commit.to_owned(),
            run_id: None,
            detail: format!("commit {commit} is reachable on '{base_short}'"),
        })
    }

    fn check_release_workflow(
        &mut self,
        _tag: &str,
        commit: &str,
    ) -> CiResult<tixology_ci_ops::release_agent::ReleaseWorkflowStatus> {
        let base_short = short_branch_name(&self.base_branch).to_owned();
        // S1: Confirm commit is actually reachable on base_branch (equal or ancestor).
        let base_ok = self.check_commit_on_base_branch(commit)?;
        if !base_ok.passed {
            return Ok(base_ok);
        }

        let resp = self.github.get_json(&format!(
            "actions/workflows/release.yml/runs?head_sha={commit}&per_page=10"
        ))?;
        let runs = resp
            .get("workflow_runs")
            .and_then(Value::as_array)
            .ok_or_else(|| CiOpsError::new("workflow_lookup_failed", "missing workflow_runs"))?;
        for run in runs {
            let event = run.get("event").and_then(Value::as_str).unwrap_or("");
            let head_branch = run.get("head_branch").and_then(Value::as_str).unwrap_or("");
            let status = run.get("status").and_then(Value::as_str).unwrap_or("");
            let conclusion = run.get("conclusion").and_then(Value::as_str).unwrap_or("");
            let head_sha = run.get("head_sha").and_then(Value::as_str).unwrap_or("");
            if event == "push"
                && head_branch == base_short
                && head_sha == commit
                && status == "completed"
                && conclusion == "success"
            {
                return Ok(tixology_ci_ops::release_agent::ReleaseWorkflowStatus {
                    passed: true,
                    commit: commit.to_owned(),
                    run_id: run
                        .get("id")
                        .and_then(Value::as_i64)
                        .map(|id| id.to_string()),
                    detail: format!(
                        "release.yml push run on '{base_short}' completed with success"
                    ),
                });
            }
        }
        Ok(tixology_ci_ops::release_agent::ReleaseWorkflowStatus {
            passed: false,
            commit: commit.to_owned(),
            run_id: None,
            detail: format!(
                "no successful push release.yml run on '{base_short}' found for commit"
            ),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LivePrepareInputs {
    repo_dir: PathBuf,
    prepare_state_dir: PathBuf,
    pin: Value,
    #[serde(default)]
    pr_review_request_id: Option<String>,
}

struct LiveReleasePrHandoffClient {
    github: UreqPrepareGithubApi,
    inputs: LivePrepareInputs,
}

impl tixology_ci_ops::release_agent::ReleasePrHandoffClient for LiveReleasePrHandoffClient {
    fn prepare_and_request_pr_review(
        &mut self,
        item: &tixology_ci_ops::release_agent::ReleaseWorkItem,
    ) -> CiResult<tixology_ci_ops::release_agent::PreparedPrHandoff> {
        // NB3: Compute the release tag prepare_release will produce BEFORE any git push or GitHub write.
        let repo = self
            .inputs
            .pin
            .get("repository")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_prepare_pin", "pin missing repository"))?;
        let base = self
            .inputs
            .pin
            .get("base")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_prepare_pin", "pin missing base"))?;
        let releases = release_prepare::github_paginated(&mut self.github, "releases", 100, 50)?;
        let planned =
            release_prepare::compute_notes(repo, base, &releases, &self.inputs.repo_dir, true)?;
        let planned_tag = planned.get("tag").and_then(Value::as_str).unwrap_or("");
        if planned_tag != item.tag {
            return Err(CiOpsError::new(
                "prepare_tag_mismatch",
                format!(
                    "planned release tag '{planned_tag}' does not match work item tag '{}'",
                    item.tag
                ),
            ));
        }

        let out = release_prepare::prepare_release(
            &self.inputs.pin,
            &self.inputs.repo_dir,
            &mut self.github,
            &self.inputs.prepare_state_dir,
            now_unix_secs(),
        )?;
        let pr_number = out
            .get("pull_number")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                CiOpsError::new(
                    "pr_handoff_missing_pr",
                    "prepare_release did not return a pull_number for PR handoff",
                )
            })?;
        let branch = out
            .get("branch")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("release/{}", item.tag));
        // NB3: Never fabricate a Check::PrReview request receipt; pass None unless a real one was provided.
        let pr_review_request_id = self.inputs.pr_review_request_id.clone();
        Ok(tixology_ci_ops::release_agent::PreparedPrHandoff {
            pr_number,
            branch,
            pr_review_request_id,
        })
    }
}

struct LiveWorkflowVerifyBackend {
    github: UreqReleaseGithubClient,
    resolved: tixology_ci_ops::release_agent::ResolvedReleaseAgentConfig,
    expected_publisher_login: Option<String>,
    expected_publisher_id: Option<i64>,
    verifier_bin: PathBuf,
}

impl tixology_ci_ops::release_agent::ReleaseExecutionBackend for LiveWorkflowVerifyBackend {
    fn publish_and_verify(
        &mut self,
        _item: &tixology_ci_ops::release_agent::ReleaseWorkItem,
        _prior: &tixology_ci_ops::release_agent::ReleaseStepState,
    ) -> CiResult<tixology_ci_ops::release_agent::PublishedReleaseEvidence> {
        Err(CiOpsError::new(
            "publish_inputs_required",
            "PublishAndVerify requires --publish-inputs <JSON>",
        ))
    }

    fn verify_workflow_release(
        &mut self,
        item: &tixology_ci_ops::release_agent::ReleaseWorkItem,
        _prior: &tixology_ci_ops::release_agent::ReleaseStepState,
    ) -> CiResult<tixology_ci_ops::release_agent::PublishedReleaseEvidence> {
        let params = release_publish::VerifyWorkflowReleaseParams {
            repository: &self.resolved.repository,
            repository_id: self.resolved.repository_id,
            tag: &item.tag,
            commit: &item.commit,
            base_branch: &self.resolved.base_branch,
            expected_publisher_login: self.expected_publisher_login.as_deref(),
            expected_publisher_id: self.expected_publisher_id,
        };
        let mut verifier = release_publish::GhAttestationVerifier {
            gh_bin: self.verifier_bin.clone(),
        };
        let out =
            release_publish::verify_workflow_release(&params, &mut self.github, &mut verifier)?;
        let tag_sha = out
            .get("tag_sha")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_release_evidence", "missing verified tag_sha"))?
            .to_owned();
        let release_id = out
            .get("release_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("invalid_release_evidence", "missing release_id"))?;
        let digests_obj = out
            .get("digests")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                CiOpsError::new("invalid_release_evidence", "missing verified asset digests")
            })?;
        let mut asset_digests = BTreeMap::new();
        for (name, val) in digests_obj {
            let digest = val.as_str().ok_or_else(|| {
                CiOpsError::new("invalid_release_evidence", "asset digest must be string")
            })?;
            asset_digests.insert(name.clone(), digest.to_owned());
        }
        let attested_targets: Vec<String> = out
            .get("attested_targets")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let provenance_verified =
            out.get("provenance_verified").and_then(Value::as_bool) == Some(true);
        Ok(tixology_ci_ops::release_agent::PublishedReleaseEvidence {
            tag: item.tag.clone(),
            tag_sha,
            commit: item.commit.clone(),
            release_id,
            statement_sha256: None,
            asset_digests,
            attested_targets,
            provenance_verified,
            already_published: true,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LivePublishInputs {
    pull: i64,
    notes_path: PathBuf,
    assets_dir: PathBuf,
    statement_dir: PathBuf,
    pin_path: PathBuf,
    publish_state_dir: PathBuf,
    expected_publisher_id: i64,
    expected_publisher_login: String,
    tag_key_path: PathBuf,
    allowed_signers_path: PathBuf,
    tag_principal: String,
    tagger_name: String,
    tagger_email: String,
    #[serde(default)]
    tag_timestamp: Option<i64>,
    #[serde(default)]
    repo_dir: Option<PathBuf>,
    #[serde(default)]
    tix_archive_dir: Option<PathBuf>,
    #[serde(default)]
    interrupt_after: Option<String>,
}

struct LiveReleaseExecutionBackend {
    github: UreqReleaseGithubClient,
    resolved: tixology_ci_ops::release_agent::ResolvedReleaseAgentConfig,
    inputs: LivePublishInputs,
}

impl tixology_ci_ops::release_agent::ReleaseExecutionBackend for LiveReleaseExecutionBackend {
    fn publish_and_verify(
        &mut self,
        item: &tixology_ci_ops::release_agent::ReleaseWorkItem,
        _prior: &tixology_ci_ops::release_agent::ReleaseStepState,
    ) -> CiResult<tixology_ci_ops::release_agent::PublishedReleaseEvidence> {
        let pub_params = PublishParams {
            repository: &self.resolved.repository,
            repository_id: self.resolved.repository_id,
            tag: &item.tag,
            commit: &item.commit,
            pull: self.inputs.pull,
            notes_path: &self.inputs.notes_path,
            assets_dir: &self.inputs.assets_dir,
            statement_dir: &self.inputs.statement_dir,
            pin_path: &self.inputs.pin_path,
            state_dir: &self.inputs.publish_state_dir,
            expected_publisher_id: self.inputs.expected_publisher_id,
            expected_publisher_login: &self.inputs.expected_publisher_login,
            tag_key_path: &self.inputs.tag_key_path,
            allowed_signers_path: &self.inputs.allowed_signers_path,
            tag_principal: &self.inputs.tag_principal,
            tagger_name: &self.inputs.tagger_name,
            tagger_email: &self.inputs.tagger_email,
            tag_timestamp: self.inputs.tag_timestamp,
            mode: &self.resolved.release_mode,
            repo_dir: self.inputs.repo_dir.as_deref(),
            interrupt_after: self.inputs.interrupt_after.as_deref(),
        };
        let pub_out = release_publish::publish_release(&pub_params, &mut self.github)?;
        let verify_params = VerifyReleaseParams {
            repository: &self.resolved.repository,
            repository_id: self.resolved.repository_id,
            tag: &item.tag,
            commit: &item.commit,
            pin_path: &self.inputs.pin_path,
            allowed_signers_path: &self.inputs.allowed_signers_path,
            tag_principal: &self.inputs.tag_principal,
            expected_publisher_id: self.inputs.expected_publisher_id,
            expected_publisher_login: &self.inputs.expected_publisher_login,
            tix_archive_dir: self.inputs.tix_archive_dir.as_deref(),
            repo_dir: self.inputs.repo_dir.as_deref(),
        };
        let verify_out = release_publish::verify_release(&verify_params, &mut self.github)?;
        let tag_sha = verify_out
            .get("tag_sha")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_release_evidence", "missing verified tag_sha"))?
            .to_owned();
        let release_id = pub_out
            .get("release_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("invalid_release_evidence", "missing release_id"))?;
        let statement_sha256 = pub_out
            .get("statement_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_release_evidence", "missing statement_sha256"))?
            .to_owned();
        let digests_obj = verify_out
            .get("digests")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                CiOpsError::new("invalid_release_evidence", "missing verified asset digests")
            })?;
        let mut asset_digests = BTreeMap::new();
        for (name, val) in digests_obj {
            let digest = val.as_str().ok_or_else(|| {
                CiOpsError::new("invalid_release_evidence", "asset digest must be string")
            })?;
            asset_digests.insert(name.clone(), digest.to_owned());
        }
        // NS2: Derive attested_targets and provenance_verified strictly from verify_out.
        let attested_targets: Vec<String> = release_publish::TARGETS
            .iter()
            .filter(|t| asset_digests.contains_key(&format!("tix-{t}")))
            .map(|t| (*t).to_owned())
            .collect();
        let status_ok = verify_out.get("status").and_then(Value::as_str) == Some("verified");
        let archive_ok = if self.inputs.tix_archive_dir.is_some() {
            verify_out
                .get("cross_checked_private_archive")
                .and_then(Value::as_bool)
                == Some(true)
        } else {
            true
        };
        Ok(tixology_ci_ops::release_agent::PublishedReleaseEvidence {
            tag: item.tag.clone(),
            tag_sha,
            commit: item.commit.clone(),
            release_id,
            statement_sha256: Some(statement_sha256),
            asset_digests,
            attested_targets,
            provenance_verified: status_ok && archive_ok,
            already_published: false,
        })
    }
}

struct UnusedReleaseOp;

impl tixology_ci_ops::release_agent::ReleasePrHandoffClient for UnusedReleaseOp {
    fn prepare_and_request_pr_review(
        &mut self,
        _item: &tixology_ci_ops::release_agent::ReleaseWorkItem,
    ) -> CiResult<tixology_ci_ops::release_agent::PreparedPrHandoff> {
        Err(CiOpsError::new(
            "prepare_inputs_required",
            "PrepareReleaseNotesPr requires --prepare-inputs <JSON>",
        ))
    }
}

impl tixology_ci_ops::release_agent::ReleaseExecutionBackend for UnusedReleaseOp {
    fn publish_and_verify(
        &mut self,
        _item: &tixology_ci_ops::release_agent::ReleaseWorkItem,
        _prior: &tixology_ci_ops::release_agent::ReleaseStepState,
    ) -> CiResult<tixology_ci_ops::release_agent::PublishedReleaseEvidence> {
        Err(CiOpsError::new(
            "publish_inputs_required",
            "PublishAndVerify requires --publish-inputs <JSON>",
        ))
    }
}

struct SubprocessReleaseTrackingClient {
    tix: PathBuf,
    origin: String,
    profile: Option<String>,
}

impl tixology_ci_ops::release_agent::ReleaseTrackingClient for SubprocessReleaseTrackingClient {
    fn record_release_evidence(
        &mut self,
        ticket_id: &str,
        ticket_branch: &str,
        evidence: &Value,
    ) -> CiResult<()> {
        if !tixology_ci_ops::release_agent::is_valid_release_ticket_id(ticket_id) {
            return Err(CiOpsError::new(
                "invalid_ticket_id",
                "release_ticket_id must match ^[A-Za-z0-9][A-Za-z0-9._:-]*$",
            ));
        }
        if !tixology_identity::is_release_tracking_task_branch(ticket_branch) {
            return Err(CiOpsError::new(
                "forbidden_ticket_branch",
                "refusing to write release evidence outside canonical release-tracking branch",
            ));
        }
        let body = format!("AAF-04 verified release evidence: {evidence}");
        let mut args = vec!["--origin".to_owned(), self.origin.clone()];
        if let Some(p) = &self.profile {
            args.push("--profile".to_owned());
            args.push(p.clone());
        }
        args.extend([
            "comment".to_owned(),
            "--".to_owned(),
            ticket_id.to_owned(),
            body,
        ]);
        let res = run_with_deadline(
            &self.tix.to_string_lossy(),
            &args,
            &ProcessOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            None,
        )?;
        if res.timed_out || res.status != 0 {
            return Err(CiOpsError::new(
                "tracker_write_failed",
                "failed to record release evidence comment",
            ));
        }
        verify_comment_receipt_stdout(&res.stdout)
    }

    fn close_release_ticket(
        &mut self,
        ticket_id: &str,
        ticket_branch: &str,
        summary: &str,
    ) -> CiResult<()> {
        if !tixology_ci_ops::release_agent::is_valid_release_ticket_id(ticket_id) {
            return Err(CiOpsError::new(
                "invalid_ticket_id",
                "release_ticket_id must match ^[A-Za-z0-9][A-Za-z0-9._:-]*$",
            ));
        }
        if !tixology_identity::is_release_tracking_task_branch(ticket_branch) {
            return Err(CiOpsError::new(
                "forbidden_ticket_branch",
                "refusing to record release tracking closeout verification outside canonical release-tracking branch",
            ));
        }
        let mut args = vec!["--origin".to_owned(), self.origin.clone()];
        if let Some(p) = &self.profile {
            args.push("--profile".to_owned());
            args.push(p.clone());
        }
        args.extend([
            "comment".to_owned(),
            "--".to_owned(),
            ticket_id.to_owned(),
            format!("Verified release evidence and closeout recorded: {summary}"),
        ]);
        let res = run_with_deadline(
            &self.tix.to_string_lossy(),
            &args,
            &ProcessOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            None,
        )?;
        if res.timed_out || res.status != 0 {
            return Err(CiOpsError::new(
                "tracker_write_failed",
                "failed to record release tracking closeout verification comment",
            ));
        }
        verify_comment_receipt_stdout(&res.stdout)
    }
}

type ReleaseGrantTuple = (String, String, Vec<String>);

fn load_and_validate_release_agent_grants(
    path: &Path,
) -> Result<Vec<ReleaseGrantTuple>, (u8, String)> {
    let raw = read_bounded_file(path, 64 * 1024, "grants JSON")?;
    let val: Value =
        serde_json::from_slice(&raw).map_err(|_| (2, "invalid grants JSON".to_owned()))?;
    let arr = val
        .as_array()
        .ok_or_else(|| (2, "grants JSON must be an array".to_owned()))?;
    let mut tuples = Vec::with_capacity(arr.len());
    for entry in arr {
        let tree = entry
            .get("tree")
            .and_then(Value::as_str)
            .ok_or_else(|| (2, "grant missing tree".to_owned()))?;
        let branch = entry
            .get("branch")
            .and_then(Value::as_str)
            .ok_or_else(|| (2, "grant missing branch".to_owned()))?;
        let actions: Vec<String> = entry
            .get("actions")
            .and_then(Value::as_array)
            .ok_or_else(|| (2, "grant missing actions array".to_owned()))?
            .iter()
            .map(|a| {
                a.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| (2, "grant action must be string".to_owned()))
            })
            .collect::<Result<_, _>>()?;
        tuples.push((tree.to_owned(), branch.to_owned(), actions));
    }
    tixology_ci_ops::release_agent::validate_release_agent_grant_boundary(&tuples)
        .map_err(map_err)?;
    Ok(tuples)
}

fn execute_release_agent_cmd(cmd: &ReleaseAgentCmd) -> Result<(), (u8, String)> {
    match cmd {
        ReleaseAgentCmd::Resolve(boxed) => {
            let ReleaseAgentResolveArgs {
                config,
                overlay,
                no_overlay,
                placement,
                network_isolation_mode,
                release_mode,
                repository,
                repository_id,
                max_slots,
                max_retries,
                base_branch,
                verify_local_cli_install,
            } = boxed.as_ref();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = tixology_ci_ops::release_agent::ReleaseAgentConfigOverrides {
                placement: placement.clone(),
                network_isolation_mode: network_isolation_mode.clone(),
                release_mode: release_mode.clone(),
                repository: repository.clone(),
                repository_id: *repository_id,
                max_slots: *max_slots,
                max_retries: *max_retries,
                base_branch: base_branch.clone(),
                verify_local_cli_install: *verify_local_cli_install,
            };
            let resolved = tixology_ci_ops::release_agent::resolve_release_agent_config(
                &loaded.config,
                &overrides,
            )
            .map_err(map_err)?;
            let val = serde_json::to_value(&resolved)
                .map_err(|_| (1, "serialization failed".to_owned()))?;
            print_json(&val)
        }
        ReleaseAgentCmd::VerifyGrants { grants } => {
            let tuples = load_and_validate_release_agent_grants(grants)?;
            print_json(&json!({ "ok": true, "count": tuples.len() }))
        }
        ReleaseAgentCmd::VerifyEnrollment { enrollment } => {
            let raw = read_bounded_file(enrollment, 64 * 1024, "enrollment JSON")?;
            let enr: tixology_agentd::release_agent::ReleaseAgentEnrollment =
                serde_json::from_slice(&raw)
                    .map_err(|_| (2, "invalid ReleaseAgentEnrollment JSON".to_owned()))?;
            enr.validate().map_err(|e| (2, e.to_string()))?;
            print_json(&json!({ "ok": true, "id": enr.id, "release_mode": enr.release_mode }))
        }
        ReleaseAgentCmd::VerifyCliInstall {
            tag,
            install_dir,
            tix_bin,
            tixology_bin,
        } => {
            let default_dir = std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".local/bin"))
                .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
            let dir = install_dir.clone().unwrap_or(default_dir);
            let tix = tix_bin.clone().unwrap_or_else(|| dir.join("tix"));
            let tixology = tixology_bin.clone().unwrap_or_else(|| dir.join("tixology"));
            let ev =
                tixology_ci_ops::release_agent::verify_local_cli_installation(&tix, &tixology, tag)
                    .map_err(map_err)?;
            let val =
                serde_json::to_value(&ev).map_err(|_| (1, "serialization failed".to_owned()))?;
            print_json(&val)
        }
        ReleaseAgentCmd::LedgerStatus {
            state_dir,
            config,
            overlay,
            no_overlay,
            max_retries,
        } => {
            let retries = match max_retries {
                Some(r) => *r,
                None => {
                    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                    let loaded = load_workspace_config(
                        &cwd,
                        config.as_deref(),
                        overlay.as_deref(),
                        !*no_overlay,
                        &CliOverrides::default(),
                    )
                    .map_err(|e| (2, e.to_string()))?;
                    loaded
                        .config
                        .listeners
                        .release_agent
                        .map_or(3, |ra| ra.max_retries)
                }
            };
            let ledger = tixology_agentd::release_agent::ReleaseLedger::open(state_dir, retries)
                .map_err(|e| (2, e.to_string()))?;
            let summary = ledger.summary().map_err(|e| (2, e.to_string()))?;
            print_json(&json!({ "ok": true, "summary": summary }))
        }
        ReleaseAgentCmd::Tick(boxed) => {
            let ReleaseAgentTickArgs {
                config,
                overlay,
                no_overlay,
                state_dir,
                enrollment,
                grants,
                work_item,
                placement_attestation,
                provisioner_pubkey,
                expected_host_id,
                prepare_inputs,
                publish_inputs,
                expected_publisher_login,
                expected_publisher_id,
                attestation_verifier_bin,
                recover_abandoned,
                setup_script,
                install_dir,
                api_base,
                upload_base,
                token_file,
                tix_bin,
                origin,
                profile,
            } = boxed.as_ref();
            let now_secs = now_unix_secs().max(0) as u64;
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let resolved = tixology_ci_ops::release_agent::resolve_release_agent_config(
                &loaded.config,
                &tixology_ci_ops::release_agent::ReleaseAgentConfigOverrides::default(),
            )
            .map_err(map_err)?;
            let enr_raw = read_bounded_file(enrollment, 64 * 1024, "enrollment JSON")?;
            let enr: tixology_agentd::release_agent::ReleaseAgentEnrollment =
                serde_json::from_slice(&enr_raw)
                    .map_err(|_| (2, "invalid ReleaseAgentEnrollment JSON".to_owned()))?;
            enr.validate().map_err(|e| (2, e.to_string()))?;
            // B4: Require exact equality between enrollment and resolved config before reserve.
            validate_enrollment_matches_config(&enr, &resolved)?;
            // NB4: Require BIP-340 signed placement attestation from a distinct provisioner key before reserve.
            let att_path = placement_attestation.as_deref().ok_or_else(|| {
                (
                    2,
                    "placement_attestation_required: --placement-attestation <JSON> is required"
                        .to_owned(),
                )
            })?;
            let prov_key = match (&enr.provisioner_npub, provisioner_pubkey.as_deref()) {
                (Some(enr_prov), Some(cli_prov)) => {
                    let a = decode_xonly_pubkey_bytes(enr_prov)?;
                    let b = decode_xonly_pubkey_bytes(cli_prov)?;
                    if a != b {
                        return Err((
                            2,
                            "attestation_provisioner_mismatch: --provisioner-pubkey differs from enrollment provisioner_npub".to_owned(),
                        ));
                    }
                    enr_prov.as_str()
                }
                (Some(enr_prov), None) => enr_prov.as_str(),
                (None, Some(cli_prov)) => cli_prov,
                (None, None) => {
                    return Err((
                        2,
                        "provisioner_pubkey_required: --provisioner-pubkey <npub|hex> or enrollment provisioner_npub is required".to_owned(),
                    ));
                }
            };
            validate_placement_attestation(
                att_path,
                prov_key,
                &enr,
                expected_host_id.as_deref(),
                &resolved,
                now_secs,
            )?;
            let grant_tuples = load_and_validate_release_agent_grants(grants)?;
            let item_raw = read_bounded_file(work_item, 64 * 1024, "work item JSON")?;
            let item: tixology_ci_ops::release_agent::ReleaseWorkItem =
                serde_json::from_slice(&item_raw)
                    .map_err(|_| (2, "invalid ReleaseWorkItem JSON".to_owned()))?;

            // B1 / NB3: Require live backend inputs BEFORE store.reserve so omissions burn zero retries.
            let parsed_prepare_inputs = match item.kind {
                tixology_ci_ops::release_agent::ReleaseWorkKind::PrepareReleaseNotesPr => {
                    let path = prepare_inputs.as_deref().ok_or_else(|| {
                        (
                            2,
                            "prepare_inputs_required: --prepare-inputs <JSON> is required for PrepareReleaseNotesPr"
                                .to_owned(),
                        )
                    })?;
                    let raw = read_bounded_file(path, 128 * 1024, "prepare inputs JSON")?;
                    let parsed: LivePrepareInputs = serde_json::from_slice(&raw)
                        .map_err(|e| (2, format!("invalid --prepare-inputs JSON: {e}")))?;
                    if parsed.pin.get("create_pr").and_then(Value::as_bool) != Some(true) {
                        return Err((
                            2,
                            "prepare_create_pr_required: --prepare-inputs pin.create_pr must be true"
                                .to_owned(),
                        ));
                    }
                    Some(parsed)
                }
                tixology_ci_ops::release_agent::ReleaseWorkKind::VerifyWorkflowRelease
                | tixology_ci_ops::release_agent::ReleaseWorkKind::PublishAndVerify => None,
            };
            let parsed_publish_inputs = match item.kind {
                tixology_ci_ops::release_agent::ReleaseWorkKind::PublishAndVerify => {
                    let path = publish_inputs.as_deref().ok_or_else(|| {
                        (
                            2,
                            "publish_inputs_required: --publish-inputs <JSON> is required for PublishAndVerify"
                                .to_owned(),
                        )
                    })?;
                    let raw = read_bounded_file(path, 128 * 1024, "publish inputs JSON")?;
                    let parsed: LivePublishInputs = serde_json::from_slice(&raw)
                        .map_err(|e| (2, format!("invalid --publish-inputs JSON: {e}")))?;
                    Some(parsed)
                }
                tixology_ci_ops::release_agent::ReleaseWorkKind::PrepareReleaseNotesPr
                | tixology_ci_ops::release_agent::ReleaseWorkKind::VerifyWorkflowRelease => None,
            };

            let ab = api_base
                .as_deref()
                .unwrap_or("https://api.github.com")
                .to_owned();
            let ub = upload_base
                .as_deref()
                .unwrap_or("https://uploads.github.com")
                .to_owned();
            tixology_ci_ops::release_agent::enforce_egress_allowlist(
                &ab,
                &resolved.egress_allowlist,
            )
            .map_err(map_err)?;
            tixology_ci_ops::release_agent::enforce_egress_allowlist(
                &ub,
                &resolved.egress_allowlist,
            )
            .map_err(map_err)?;
            let ab_valid = validate_github_base_url(&ab)?;
            let ub_valid = validate_github_base_url(&ub)?;
            let token = token_file.as_deref().map(read_token_file).transpose()?;
            let orig = origin
                .clone()
                .unwrap_or_else(|| "https://tix.dev.epiphytic.org".to_owned());
            tixology_ci_ops::release_agent::enforce_egress_allowlist(
                &orig,
                &resolved.egress_allowlist,
            )
            .map_err(map_err)?;
            let tix = match tix_bin {
                Some(p) => p.clone(),
                None => std::env::current_exe()
                    .map_err(|_| (2, "cannot resolve current tix binary path".to_owned()))?,
            };
            // B4: Verify subprocess tracker signer pubkey matches enrollment before reserve.
            verify_tracker_signer_identity(
                &tix,
                &orig,
                profile.as_deref(),
                &enr.release_agent_npub,
            )?;
            // S11: Verify ticket_branch matches ticket's actual path and WRITE grants before reserve.
            verify_ticket_branch_matches_status(
                &tix,
                &orig,
                profile.as_deref(),
                &item.release_ticket_id,
                &item.release_ticket_branch,
                &grant_tuples,
            )?;

            let mut watch = LiveReleaseWatchClient {
                github: UreqReleaseGithubClient::new(
                    ab_valid.clone(),
                    ub_valid.clone(),
                    resolved.repository.clone(),
                    token.clone(),
                ),
                base_branch: resolved.base_branch.clone(),
            };
            let ledger = tixology_agentd::release_agent::ReleaseLedger::open(
                state_dir,
                resolved.max_retries,
            )
            .map_err(|e| (2, e.to_string()))?;
            // B2 / NN1: Automatically recover dead-PID in-flight entries before reserve;
            // explicit --recover-abandoned also reclaims stale/expired entries.
            let recovered_abandoned = if *recover_abandoned {
                ledger.recover_abandoned_with_options(
                    now_secs,
                    tixology_agentd::release_agent::DEFAULT_ABANDONED_TTL_SECS,
                    true,
                )
            } else {
                ledger.recover_abandoned(now_secs)
            }
            .map_err(|e| (2, format!("recover_abandoned_failed: {e}")))?;
            let mut store = AgentdReleaseStore { ledger };
            let mut installer = tixology_ci_ops::release_agent::SetupShLocalCliInstaller {
                setup_script: setup_script
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("setup.sh")),
                install_dir: install_dir.clone().unwrap_or_else(|| {
                    std::env::var_os("HOME")
                        .map(|h| PathBuf::from(h).join(".local/bin"))
                        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
                }),
            };
            let mut tracker = SubprocessReleaseTrackingClient {
                tix,
                origin: orig,
                profile: profile.clone(),
            };
            let mut unused_pr = UnusedReleaseOp;
            let mut unused_backend = UnusedReleaseOp;
            let mut live_pr = match parsed_prepare_inputs {
                Some(inputs) => {
                    let tok = token
                        .clone()
                        .ok_or_else(|| (2, "token_file_required: --token-file is required for PrepareReleaseNotesPr".to_owned()))?;
                    Some(LiveReleasePrHandoffClient {
                        github: UreqPrepareGithubApi::new(
                            ab_valid.clone(),
                            resolved.repository.clone(),
                            tok,
                        ),
                        inputs,
                    })
                }
                None => None,
            };
            let mut live_wf_backend = (item.kind
                == tixology_ci_ops::release_agent::ReleaseWorkKind::VerifyWorkflowRelease)
                .then(|| LiveWorkflowVerifyBackend {
                    github: UreqReleaseGithubClient::new(
                        ab_valid.clone(),
                        ub_valid.clone(),
                        resolved.repository.clone(),
                        token.clone(),
                    ),
                    resolved: resolved.clone(),
                    expected_publisher_login: Some(
                        expected_publisher_login
                            .clone()
                            .unwrap_or_else(|| "github-actions[bot]".to_owned()),
                    ),
                    expected_publisher_id: expected_publisher_id.or(Some(41_898_282)),
                    verifier_bin: attestation_verifier_bin
                        .clone()
                        .unwrap_or_else(|| PathBuf::from("gh")),
                });
            let mut live_backend =
                parsed_publish_inputs.map(|inputs| LiveReleaseExecutionBackend {
                    github: UreqReleaseGithubClient::new(
                        ab_valid,
                        ub_valid,
                        resolved.repository.clone(),
                        token,
                    ),
                    resolved: resolved.clone(),
                    inputs,
                });
            let pr_handoff: &mut dyn tixology_ci_ops::release_agent::ReleasePrHandoffClient =
                match live_pr.as_mut() {
                    Some(client) => client,
                    None => &mut unused_pr,
                };
            let backend: &mut dyn tixology_ci_ops::release_agent::ReleaseExecutionBackend =
                if let Some(client) = live_wf_backend.as_mut() {
                    client
                } else if let Some(client) = live_backend.as_mut() {
                    client
                } else {
                    &mut unused_backend
                };
            let peer_refs: Vec<(&str, &str)> = enr
                .other_role_npubs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let out = tixology_ci_ops::release_agent::run_release_agent_tick(
                &resolved,
                &item,
                &enr.release_agent_npub,
                &peer_refs,
                &grant_tuples,
                &mut watch,
                pr_handoff,
                backend,
                &mut installer,
                &mut tracker,
                &mut store,
                now_secs,
            )
            .map_err(map_err)?;
            let mut val =
                serde_json::to_value(&out).map_err(|_| (1, "serialization failed".to_owned()))?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("recovered_abandoned".to_owned(), json!(recovered_abandoned));
            }
            print_json(&val)
        }
    }
}

fn validate_github_base_url(raw: &str) -> Result<String, (u8, String)> {
    let parsed = Url::parse(raw).map_err(|_| (2, "invalid GitHub API base URL".to_owned()))?;
    let is_loopback = parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("127.0.0.1") | Some("::1") | Some("[::1]")
        );
    if (parsed.scheme() != "https" && !is_loopback) || parsed.host_str().is_none() {
        return Err((
            2,
            "GitHub API base URL must be https:// or loopback http://".to_owned(),
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err((
            2,
            "GitHub API base URL must not contain userinfo, query, or fragment".into(),
        ));
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

fn parse_next_link(header: &str) -> Option<String> {
    for part in header.split(',') {
        let segs: Vec<&str> = part.split(';').map(str::trim).collect();
        if segs.len() >= 2
            && segs[0].starts_with('<')
            && segs[0].ends_with('>')
            && segs[1..].contains(&"rel=\"next\"")
        {
            return Some(segs[0][1..segs[0].len() - 1].to_owned());
        }
    }
    None
}

fn validate_same_origin(next_url: &str, api_base: &str) -> CiResult<String> {
    let base = Url::parse(api_base)
        .map_err(|_| CiOpsError::new("refused", "invalid GitHub API base URL"))?;
    let next = Url::parse(next_url)
        .map_err(|_| CiOpsError::new("refused", "invalid pagination next URL"))?;
    if !next.username().is_empty() || next.password().is_some() {
        return Err(CiOpsError::new(
            "refused",
            "pagination next URL must not contain userinfo",
        ));
    }
    if next.scheme() != base.scheme()
        || next.host_str() != base.host_str()
        || next.port_or_known_default() != base.port_or_known_default()
    {
        return Err(CiOpsError::new(
            "refused",
            "pagination next URL origin mismatch",
        ));
    }
    let base_prefix = base.path().trim_end_matches('/');
    if !base_prefix.is_empty() {
        let np = next.path();
        let within_prefix = np == base_prefix
            || np
                .strip_prefix(base_prefix)
                .is_some_and(|rest| rest.starts_with('/'));
        if !within_prefix {
            return Err(CiOpsError::new(
                "refused",
                "pagination next URL escapes API base path prefix",
            ));
        }
    }
    let mut rebuilt = format!("{}{}", base.origin().ascii_serialization(), next.path());
    if let Some(q) = next.query() {
        rebuilt.push('?');
        rebuilt.push_str(q);
    }
    Ok(rebuilt)
}

fn validate_trusted_tix_and_origin(
    tix: &Path,
    origin: &str,
    allow_loopback: bool,
) -> Result<(), (u8, String)> {
    if !tix.is_absolute() {
        return Err((2, "--tix path must be absolute".to_owned()));
    }
    let parsed = Url::parse(origin).map_err(|_| (2, "invalid --origin URL".to_owned()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| (2, "--origin URL must include a host".to_owned()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err((2, "--origin URL must not contain userinfo".to_owned()));
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err((
            2,
            "--origin URL must contain only scheme, host, and optional port".to_owned(),
        ));
    }
    let is_loopback = parsed.scheme() == "http" && matches!(host, "127.0.0.1" | "::1" | "[::1]");
    let allowed = parsed.scheme() == "https" || (allow_loopback && is_loopback);
    if !allowed {
        let msg = if allow_loopback {
            "--origin must use https:// or loopback http://"
        } else {
            "--origin must use https://"
        };
        return Err((2, msg.to_owned()));
    }
    Ok(())
}

fn parse_required_string_list(val: &Value, field: &str) -> Result<Vec<String>, (u8, String)> {
    let arr = val
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| (2, format!("missing or invalid {field} array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| (2, format!("{field} entries must be strings")))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn check_tix_output_complete(out: &tixology_ci_ops::process::ProcessOutput) -> CiResult<()> {
    if out.status != 0 || out.timed_out {
        return Err(CiOpsError::new("refused", "tix ci subprocess failed"));
    }
    if out.truncated {
        return Err(CiOpsError::new(
            "refused",
            "tix ci subprocess output was truncated",
        ));
    }
    Ok(())
}

fn github_agent(follow_redirects: bool) -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false);
    if !follow_redirects {
        builder = builder.max_redirects(0);
    }
    ureq::Agent::new_with_config(builder.build())
}

fn github_transfer_agent(follow_redirects: bool) -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(None)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_send_request(Some(Duration::from_secs(30)))
        .timeout_send_body(Some(Duration::from_secs(300)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_recv_body(Some(Duration::from_secs(300)))
        .http_status_as_error(false);
    if !follow_redirects {
        builder = builder.max_redirects(0);
    }
    ureq::Agent::new_with_config(builder.build())
}

struct UreqGithubCheckApi {
    agent: ureq::Agent,
    api_base: String,
    repo: String,
    token: Zeroizing<String>,
}

impl UreqGithubCheckApi {
    fn new(api_base: String, repo: String, token: Zeroizing<String>) -> Self {
        Self {
            agent: github_agent(false),
            api_base,
            repo,
            token,
        }
    }
}

impl event::GithubApi for UreqGithubCheckApi {
    fn get(&mut self, path: &str) -> CiResult<Value> {
        let url = format!("{}/repos/{}/{path}", self.api_base, self.repo);
        let authorization = Zeroizing::new(format!("Bearer {}", self.token.as_str()));
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", authorization.as_str())
            .header("User-Agent", "tix-shadow")
            .header("Accept", "application/vnd.github+json")
            .call()
            .map_err(|_| CiOpsError::new("refused", "GitHub GET failed"))?;
        if resp.status().as_u16() != 200 {
            return Err(CiOpsError::new("refused", "GitHub GET non-200"));
        }
        let raw = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "GitHub GET body failed"))?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CiOpsError::new("refused", "GitHub response not UTF-8"))?;
        parse_unique_json(text)
            .map_err(|_| CiOpsError::new("refused", "invalid GitHub response JSON"))
    }
}

impl event::GithubCheckApi for UreqGithubCheckApi {
    fn post(&mut self, path: &str, body: &Value) -> CiResult<Value> {
        let url = format!("{}/repos/{}/{path}", self.api_base, self.repo);
        let payload = serde_json::to_vec(body)?;
        let authorization = Zeroizing::new(format!("Bearer {}", self.token.as_str()));
        let mut resp = self
            .agent
            .post(&url)
            .header("Authorization", authorization.as_str())
            .header("User-Agent", "tix-shadow")
            .header("Accept", "application/vnd.github+json")
            .header("Content-Type", "application/json")
            .send(&payload)
            .map_err(|_| CiOpsError::new("refused", "GitHub POST failed"))?;
        if resp.status().as_u16() != 201 {
            return Err(CiOpsError::new("refused", "GitHub POST non-201"));
        }
        let raw = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "GitHub POST body failed"))?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CiOpsError::new("refused", "GitHub POST response not UTF-8"))?;
        parse_unique_json(text)
            .map_err(|_| CiOpsError::new("refused", "invalid GitHub response JSON"))
    }
}

struct UreqPrepareGithubApi {
    agent: ureq::Agent,
    api_base: String,
    repo: String,
    token: Zeroizing<String>,
}

impl UreqPrepareGithubApi {
    fn new(api_base: String, repo: String, token: Zeroizing<String>) -> Self {
        Self {
            agent: github_agent(false),
            api_base,
            repo,
            token,
        }
    }
}

impl PrepareGithubApi for UreqPrepareGithubApi {
    fn call(
        &mut self,
        path: &str,
        body: Option<&Value>,
        method: &str,
        allow_404: bool,
        allow_422: bool,
    ) -> CiResult<Option<Value>> {
        release_prepare::validate_prepare_request(method, path, body)?;
        let url = if path.is_empty() {
            format!("{}/repos/{}", self.api_base, self.repo)
        } else {
            format!("{}/repos/{}/{path}", self.api_base, self.repo)
        };
        let mut resp = match method {
            "GET" => self
                .agent
                .get(&url)
                .header("Authorization", &format!("Bearer {}", *self.token))
                .header("User-Agent", "tix-release-prepare")
                .header("Accept", "application/vnd.github+json")
                .call()
                .map_err(|_| CiOpsError::new("refused", "prepare GET failed"))?,
            "POST" => {
                let bytes = body
                    .map(serde_json::to_vec)
                    .transpose()?
                    .unwrap_or_default();
                self.agent
                    .post(&url)
                    .header("Authorization", &format!("Bearer {}", *self.token))
                    .header("User-Agent", "tix-release-prepare")
                    .header("Accept", "application/vnd.github+json")
                    .header("Content-Type", "application/json")
                    .send(&bytes)
                    .map_err(|_| CiOpsError::new("refused", "prepare POST failed"))?
            }
            _ => return Err(CiOpsError::new("refused", "unsupported method")),
        };
        let status = resp.status().as_u16();
        if status == 404 && allow_404 {
            return Ok(None);
        }
        if status == 422 && allow_422 {
            return Ok(None);
        }
        let ok = if method == "GET" {
            status == 200
        } else {
            status == 200 || status == 201
        };
        if !ok {
            return Err(CiOpsError::new(
                "refused",
                format!("prepare {method} {path} returned HTTP {status}"),
            ));
        }
        let raw = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "prepare body read failed"))?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CiOpsError::new("refused", "prepare response not UTF-8"))?;
        Ok(Some(parse_unique_json(text)?))
    }
}

struct UreqReleaseGithubClient {
    agent: ureq::Agent,
    transfer_agent: ureq::Agent,
    api_base: String,
    upload_base: String,
    repo: String,
    token: Option<Zeroizing<String>>,
}

impl UreqReleaseGithubClient {
    fn new(
        api_base: String,
        upload_base: String,
        repo: String,
        token: Option<Zeroizing<String>>,
    ) -> Self {
        Self {
            agent: github_agent(false),
            transfer_agent: github_transfer_agent(false),
            api_base,
            upload_base,
            repo,
            token,
        }
    }

    fn request_full(&self, url: &str) -> CiResult<(u16, Option<String>, Vec<u8>)> {
        let mut req = self
            .agent
            .get(url)
            .header("User-Agent", "tix-release-publish")
            .header("Accept", "application/vnd.github+json");
        if let Some(tok) = &self.token {
            req = req.header("Authorization", &format!("Bearer {}", **tok));
        }
        let mut resp = req
            .call()
            .map_err(|_| CiOpsError::new("refused", "release GET failed"))?;
        let status = resp.status().as_u16();
        let link = resp
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let raw = resp
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "release GET body failed"))?;
        Ok((status, link, raw))
    }
}

impl ReleaseGithubClient for UreqReleaseGithubClient {
    fn get_repo(&mut self) -> CiResult<Value> {
        let url = format!("{}/repos/{}", self.api_base, self.repo);
        let (status, _, raw) = self.request_full(&url)?;
        if status != 200 {
            return Err(CiOpsError::new(
                "refused",
                format!("get_repo HTTP {status}"),
            ));
        }
        parse_unique_json(
            std::str::from_utf8(&raw).map_err(|_| CiOpsError::new("refused", "utf8"))?,
        )
    }

    fn get_json(&mut self, path: &str) -> CiResult<Value> {
        let url = format!("{}/repos/{}/{path}", self.api_base, self.repo);
        let (status, _, raw) = self.request_full(&url)?;
        if status != 200 {
            return Err(CiOpsError::new(
                "refused",
                format!("GET {path} HTTP {status}"),
            ));
        }
        parse_unique_json(
            std::str::from_utf8(&raw).map_err(|_| CiOpsError::new("refused", "utf8"))?,
        )
    }

    fn get_paginated(&mut self, path: &str) -> CiResult<Vec<Value>> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut next_url = Some(format!(
            "{}/repos/{}/{path}{sep}per_page=100",
            self.api_base, self.repo
        ));
        let mut items = Vec::new();
        let mut seen_pages = BTreeSet::new();
        let mut pages = 0usize;
        while let Some(url) = next_url.take() {
            let safe_url = validate_same_origin(&url, &self.api_base)?;
            if !seen_pages.insert(safe_url.clone()) {
                return Err(CiOpsError::new(
                    "refused",
                    "release pagination cycle detected",
                ));
            }
            pages += 1;
            if pages > 100 {
                return Err(CiOpsError::new(
                    "refused",
                    "release pagination limit exceeded",
                ));
            }
            let (status, link, raw) = self.request_full(&safe_url)?;
            if status != 200 {
                return Err(CiOpsError::new(
                    "refused",
                    format!("GET page HTTP {status}"),
                ));
            }
            let val = parse_unique_json(
                std::str::from_utf8(&raw).map_err(|_| CiOpsError::new("refused", "utf8"))?,
            )?;
            let batch = val
                .as_array()
                .ok_or_else(|| CiOpsError::new("refused", "expected paginated array"))?;
            items.extend(batch.iter().cloned());
            if let Some(l) = link
                && let Some(raw_next) = parse_next_link(&l)
            {
                next_url = Some(validate_same_origin(&raw_next, &self.api_base)?);
            }
        }
        Ok(items)
    }

    fn post_json(&mut self, path: &str, body: &Value) -> CiResult<Value> {
        if !matches!(path, "git/tags" | "git/refs" | "releases") {
            return Err(CiOpsError::new("refused", format!("POST {path} refused")));
        }
        let url = format!("{}/repos/{}/{path}", self.api_base, self.repo);
        let bytes = serde_json::to_vec(body)?;
        let mut req = self
            .agent
            .post(&url)
            .header("User-Agent", "tix-release-publish")
            .header("Accept", "application/vnd.github+json")
            .header("Content-Type", "application/json");
        if let Some(tok) = &self.token {
            req = req.header("Authorization", &format!("Bearer {}", **tok));
        }
        let mut resp = req
            .send(&bytes)
            .map_err(|_| CiOpsError::new("refused", "release POST failed"))?;
        let status = resp.status().as_u16();
        if status != 200 && status != 201 {
            return Err(CiOpsError::new(
                "refused",
                format!("POST {path} HTTP {status}"),
            ));
        }
        let raw = resp
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "POST body failed"))?;
        parse_unique_json(
            std::str::from_utf8(&raw).map_err(|_| CiOpsError::new("refused", "utf8"))?,
        )
    }

    fn patch_release(&mut self, release_id: i64, body: &Value) -> CiResult<Value> {
        let url = format!(
            "{}/repos/{}/releases/{release_id}",
            self.api_base, self.repo
        );
        let bytes = serde_json::to_vec(body)?;
        let mut req = self
            .agent
            .patch(&url)
            .header("User-Agent", "tix-release-publish")
            .header("Accept", "application/vnd.github+json")
            .header("Content-Type", "application/json");
        if let Some(tok) = &self.token {
            req = req.header("Authorization", &format!("Bearer {}", **tok));
        }
        let mut resp = req
            .send(&bytes)
            .map_err(|_| CiOpsError::new("refused", "release PATCH failed"))?;
        if resp.status().as_u16() != 200 {
            return Err(CiOpsError::new("refused", "release PATCH non-200"));
        }
        let raw = resp
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "PATCH body failed"))?;
        parse_unique_json(
            std::str::from_utf8(&raw).map_err(|_| CiOpsError::new("refused", "utf8"))?,
        )
    }

    fn upload_asset(&mut self, release_id: i64, name: &str, file_path: &Path) -> CiResult<Value> {
        let encoded_name: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("name", name)
            .finish();
        let url = format!(
            "{}/repos/{}/releases/{release_id}/assets?{encoded_name}",
            self.upload_base, self.repo
        );
        let bytes = read_bounded_file(
            file_path,
            release_publish::MAX_ASSET_BYTES as usize,
            "asset",
        )
        .map_err(|(_, m)| CiOpsError::new("refused", m))?;
        let mut req = self
            .transfer_agent
            .post(&url)
            .header("User-Agent", "tix-release-publish")
            .header("Accept", "application/vnd.github+json")
            .header("Content-Type", "application/octet-stream");
        if let Some(tok) = &self.token {
            req = req.header("Authorization", &format!("Bearer {}", **tok));
        }
        let mut resp = req
            .send(&bytes)
            .map_err(|_| CiOpsError::new("refused", "asset upload failed"))?;
        let status = resp.status().as_u16();
        if status != 200 && status != 201 {
            return Err(CiOpsError::new("refused", format!("upload HTTP {status}")));
        }
        let raw = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "upload response read failed"))?;
        parse_unique_json(
            std::str::from_utf8(&raw).map_err(|_| CiOpsError::new("refused", "utf8"))?,
        )
    }

    fn download_asset(&mut self, asset_id: i64, dest: &Path) -> CiResult<()> {
        let url = format!(
            "{}/repos/{}/releases/assets/{asset_id}",
            self.api_base, self.repo
        );
        let mut req = self
            .transfer_agent
            .get(&url)
            .header("User-Agent", "tix-release-publish")
            .header("Accept", "application/octet-stream");
        if let Some(tok) = &self.token {
            req = req.header("Authorization", &format!("Bearer {}", **tok));
        }
        let mut resp = req
            .call()
            .map_err(|_| CiOpsError::new("refused", "asset download failed"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| CiOpsError::new("refused", "redirect missing location"))?;
            validate_github_base_url(loc).map_err(|(_, m)| CiOpsError::new("refused", m))?;
            // Single-hop redirect strictly stripping Authorization header.
            let mut r2 = self
                .transfer_agent
                .get(loc)
                .header("User-Agent", "tix-release-publish")
                .header("Accept", "application/octet-stream")
                .call()
                .map_err(|_| CiOpsError::new("refused", "redirected download failed"))?;
            if r2.status().as_u16() != 200 {
                return Err(CiOpsError::new("refused", "redirected download non-200"));
            }
            let bytes = r2
                .body_mut()
                .with_config()
                .limit(release_publish::MAX_ASSET_BYTES)
                .read_to_vec()
                .map_err(|_| CiOpsError::new("refused", "redirected body read failed"))?;
            fs::write(dest, bytes)?;
            return Ok(());
        }
        if status != 200 {
            return Err(CiOpsError::new(
                "refused",
                format!("asset download HTTP {status}"),
            ));
        }
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(release_publish::MAX_ASSET_BYTES)
            .read_to_vec()
            .map_err(|_| CiOpsError::new("refused", "asset body read failed"))?;
        fs::write(dest, bytes)?;
        Ok(())
    }
}

struct SubprocessTixShadowRunner {
    tix: PathBuf,
    origin: String,
    profile: Option<String>,
}

impl SubprocessTixShadowRunner {
    fn base_args(&self, project: &str, args: &[String]) -> Vec<String> {
        let mut full = vec!["--origin".into(), self.origin.clone()];
        if let Some(p) = &self.profile {
            full.push("--profile".into());
            full.push(p.clone());
        }
        full.push("--project".into());
        full.push(project.to_owned());
        full.push("ci".into());
        full.extend(args.iter().cloned());
        full
    }

    fn filtered_env() -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for k in ["HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME"] {
            if let Ok(v) = std::env::var(k) {
                env.insert(k.to_owned(), v);
            }
        }
        env.insert("PATH".into(), "/usr/bin:/bin".to_owned());
        env
    }
}

impl event::TixShadowRunner for SubprocessTixShadowRunner {
    fn run_ci_json(&mut self, project: &str, args: &[String], cwd: &Path) -> CiResult<Value> {
        let full = self.base_args(project, args);
        let env = Self::filtered_env();
        let out = run_with_deadline(
            self.tix.to_string_lossy().as_ref(),
            &full,
            &ProcessOptions {
                cwd: Some(cwd),
                env: Some(&env),
                clear_env: true,
                timeout: Duration::from_secs(120),
                ..Default::default()
            },
            None,
        )?;
        check_tix_output_complete(&out)?;
        let text = std::str::from_utf8(&out.stdout)
            .map_err(|_| CiOpsError::new("refused", "tix ci output not UTF-8"))?;
        parse_unique_json(text)
    }

    fn run_ci_logs_raw(&mut self, project: &str, args: &[String], cwd: &Path) -> CiResult<Vec<u8>> {
        let full = self.base_args(project, args);
        let env = Self::filtered_env();
        let out = run_with_deadline(
            self.tix.to_string_lossy().as_ref(),
            &full,
            &ProcessOptions {
                cwd: Some(cwd),
                env: Some(&env),
                clear_env: true,
                timeout: Duration::from_secs(120),
                ..Default::default()
            },
            None,
        )?;
        check_tix_output_complete(&out)?;
        if String::from_utf8_lossy(&out.stderr).contains("archive is incomplete") {
            return Err(CiOpsError::new("refused", "archive is incomplete"));
        }
        Ok(out.stdout)
    }
}

struct SubprocessTixCiClient {
    runner: SubprocessTixShadowRunner,
    project: String,
    cwd: PathBuf,
}

impl event::TixCiClient for SubprocessTixCiClient {
    fn request_ci(&mut self, args: &[String]) -> CiResult<Value> {
        use event::TixShadowRunner;
        self.runner.run_ci_json(&self.project, args, &self.cwd)
    }
}

// The pinned jsonwebtoken build has no PEM feature. Decode the PEM and pass
// the PKCS#1 DER to its AWS-LC signer. PKCS#8 wraps the same DER in an octet string.
fn take_der_value<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let [actual_tag, length, rest @ ..] = *input else {
        return None;
    };
    if *actual_tag != tag {
        return None;
    }
    let (length, content) = if *length < 128 {
        (usize::from(*length), rest)
    } else {
        // The key file is bounded at 64 KiB.
        let width = usize::from(*length & 127);
        if !(1..=2).contains(&width) {
            return None;
        }
        let (bytes, content) = rest.split_at_checked(width)?;
        let length = bytes
            .iter()
            .fold(0usize, |length, byte| length * 256 + usize::from(*byte));
        if length < 128 || bytes[0] == 0 {
            return None;
        }
        (length, content)
    };
    let (value, trailing) = content.split_at_checked(length)?;
    *input = trailing;
    Some(value)
}

fn rsa_pkcs8_contents(mut der: &[u8]) -> Option<&[u8]> {
    const RSA_ENCRYPTION: &[u8] = &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0];
    let mut sequence = take_der_value(&mut der, 0x30)?;
    if !der.is_empty()
        || take_der_value(&mut sequence, 0x02)? != [0]
        || take_der_value(&mut sequence, 0x30)? != RSA_ENCRYPTION
    {
        return None;
    }
    let key = take_der_value(&mut sequence, 0x04)?;
    sequence.is_empty().then_some(key)
}

fn mint_github_app_jwt(
    app_id: u64,
    private_key_path: &Path,
    now_secs: i64,
) -> Result<Zeroizing<String>, (u8, String)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};

    if app_id == 0 {
        return Err((2, "--app-id must be positive".into()));
    }
    let bad_key = || (2, "invalid GitHub App RSA private key".to_owned());
    let pem = Zeroizing::new(
        open_private_read(private_key_path, 65_536)
            .map_err(|_| (2, "cannot read GitHub App private key securely".into()))?,
    );
    let text = std::str::from_utf8(&pem).map_err(|_| bad_key())?.trim();
    let (pkcs8, body) = if let Some(body) = text
        .strip_prefix("-----BEGIN PRIVATE KEY-----")
        .and_then(|body| body.strip_suffix("-----END PRIVATE KEY-----"))
    {
        (true, body)
    } else {
        (
            false,
            text.strip_prefix("-----BEGIN RSA PRIVATE KEY-----")
                .and_then(|body| body.strip_suffix("-----END RSA PRIVATE KEY-----"))
                .ok_or_else(bad_key)?,
        )
    };
    let mut encoded = Zeroizing::new(Vec::with_capacity(body.len()));
    encoded.extend(body.bytes().filter(|byte| !byte.is_ascii_whitespace()));
    let mut der = Zeroizing::new(vec![0; encoded.len()]);
    let key_len = STANDARD
        .decode_slice(&*encoded, &mut der)
        .map_err(|_| bad_key())?;
    let der = &der[..key_len];
    let key = if pkcs8 {
        rsa_pkcs8_contents(der).ok_or_else(bad_key)?
    } else {
        der
    };

    let time_error = || (2, "invalid GitHub App JWT time".to_owned());
    let claims = json!({
        "iss": app_id.to_string(),
        "iat": now_secs.checked_sub(60).ok_or_else(time_error)?,
        "exp": now_secs.checked_add(540).ok_or_else(time_error)?,
    });
    encode(
        &Header::new(Algorithm::RS256),
        &claims,
        &EncodingKey::from_rsa_der(key),
    )
    .map(Zeroizing::new)
    .map_err(|_| (2, "failed to sign GitHub App JWT".into()))
}

fn exchange_github_installation_token(
    api_base: &str,
    installation_id: u64,
    jwt: &Zeroizing<String>,
    agent: &ureq::Agent,
) -> Result<Zeroizing<String>, (u8, String)> {
    if installation_id == 0 {
        return Err((2, "--installation-id must be positive".into()));
    }
    let status_error = |status: u16| {
        (
            1,
            format!("GitHub installation token exchange HTTP {status}"),
        )
    };
    let url = format!("{api_base}/app/installations/{installation_id}/access_tokens");
    let authorization = Zeroizing::new(format!("Bearer {}", jwt.as_str()));
    let mut response = agent
        .post(&url)
        .header("Authorization", authorization.as_str())
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "tix-shadow")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send_empty()
        .map_err(|error| match error {
            ureq::Error::StatusCode(status) => status_error(status),
            _ => (1, "GitHub installation token exchange failed".into()),
        })?;
    let status = response.status().as_u16();
    if status != 201 {
        return Err(status_error(status));
    }

    #[derive(Deserialize)]
    struct TokenResponse<'a> {
        token: &'a str,
    }
    const LIMIT: usize = 1024 * 1024;
    let mut body = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    let invalid_response = || (1, "invalid GitHub installation token response".to_owned());
    response
        .body_mut()
        .as_reader()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| invalid_response())?;
    if body.len() > LIMIT {
        return Err(invalid_response());
    }
    let response: TokenResponse<'_> =
        serde_json::from_slice(&body).map_err(|_| invalid_response())?;
    if response.token.is_empty() || !response.token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(invalid_response());
    }
    Ok(Zeroizing::new(response.token.to_owned()))
}

fn resolve_github_app_token(
    app_id: Option<u64>,
    installation_id: Option<u64>,
    private_key_path: Option<&Path>,
    api_base: &str,
) -> Result<Option<Zeroizing<String>>, (u8, String)> {
    match (app_id, installation_id, private_key_path) {
        (None, None, None) => Ok(None),
        (Some(app_id), Some(installation_id), Some(path)) => {
            if installation_id == 0 {
                return Err((2, "--installation-id must be positive".into()));
            }
            let jwt = mint_github_app_jwt(app_id, path, now_unix_secs())?;
            exchange_github_installation_token(
                api_base,
                installation_id,
                &jwt,
                &github_agent(false),
            )
            .map(Some)
        }
        _ => Err((2, INCOMPLETE_GITHUB_APP_AUTH.into())),
    }
}

fn read_token_file(path: &Path) -> Result<Zeroizing<String>, (u8, String)> {
    let raw = Zeroizing::new(open_private_read(path, 4096).map_err(map_err)?);
    let s = std::str::from_utf8(&raw)
        .map_err(|_| (2, "token file must be ASCII/UTF-8".to_owned()))?
        .trim();
    if s.is_empty() || !s.is_ascii() {
        return Err((2, "token file is empty or non-ASCII".to_owned()));
    }
    Ok(Zeroizing::new(s.to_owned()))
}

fn execute_shadow_cmd(cmd: &ShadowCmd) -> Result<(), (u8, String)> {
    match cmd {
        ShadowCmd::EvaluateGate {
            input,
            min_pass_rate,
        } => {
            let val = read_json(input)?;
            let checks = val
                .as_array()
                .ok_or_else(|| (2, "shadow input must be a JSON array".to_owned()))?;
            print_json(&event::evaluate_shadow_gate(checks, *min_pass_rate))
        }
        ShadowCmd::ValidateIdentities { input } => {
            let val = read_json(input)?;
            let req = val["required_checks"]
                .as_array()
                .ok_or_else(|| (2, "missing required_checks array".to_owned()))?;
            let existing = parse_required_string_list(&val, "existing_check_names")?;
            let protected = parse_required_string_list(&val, "protected_contexts")?;
            event::validate_identities(req, &existing, &protected).map_err(map_err)?;
            print_json(&json!({ "ok": true }))
        }
        ShadowCmd::ValidateGatePin { pin } => {
            let val = read_json(pin)?;
            event::validate_gate_pin(&val).map_err(map_err)?;
            print_json(
                &json!({ "ok": true, "identity": event::gate_identity(&val).map_err(map_err)? }),
            )
        }
        ShadowCmd::EvaluatePools { input } => {
            let val = read_json(input)?;
            let pin = &val["pin"];
            let pools = val["pools"]
                .as_object()
                .ok_or_else(|| (2, "missing pools object".to_owned()))?;
            let res = event::evaluate_pools(pin, &mut |pid| {
                pools
                    .get(pid)
                    .cloned()
                    .ok_or_else(|| CiOpsError::new("refused", format!("missing pool {pid}")))
            })
            .map_err(map_err)?;
            print_json(&res)
        }
        ShadowCmd::VerifyPool {
            pool,
            trust_dir,
            tix,
            origin,
            profile,
        } => {
            validate_trusted_tix_and_origin(tix, origin, false)?;
            let pool_v = read_json(pool)?;
            let mut runner = SubprocessTixShadowRunner {
                tix: tix.clone(),
                origin: origin.clone(),
                profile: profile.clone(),
            };
            let out = event::verify_pool(&pool_v, trust_dir, &mut runner, now_unix_ms())
                .map_err(map_err)?;
            print_json(&out)
        }
        ShadowCmd::VerifyAttempt {
            pin,
            trust,
            tix,
            origin,
            profile,
        } => {
            validate_trusted_tix_and_origin(tix, origin, false)?;
            let pin_v = read_json(pin)?;
            let mut runner = SubprocessTixShadowRunner {
                tix: tix.clone(),
                origin: origin.clone(),
                profile: profile.clone(),
            };
            let outcome = event::verify_attempt(&pin_v, trust, &mut runner, now_unix_ms())
                .map_err(map_err)?;
            print_json(&json!({ "outcome": outcome }))
        }
        ShadowCmd::PublishGate {
            state,
            tix,
            origin,
            profile,
            publish,
            app,
            api_base,
        } => {
            if publish.is_some() && app.requested() {
                return Err((
                    2,
                    "--publish conflicts with GitHub App authentication flags".into(),
                ));
            }
            if app.requested()
                && (app.app_id.is_none()
                    || app.installation_id.is_none()
                    || app.private_key_path.is_none())
            {
                return Err((2, INCOMPLETE_GITHUB_APP_AUTH.into()));
            }
            validate_trusted_tix_and_origin(tix, origin, false)?;
            let state_abs = state
                .canonicalize()
                .map_err(|_| (2, "invalid state dir".to_owned()))?;
            ensure_private_dir(&state_abs).map_err(map_err)?;
            let gate_raw =
                open_private_read(&state_abs.join("gate.json"), 1024 * 1024).map_err(map_err)?;
            let pin: Value = parse_unique_json(
                std::str::from_utf8(&gate_raw)
                    .map_err(|_| (2, "invalid gate.json utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            event::validate_gate_pin(&pin).map_err(map_err)?;
            let mut runner = SubprocessTixShadowRunner {
                tix: tix.clone(),
                origin: origin.clone(),
                profile: profile.clone(),
            };
            let pool_list = pin["pools"].as_array().cloned().unwrap_or_default();
            let now_ms = now_unix_ms();
            let mut verifier = |pid: &str| {
                let p = pool_list
                    .iter()
                    .find(|x| x["pool_id"].as_str() == Some(pid))
                    .ok_or_else(|| CiOpsError::new("refused", "pool not found"))?;
                event::verify_pool(p, &state_abs, &mut runner, now_ms)
            };
            if publish.is_some() || app.requested() {
                let base = validate_github_base_url(api_base)?;
                let token = match publish {
                    Some(path) => read_token_file(path)?,
                    None => app
                        .resolve(&base)?
                        .ok_or_else(|| (2, "GitHub authentication required".into()))?,
                };
                let repo = pin["repository"].as_str().unwrap_or("").to_owned();
                let mut gh = UreqGithubCheckApi::new(base, repo, token);
                let id = event::publish_gate(&pin, &mut verifier, &mut gh, &state_abs, &[])
                    .map_err(map_err)?;
                print_json(&json!({ "check_run_id": id }))
            } else {
                let ev = event::evaluate_pools(&pin, &mut verifier).map_err(map_err)?;
                print_json(&ev)
            }
        }
    }
}

fn execute_release_cmd(cmd: &ReleaseCmd) -> Result<(), (u8, String)> {
    match cmd {
        ReleaseCmd::Bump { version, messages } => {
            let parsed =
                release::parse_release_tag(&format!("v{}", version.trim_start_matches('v')))
                    .ok_or_else(|| (2, "invalid semantic version".to_owned()))?;
            let next = release::bump(parsed, messages);
            print_json(&json!({
                "previous": format!("v{parsed}"),
                "next": format!("v{next}"),
                "major": next.major,
                "minor": next.minor,
                "patch": next.patch,
            }))
        }
        ReleaseCmd::PrepareSelfCheck {
            mode,
            phase_release_label,
            repo_root,
        } => {
            let root = repo_root
                .clone()
                .unwrap_or_else(release_prepare::default_repo_root);
            let label = match phase_release_label.as_deref() {
                None => None,
                Some("true") => Some(true),
                Some("false") => Some(false),
                Some(_) => {
                    return Err((2, "--phase-release-label must be true or false".to_owned()));
                }
            };
            print_json(&release_prepare::prepare_self_check(&root, mode, label).map_err(map_err)?)
        }
        ReleaseCmd::PublishSelfCheck { mode, repo_root } => {
            let root = repo_root
                .clone()
                .unwrap_or_else(release_prepare::default_repo_root);
            print_json(&release_publish::publish_self_check(&root, mode).map_err(map_err)?)
        }
        ReleaseCmd::VerifyDepInfo {
            repo_root,
            dep_file,
            inputs,
        } => {
            let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            release::verify_repo_dep_info(repo_root, dep_file, &refs).map_err(map_err)?;
            print_json(&json!({ "ok": true }))
        }
        ReleaseCmd::ComputeNotes(args) => {
            let ReleaseComputeNotesArgs {
                repo,
                base,
                releases,
                repo_dir,
                allow_existing_tag,
            } = args.as_ref();
            let rels_v = read_json(releases)?;
            let rels = rels_v
                .as_array()
                .ok_or_else(|| (2, "releases must be a JSON array".to_owned()))?;
            let out =
                release_prepare::compute_notes(repo, base, rels, repo_dir, !*allow_existing_tag)
                    .map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::ComputeTreeSha(args) => {
            let ReleaseComputeTreeShaArgs {
                repo_dir,
                base,
                notes_path,
                notes_file,
            } = args.as_ref();
            let bytes =
                fs::read(notes_file).map_err(|_| (2, "cannot read notes file".to_owned()))?;
            let (blob_sha, tree_sha) =
                release_prepare::compute_tree_sha(repo_dir, base, notes_path, &bytes)
                    .map_err(map_err)?;
            print_json(&json!({ "blob_sha": blob_sha, "tree_sha": tree_sha }))
        }
        ReleaseCmd::VerifyPreview(args) => {
            let ReleaseVerifyPreviewArgs {
                repo,
                base,
                tip,
                pull,
                releases,
                live_main,
                repo_dir,
                working_tree,
            } = args.as_ref();
            let pull_v = read_json(pull)?;
            let rels_v = read_json(releases)?;
            let rels = rels_v
                .as_array()
                .ok_or_else(|| (2, "releases must be a JSON array".to_owned()))?;
            let out = release_prepare::validate_preview_offline(
                repo,
                base,
                tip,
                &pull_v,
                rels,
                repo_dir,
                live_main.as_deref(),
                working_tree.as_deref(),
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::Prepare {
            state,
            repo_dir,
            api_base,
        } => {
            let state_abs = state
                .canonicalize()
                .map_err(|_| (2, "invalid state dir".to_owned()))?;
            let _lock = flock_dir_exclusive(&state_abs).map_err(map_err)?;
            let pin_raw =
                open_private_read(&state_abs.join("prepare.json"), 1024 * 1024).map_err(map_err)?;
            let pin = parse_unique_json(
                std::str::from_utf8(&pin_raw).map_err(|_| (2, "invalid utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            let base = validate_github_base_url(api_base)?;
            let token = read_token_file(&state_abs.join("github.token"))?;
            let repo = pin["repository"].as_str().unwrap_or("").to_owned();
            let mut gh = UreqPrepareGithubApi::new(base, repo, token);
            let out = release_prepare::prepare_release_with_clock(
                &pin,
                repo_dir,
                &mut gh,
                &state_abs,
                &now_unix_secs,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::AdmitPreview(args) => {
            let ReleaseAdmitPreviewArgs {
                state,
                tix,
                profile,
                origin,
                api_base,
            } = args.as_ref();
            validate_trusted_tix_and_origin(tix, origin, false)?;
            let state_abs = state
                .canonicalize()
                .map_err(|_| (2, "invalid state dir".to_owned()))?;
            let _lock = flock_dir_exclusive(&state_abs).map_err(map_err)?;
            let pin_raw = open_private_read(&state_abs.join("admission.json"), 1024 * 1024)
                .map_err(map_err)?;
            let plan_raw =
                open_private_read(&state_abs.join("plan.json"), 1024 * 1024).map_err(map_err)?;
            let pin = parse_unique_json(
                std::str::from_utf8(&pin_raw).map_err(|_| (2, "utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            let plan = parse_unique_json(
                std::str::from_utf8(&plan_raw).map_err(|_| (2, "utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            let secret = open_private_read(&state_abs.join("hook.key"), 4096).map_err(map_err)?;
            let token = read_token_file(&state_abs.join("github.token"))?;
            let base = validate_github_base_url(api_base)?;
            let repo = plan["repository"].as_str().unwrap_or("").to_owned();
            let project = pin["project"].as_str().unwrap_or("").to_owned();
            let mut stdin_buf = Vec::new();
            std::io::stdin()
                .take((event::MAX_EVENT_BODY_BYTES + 128) as u64)
                .read_to_end(&mut stdin_buf)
                .map_err(|_| (2, "failed reading stdin".to_owned()))?;
            let nl = stdin_buf
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| (2, "missing signature line".to_owned()))?;
            let sig = std::str::from_utf8(&stdin_buf[..nl])
                .map_err(|_| (2, "signature line not UTF-8".to_owned()))?;
            let body = &stdin_buf[nl + 1..];
            if !verify_webhook_signature(&secret, body, sig) {
                return Err((2, "webhook signature mismatch".to_owned()));
            }
            let mut gh = UreqPrepareGithubApi::new(base, repo, token);
            let mut client = SubprocessTixCiClient {
                runner: SubprocessTixShadowRunner {
                    tix: tix.clone(),
                    origin: origin.clone(),
                    profile: profile.clone(),
                },
                project,
                cwd: state_abs,
            };
            let out = release_prepare::admit_preview_with_clock(
                &pin,
                &plan,
                &secret,
                sig,
                body,
                &mut gh,
                &mut client,
                &now_unix_secs,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::SupersedePreview(args) => {
            let ReleaseSupersedePreviewArgs {
                state,
                request_id,
                tix,
                profile,
                origin,
                api_base,
            } = args.as_ref();
            validate_trusted_tix_and_origin(tix, origin, false)?;
            let state_abs = state
                .canonicalize()
                .map_err(|_| (2, "invalid state dir".to_owned()))?;
            let _lock = flock_dir_exclusive(&state_abs).map_err(map_err)?;
            let pin_raw = open_private_read(&state_abs.join("admission.json"), 1024 * 1024)
                .map_err(map_err)?;
            let plan_raw =
                open_private_read(&state_abs.join("plan.json"), 1024 * 1024).map_err(map_err)?;
            let pin = parse_unique_json(
                std::str::from_utf8(&pin_raw).map_err(|_| (2, "utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            let plan = parse_unique_json(
                std::str::from_utf8(&plan_raw).map_err(|_| (2, "utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            let token = read_token_file(&state_abs.join("github.token"))?;
            let base = validate_github_base_url(api_base)?;
            let repo = plan["repository"].as_str().unwrap_or("").to_owned();
            let project = pin["project"].as_str().unwrap_or("").to_owned();
            let mut gh = UreqPrepareGithubApi::new(base, repo, token);
            let mut client = SubprocessTixCiClient {
                runner: SubprocessTixShadowRunner {
                    tix: tix.clone(),
                    origin: origin.clone(),
                    profile: profile.clone(),
                },
                project,
                cwd: state_abs,
            };
            let cancelled = release_prepare::supersede_preview_with_clock(
                &pin,
                &plan,
                request_id,
                &mut gh,
                &mut client,
                &now_unix_secs,
            )
            .map_err(map_err)?;
            print_json(&json!({ "request_id": request_id, "cancelled": cancelled }))
        }
        ReleaseCmd::ReportPreview(args) => {
            let ReleaseReportPreviewArgs {
                state,
                tix,
                profile,
                origin,
                repo_dir,
                api_base,
            } = args.as_ref();
            validate_trusted_tix_and_origin(tix, origin, false)?;
            let state_abs = state
                .canonicalize()
                .map_err(|_| (2, "invalid state dir".to_owned()))?;
            let _lock = flock_dir_exclusive(&state_abs).map_err(map_err)?;
            let pin_raw =
                open_private_read(&state_abs.join("pin.json"), 1024 * 1024).map_err(map_err)?;
            let pin = parse_unique_json(
                std::str::from_utf8(&pin_raw).map_err(|_| (2, "utf8".to_owned()))?,
            )
            .map_err(map_err)?;
            let token = read_token_file(&state_abs.join("github.token"))?;
            let base = validate_github_base_url(api_base)?;
            let repo = pin["repository"].as_str().unwrap_or("").to_owned();
            let mut gh = UreqPrepareGithubApi::new(base, repo, token);
            let mut runner = SubprocessTixShadowRunner {
                tix: tix.clone(),
                origin: origin.clone(),
                profile: profile.clone(),
            };
            let trust_path = state_abs.join("trust.json");
            let id = release_prepare::report_preview(
                &pin,
                &mut || event::verify_attempt(&pin, &trust_path, &mut runner, now_unix_ms()),
                &mut gh,
                &state_abs,
                repo_dir,
            )
            .map_err(map_err)?;
            print_json(&json!({ "check_run_id": id }))
        }
        ReleaseCmd::BuildTarget(args) => {
            let ReleaseBuildTargetArgs {
                target,
                tag,
                repo_dir,
                out_dir,
                target_dir,
            } = args.as_ref();
            let out = release_publish::build_target(
                target,
                tag,
                repo_dir,
                out_dir,
                target_dir.as_deref(),
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::BundlePlugin(args) => {
            let ReleaseBundlePluginArgs {
                tag,
                commit,
                repo_dir,
                out_dir,
            } = args.as_ref();
            let out =
                release_publish::bundle_plugin(tag, commit, repo_dir, out_dir).map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::InventoryAssets {
            assets_dir,
            include_statement,
        } => {
            let rows = release_publish::inventory_assets(assets_dir, *include_statement)
                .map_err(map_err)?;
            print_json(&Value::Array(rows))
        }
        ReleaseCmd::SignTag(args) => {
            let ReleaseSignTagArgs {
                tag,
                commit,
                tagger_name,
                tagger_email,
                timestamp,
                message,
                key,
            } = args.as_ref();
            let payload = release_publish::build_tag_payload(
                tag,
                commit,
                tagger_name,
                tagger_email,
                *timestamp,
                message,
            )
            .map_err(map_err)?;
            let sig = release_publish::sign_tag_payload(&payload, key).map_err(map_err)?;
            print_json(&json!({
                "payload": String::from_utf8_lossy(&payload),
                "signature": sig,
            }))
        }
        ReleaseCmd::VerifyTag(args) => {
            let ReleaseVerifyTagArgs {
                payload,
                signature,
                allowed_signers,
                tag,
                commit,
                principal,
            } = args.as_ref();
            let p_bytes = fs::read(payload).map_err(|_| (2, "cannot read payload".to_owned()))?;
            let sig = fs::read_to_string(signature)
                .map_err(|_| (2, "cannot read signature".to_owned()))?;
            let signers = fs::read_to_string(allowed_signers)
                .map_err(|_| (2, "cannot read allowed_signers".to_owned()))?;
            let headers = release_publish::verify_tag_signature(
                &p_bytes, &sig, &signers, tag, commit, principal,
            )
            .map_err(map_err)?;
            print_json(&json!({ "ok": true, "headers": headers }))
        }
        ReleaseCmd::VerifyTixEvidence(args) => {
            let ReleaseVerifyTixEvidenceArgs {
                evidence,
                assets_dir,
                tix,
                origin,
                profile,
            } = args.as_ref();
            validate_trusted_tix_and_origin(tix, origin, true)?;
            let mut runner = SubprocessTixShadowRunner {
                tix: tix.clone(),
                origin: origin.clone(),
                profile: profile.clone(),
            };
            let orig = release_publish::verify_tix_evidence(
                evidence,
                assets_dir,
                &mut runner,
                now_unix_ms(),
            )
            .map_err(map_err)?;
            print_json(&orig)
        }
        ReleaseCmd::ArchiveEvidence(args) => {
            let ReleaseArchiveEvidenceArgs {
                evidence,
                assets_dir,
                archive_dir,
                tix,
                origin,
                profile,
            } = args.as_ref();
            validate_trusted_tix_and_origin(tix, origin, true)?;
            let mut runner = SubprocessTixShadowRunner {
                tix: tix.clone(),
                origin: origin.clone(),
                profile: profile.clone(),
            };
            let orig = release_publish::verify_tix_evidence(
                evidence,
                assets_dir,
                &mut runner,
                now_unix_ms(),
            )
            .map_err(map_err)?;
            let runs_len = orig["runs"].as_array().map(Vec::len).unwrap_or(0);
            let digest =
                release_publish::archive_private_original(archive_dir, &orig).map_err(map_err)?;
            print_json(&json!({
                "status": "archived",
                "original_sha256": digest,
                "runs": runs_len,
            }))
        }
        ReleaseCmd::ExportStatement(args) => {
            let ReleaseExportStatementArgs {
                tag,
                commit,
                repository,
                assets_dir,
                pin,
                out_dir,
                archive_dir,
                issuer,
                key,
                withhold_public_export,
            } = args.as_ref();
            let out = release_publish::export_public_statement(
                tag,
                commit,
                repository,
                assets_dir,
                pin,
                out_dir,
                archive_dir,
                issuer,
                key,
                None,
                *withhold_public_export,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::VerifyStatement(args) => {
            let ReleaseVerifyStatementArgs {
                tag,
                commit,
                repository,
                assets_dir,
                pin,
                statement_dir,
            } = args.as_ref();
            release_publish::verify_statement_dir(
                tag,
                commit,
                repository,
                assets_dir,
                pin,
                statement_dir,
                None,
            )
            .map_err(map_err)?;
            print_json(&json!({ "ok": true, "verified": true }))
        }
        ReleaseCmd::Publish(args) => {
            let ReleasePublishArgs {
                repository,
                repository_id,
                tag,
                commit,
                pull,
                notes,
                assets_dir,
                statement_dir,
                pin,
                state_dir,
                token_file,
                api_base,
                upload_base,
                publisher_id,
                publisher_login,
                tag_key,
                allowed_signers,
                tag_principal,
                tagger_name,
                tagger_email,
                tag_timestamp,
                mode,
                repo_dir,
            } = args.as_ref();
            release_publish::assert_publication_target(repository, *repository_id, mode)
                .map_err(map_err)?;
            let token = read_token_file(token_file)?;
            let ab = validate_github_base_url(api_base)?;
            let ub = validate_github_base_url(upload_base)?;
            let mut client = UreqReleaseGithubClient::new(ab, ub, repository.clone(), Some(token));
            let state_abs = state_dir
                .canonicalize()
                .map_err(|_| (2, "invalid state_dir".to_owned()))?;
            let params = PublishParams {
                repository,
                repository_id: *repository_id,
                tag,
                commit,
                pull: *pull,
                notes_path: notes,
                assets_dir,
                statement_dir,
                pin_path: pin,
                state_dir: &state_abs,
                expected_publisher_id: *publisher_id,
                expected_publisher_login: publisher_login,
                tag_key_path: tag_key,
                allowed_signers_path: allowed_signers,
                tag_principal,
                tagger_name,
                tagger_email,
                tag_timestamp: *tag_timestamp,
                mode,
                repo_dir: repo_dir.as_deref(),
                interrupt_after: None,
            };
            let out = release_publish::publish_release(&params, &mut client).map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::VerifyRelease(args) => {
            let ReleaseVerifyReleaseArgs {
                repository,
                repository_id,
                tag,
                commit,
                pin,
                allowed_signers,
                tag_principal,
                publisher_id,
                publisher_login,
                token_file,
                api_base,
                tix_archive,
                repo_dir,
            } = args.as_ref();
            let token = token_file.as_deref().map(read_token_file).transpose()?;
            let ab = validate_github_base_url(api_base)?;
            let mut client =
                UreqReleaseGithubClient::new(ab.clone(), ab, repository.clone(), token);
            let params = VerifyReleaseParams {
                repository,
                repository_id: *repository_id,
                tag,
                commit,
                pin_path: pin,
                allowed_signers_path: allowed_signers,
                tag_principal,
                expected_publisher_id: *publisher_id,
                expected_publisher_login: publisher_login,
                tix_archive_dir: tix_archive.as_deref(),
                repo_dir: repo_dir.as_deref(),
            };
            let out = release_publish::verify_release(&params, &mut client).map_err(map_err)?;
            print_json(&out)
        }
        ReleaseCmd::AssertTarget {
            repository,
            repository_id,
            mode,
        } => {
            release_publish::assert_publication_target(repository, *repository_id, mode)
                .map_err(map_err)?;
            print_json(&json!({ "ok": true }))
        }
    }
}

static CAUGHT_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn handle_cancel_signal(sig: libc::c_int) {
    let _ = CAUGHT_SIGNAL.compare_exchange(
        0,
        sig,
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
}

struct SignalCancelGuard {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl SignalCancelGuard {
    fn install() -> Self {
        CAUGHT_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut previous = Vec::new();
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            unsafe {
                let mut new_act: libc::sigaction = std::mem::zeroed();
                new_act.sa_sigaction = handle_cancel_signal as *const () as usize;
                libc::sigemptyset(&mut new_act.sa_mask);
                new_act.sa_flags = 0;
                let mut old_act: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, &new_act, &mut old_act) == 0 {
                    previous.push((sig, old_act));
                }
            }
        }
        Self { previous }
    }

    fn caught(&self) -> i32 {
        CAUGHT_SIGNAL.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn is_cancelled() -> bool {
        CAUGHT_SIGNAL.load(std::sync::atomic::Ordering::SeqCst) != 0
    }
}

impl Drop for SignalCancelGuard {
    fn drop(&mut self) {
        for (sig, old_act) in self.previous.drain(..) {
            unsafe {
                libc::sigaction(sig, &old_act, std::ptr::null_mut());
            }
        }
    }
}

fn download_buildx_ureq(
    url: &str,
    dest: &Path,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<bool> {
    if !url.starts_with("https://") {
        return Err(CiOpsError::new("refused", "buildx URL must use https://"));
    }
    let parent = dest
        .parent()
        .ok_or_else(|| CiOpsError::new("io_error", "buildx dest missing parent"))?;
    let timeout = Duration::from_secs(images::BUILDX_DOWNLOAD_TIMEOUT_SECS);
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(timeout))
        .timeout_per_read(Some(timeout))
        .build();
    let agent: ureq::Agent = config.into();
    let mut last_err = None;
    for attempt in 0..=images::BUILDX_DOWNLOAD_RETRIES {
        if cancelled() {
            return Ok(false);
        }
        let step = (|| -> CiResult<bool> {
            let mut resp = agent
                .get(url)
                .call()
                .map_err(|e| CiOpsError::new("download_failed", format!("HTTP GET failed: {e}")))?;
            if resp.status().as_u16() != 200 {
                return Err(CiOpsError::new(
                    "download_failed",
                    format!("HTTP status {}", resp.status().as_u16()),
                ));
            }
            let mut tmp = tempfile::Builder::new()
                .prefix(".buildx.")
                .tempfile_in(parent)?;
            let mut reader = resp.body_mut().as_reader();
            let mut buf = [0u8; 65536];
            loop {
                if cancelled() {
                    return Ok(false);
                }
                let n = std::io::Read::read(&mut reader, &mut buf)?;
                if n == 0 {
                    break;
                }
                std::io::Write::write_all(tmp.as_file_mut(), &buf[..n])?;
            }
            tmp.persist(dest).map_err(|e| e.error)?;
            Ok(true)
        })();
        match step {
            Ok(val) => return Ok(val),
            Err(e) => last_err = Some(e),
        }
        if attempt >= images::BUILDX_DOWNLOAD_RETRIES {
            break;
        }
        let backoff = (1u64 << attempt.min(4)).min(10);
        let sleep_end = std::time::Instant::now() + Duration::from_secs(backoff);
        while std::time::Instant::now() < sleep_end {
            if cancelled() {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Err(last_err.unwrap_or_else(|| CiOpsError::new("download_failed", "buildx download failed")))
}

fn validate_workflow_turtle(ttl: &str) -> Result<(), String> {
    tixology_workflow::Package::parse_turtle(ttl)
        .map(|_| ())
        .map_err(|_| "invalid generated workflow Turtle".to_owned())
}

struct GhCliApiClient {
    api_base: Option<String>,
}

impl migration::evidence::GhApiClient for GhCliApiClient {
    fn get_json(&mut self, endpoint: &str) -> CiResult<Value> {
        if let Some(base) = &self.api_base {
            let url = format!(
                "{}/{}",
                base.trim_end_matches('/'),
                endpoint.trim_start_matches('/')
            );
            let agent = github_agent(false);
            let mut resp = agent
                .get(&url)
                .call()
                .map_err(|e| CiOpsError::new("refused", format!("GET failed: {e}")))?;
            if resp.status().as_u16() != 200 {
                return Err(CiOpsError::new(
                    "refused",
                    format!("GET {endpoint} returned HTTP {}", resp.status().as_u16()),
                ));
            }
            let text = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| CiOpsError::new("refused", format!("body read failed: {e}")))?;
            return parse_unique_json(&text);
        }
        let out = run_with_deadline(
            "gh",
            &["api".to_owned(), endpoint.to_owned()],
            &ProcessOptions {
                timeout: Duration::from_secs(60),
                max_output_bytes: 16 * 1024 * 1024,
                ..Default::default()
            },
            None,
        )?;
        check_tix_output_complete(&out)?;
        let text = String::from_utf8(out.stdout)
            .map_err(|_| CiOpsError::new("refused", "gh api output not UTF-8"))?;
        parse_unique_json(&text)
    }
}

fn require_json_str<'a>(v: &'a Value, field: &str) -> Result<&'a str, (u8, String)> {
    v.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| (2, format!("missing or invalid required field: {field}")))
}

fn require_json_i64(v: &Value, field: &str) -> Result<i64, (u8, String)> {
    v.get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| (2, format!("missing or invalid required field: {field}")))
}

fn require_json_bool(v: &Value, field: &str) -> Result<bool, (u8, String)> {
    v.get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| (2, format!("missing or invalid required field: {field}")))
}

fn parse_compare_logs_input(v: &Value) -> Result<Value, (u8, String)> {
    let suite = require_json_str(v, "suite")?;
    let revision = require_json_str(v, "revision")?;
    let attempt = require_json_i64(v, "attempt")?;
    let outcome = require_json_str(v, "outcome")?;
    let github_log = require_json_str(v, "github_log")?;
    let github_result_md = require_json_str(v, "github_result_md")?;
    let artifact_name = require_json_str(v, "artifact_name")?;
    let retention_days = require_json_i64(v, "retention_days")?;
    let artifact_suite_log = require_json_str(v, "artifact_suite_log")?;
    let artifact_result_md = require_json_str(v, "artifact_result_md")?;
    let tix_archive_complete = require_json_bool(v, "tix_archive_complete")?;
    let tix_archive_sha256 = require_json_str(v, "tix_archive_sha256")?;
    let tix_archive_bytes = require_json_str(v, "tix_archive_bytes")?;
    let tail: Option<Vec<String>> = match v.get("error_tail") {
        None | Some(Value::Null) => None,
        Some(t) => {
            let arr = t.as_array().ok_or_else(|| {
                (
                    2,
                    "missing or invalid required field: error_tail".to_owned(),
                )
            })?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| (2, "error_tail entries must be strings".to_owned()))?;
                out.push(s.to_owned());
            }
            Some(out)
        }
    };
    migration::checks::compare_logs_and_artifacts(
        suite,
        revision,
        attempt,
        outcome,
        github_log.as_bytes(),
        github_result_md.as_bytes(),
        artifact_name,
        retention_days,
        artifact_suite_log.as_bytes(),
        artifact_result_md.as_bytes(),
        tix_archive_complete,
        tix_archive_sha256,
        tix_archive_bytes.as_bytes(),
        tail.as_deref(),
    )
    .map_err(map_err)
}

fn execute_images_cmd(cmd: &ImagesCmd) -> Result<(), (u8, String)> {
    match cmd {
        ImagesCmd::ValidatePins { file } => {
            let pins = images::validate_dockerfile_pins(file).map_err(map_err)?;
            print_json(&json!({ "ok": true, "pins": pins }))
        }
        ImagesCmd::RecipeSha256 { file } => {
            let sha = images::validate_dockerfile_recipe_sha256(file).map_err(map_err)?;
            print_json(&json!({ "ok": true, "recipe_sha256": sha }))
        }
        ImagesCmd::Policy => {
            print!("{}", schemas::IMAGE_POLICY_JSON);
            Ok(())
        }
        ImagesCmd::EvaluateTrigger {
            admission,
            event,
            workflow_index,
        } => {
            let adm_all = read_json(admission)?;
            let adm = match workflow_index {
                Some(idx) => adm_all
                    .get(idx.as_str())
                    .ok_or_else(|| (2, format!("missing workflow_index {idx}")))?,
                None => &adm_all,
            };
            let ev = read_json(event)?;
            print_json(&images::evaluate_trigger(adm, &ev))
        }
        ImagesCmd::AssertShadowTarget { target } => {
            let host = images::assert_shadow_target(target).map_err(map_err)?;
            print_json(&json!({ "ok": true, "host": host }))
        }
        ImagesCmd::Convert {
            repo_root,
            work_dir,
            shadow_repo,
            expected_head,
        } => {
            let out = images::convert_and_verify_with_validator(
                repo_root,
                work_dir,
                shadow_repo,
                expected_head.as_deref(),
                validate_workflow_turtle,
            )
            .map_err(map_err)?;
            print_json(&json!({
                "source": out["plan"]["source"],
                "digest": out["plan"]["digest"],
                "missing": out["plan"]["missing"],
                "profiles": out["plan"]["profiles"],
                "out": out["out"],
            }))
        }
        ImagesCmd::ImagePipeline {
            arch,
            phase,
            recipe,
            shadow_repo,
            runner_temp,
            actor,
            expected_digest,
        } => {
            let sig_guard = SignalCancelGuard::install();
            let temp = runner_temp
                .clone()
                .or_else(|| std::env::var_os("RUNNER_TEMP").map(PathBuf::from))
                .unwrap_or_else(std::env::temp_dir);
            let token = std::env::var("SHADOW_TOKEN").unwrap_or_default();
            let params = images::ImagePipelineParams {
                arch,
                recipe,
                shadow_repo,
                runner_temp: &temp,
                actor,
                token: &token,
                phase,
                expected_digest: expected_digest.as_deref(),
            };
            let mut cancel_cb = SignalCancelGuard::is_cancelled;
            let mut fetcher = download_buildx_ureq;
            let out = images::run_image_pipeline_with_fetcher(
                &params,
                Some(&mut cancel_cb),
                Some(&mut fetcher),
            )
            .map_err(map_err)?;
            print_json(&out)?;
            if out["outcome"].as_str() == Some("passed") {
                Ok(())
            } else {
                let sig = sig_guard.caught();
                let code = if sig > 0 { (128 + sig) as u8 } else { 1 };
                Err((code, "image pipeline failed".to_owned()))
            }
        }
        ImagesCmd::ImageMatrix {
            recipe,
            shadow_repo,
            runner_temp,
            actor,
            arches,
            previous,
        } => {
            let sig_guard = SignalCancelGuard::install();
            let temp = runner_temp
                .clone()
                .or_else(|| std::env::var_os("RUNNER_TEMP").map(PathBuf::from))
                .unwrap_or_else(std::env::temp_dir);
            let token = std::env::var("SHADOW_TOKEN").unwrap_or_default();
            let prev = previous.as_ref().map(read_json).transpose()?;
            let only = (!arches.is_empty()).then_some(arches.as_slice());
            let out = images::run_image_matrix(
                recipe,
                shadow_repo,
                &temp,
                actor,
                &token,
                only,
                prev.as_ref(),
                &mut |p| {
                    let mut cancel_cb = SignalCancelGuard::is_cancelled;
                    let mut fetcher = download_buildx_ureq;
                    images::run_image_pipeline_with_fetcher(
                        p,
                        Some(&mut cancel_cb),
                        Some(&mut fetcher),
                    )
                },
            )
            .map_err(map_err)?;
            print_json(&out)?;
            if out["outcome"].as_str() == Some("passed") {
                Ok(())
            } else {
                let sig = sig_guard.caught();
                let code = if sig > 0 { (128 + sig) as u8 } else { 1 };
                Err((code, "image matrix failed".to_owned()))
            }
        }
        ImagesCmd::QualifyMacos {
            repo_root,
            expected_head,
            probe,
            skip_rust_setup,
            timeout,
        } => {
            let sig_guard = SignalCancelGuard::install();
            let mut cancel_cb = SignalCancelGuard::is_cancelled;
            let out = images::qualify_macos(
                repo_root,
                expected_head.as_deref(),
                probe.as_deref(),
                Some(!*skip_rust_setup),
                Duration::from_secs(*timeout),
                Some(&mut cancel_cb),
            )
            .map_err(map_err)?;
            print_json(&out)?;
            if out["outcome"].as_str() == Some("passed") {
                Ok(())
            } else {
                let sig = sig_guard.caught();
                let code = if sig > 0 { (128 + sig) as u8 } else { 1 };
                Err((code, "macOS qualification failed".to_owned()))
            }
        }
    }
}

fn execute_migration_cmd(cmd: &MigrationCmd) -> Result<(), (u8, String)> {
    match cmd {
        MigrationCmd::Inventory { repo_root, git_ref } => {
            let out = migration::evidence::source_inventory(repo_root, git_ref).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::Report { repo_root } => {
            let out = migration::evidence::historical_report(repo_root).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::EvidenceReport { repo_root } => {
            let out = migration::evidence::evidence_report(repo_root).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ChecksCatalog { repo_root } => {
            let out = migration::checks::build_catalog(repo_root).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ChecksVerifyConversion { repo_root } => {
            let out = migration::checks::verify_conversion_with_validator(
                repo_root,
                validate_workflow_turtle,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ChecksEvaluate {
            system,
            repo_root,
            event,
        } => {
            let ev = read_json(event)?;
            let out =
                migration::checks::evaluate_admission(system, repo_root, &ev).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ChecksCompareLogs { input } => {
            let v = read_json(input)?;
            let out = parse_compare_logs_input(&v)?;
            print_json(&out)
        }
        MigrationCmd::PrepareProfile { repo_root, out } => {
            let pol = migration::profiles::prepare_build_policy(repo_root).map_err(map_err)?;
            if let Some(dest) = out {
                fs::write(
                    dest,
                    format!("{}\n", serde_json::to_string_pretty(&pol).unwrap()),
                )
                .map_err(|_| (2, "cannot write prepare policy".to_owned()))?;
                print_json(&json!({ "ok": true, "out": dest }))
            } else {
                print_json(&pol)
            }
        }
        MigrationCmd::PublishProfile {
            action,
            repo_root,
            work_dir,
        } => {
            let out = match action.as_str() {
                "catalog" => {
                    migration::profiles::publish_build_catalog(repo_root).map_err(map_err)?
                }
                "convert" => {
                    let wd = work_dir
                        .as_deref()
                        .ok_or_else(|| (2, "--work-dir required for convert".to_owned()))?;
                    migration::profiles::publish_run_conversion_with_validator(
                        repo_root,
                        wd,
                        validate_workflow_turtle,
                    )
                    .map_err(map_err)?
                }
                "verify-conversion" => {
                    migration::profiles::publish_verify_conversion_with_validator(
                        repo_root,
                        validate_workflow_turtle,
                    )
                    .map_err(map_err)?
                }
                other => return Err((2, format!("unknown publish-profile action: {other}"))),
            };
            print_json(&out)
        }
        MigrationCmd::ParityVerifyAll { repo_root } => {
            let out = migration::parity::verify_all_workflows_with_validator(
                repo_root,
                validate_workflow_turtle,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ParitySideBySide { repo_root } => {
            let out = migration::parity::evaluate_side_by_side(repo_root).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ParityVerifySampleRepo => {
            let out =
                migration::parity::verify_sample_repo_with_validator(validate_workflow_turtle)
                    .map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ParityRehearseRollback {
            repo_root,
            expected_sha,
            missing_assets,
            already_uploaded,
            remote_state,
        } => {
            let missing = (!missing_assets.is_empty()).then_some(missing_assets.as_slice());
            let out = migration::parity::rehearse_rollback(
                repo_root,
                expected_sha.as_deref(),
                missing,
                already_uploaded,
                remote_state,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::EvidenceExportLive {
            source,
            dest,
            api_base,
        } => {
            let base = api_base
                .as_deref()
                .map(validate_github_base_url)
                .transpose()?;
            let mut gh = GhCliApiClient { api_base: base };
            let out = migration::evidence::export_live(source, dest, &mut gh).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::EvidenceExportBilling { dest, api_base } => {
            let base = api_base
                .as_deref()
                .map(validate_github_base_url)
                .transpose()?;
            let mut gh = GhCliApiClient { api_base: base };
            let out = migration::evidence::export_billing(dest, &mut gh).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::EvidenceExportPins {
            repo_root,
            dest,
            supervisor,
            api_base,
        } => {
            let base = api_base
                .as_deref()
                .map(validate_github_base_url)
                .transpose()?;
            let mut gh = GhCliApiClient { api_base: base };
            let out =
                migration::evidence::export_pins(repo_root, dest, supervisor.as_deref(), &mut gh)
                    .map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::BaselineExport {
            repo_root,
            dest,
            api_base,
        } => {
            let base = api_base
                .as_deref()
                .map(validate_github_base_url)
                .transpose()?;
            let mut gh = GhCliApiClient { api_base: base };
            let out =
                migration::evidence::export_baseline(repo_root, dest, &mut gh).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::Observations {
            inventory,
            snapshot,
            inventory_sha256,
        } => {
            use std::io::Read as _;
            let read_capped = |p: &Path, label: &str| -> Result<Vec<u8>, (u8, String)> {
                let mut f = fs::File::open(p).map_err(|_| (2, format!("cannot read {label}")))?;
                let cap = migration::shadow_audit::MAX_OBSERVATION_BYTES as u64;
                let mut buf = Vec::new();
                f.by_ref()
                    .take(cap + 1)
                    .read_to_end(&mut buf)
                    .map_err(|_| (2, format!("cannot read {label}")))?;
                if (buf.len() as u64) > cap {
                    return Err((2, format!("{label} exceeds maximum size")));
                }
                Ok(buf)
            };
            let inv_raw = read_capped(inventory, "inventory")?;
            if sha256_hex(&inv_raw) != *inventory_sha256 {
                return Err((2, "inventory SHA-256 mismatch".to_owned()));
            }
            let ev_raw = read_capped(&snapshot.join("shadow-events.jsonl"), "shadow-events.jsonl")?;
            let cost_raw = read_capped(&snapshot.join("shadow-costs.jsonl"), "shadow-costs.jsonl")?;
            let inv_lines = migration::shadow_audit::split_jsonl_lines(&inv_raw);
            let ev_lines = migration::shadow_audit::split_jsonl_lines(&ev_raw);
            let cost_lines = migration::shadow_audit::split_jsonl_lines(&cost_raw);
            let out = migration::shadow_audit::reconcile_observations_bytes(
                &inv_lines,
                &ev_lines,
                &cost_lines,
            )
            .map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::ClaimsFreeze {
            project,
            ticket,
            request,
            page_size,
            output,
            tix_bin,
            http_base_url,
        } => {
            let source_count =
                usize::from(tix_bin.is_some()) + usize::from(http_base_url.is_some());
            if source_count > 1 {
                return Err((
                    2,
                    "pass at most one of --tix-bin or --http-base-url".to_owned(),
                ));
            }
            let pins = if let Some(raw_base) = http_base_url {
                let base = validate_github_base_url(raw_base)?;
                let agent = github_agent(false);
                let mut getter = |route: &str| -> Result<Value, CiOpsError> {
                    let url = format!("{base}{route}");
                    let mut resp = agent
                        .get(&url)
                        .call()
                        .map_err(|e| CiOpsError::new("refused", format!("GET failed: {e}")))?;
                    if resp.status().as_u16() != 200 {
                        return Err(CiOpsError::new(
                            "refused",
                            format!("GET {route} returned HTTP {}", resp.status().as_u16()),
                        ));
                    }
                    let text = resp.body_mut().read_to_string().map_err(|e| {
                        CiOpsError::new("refused", format!("body read failed: {e}"))
                    })?;
                    parse_unique_json(&text)
                };
                migration::shadow_audit::collect_claims(
                    &mut getter,
                    project,
                    ticket,
                    request,
                    *page_size,
                )
                .map_err(map_err)?
            } else {
                let bin = match tix_bin {
                    Some(p) => p.clone(),
                    None => std::env::current_exe()
                        .map_err(|e| (2, format!("cannot locate current executable: {e}")))?,
                };
                let mut getter = |route: &str| -> Result<Value, CiOpsError> {
                    let args = vec![
                        "--project".to_owned(),
                        project.clone(),
                        "request".to_owned(),
                        "GET".to_owned(),
                        route.to_owned(),
                    ];
                    let out = run_with_deadline(
                        bin.to_string_lossy().as_ref(),
                        &args,
                        &ProcessOptions {
                            timeout: Duration::from_secs(120),
                            max_output_bytes: 16 * 1024 * 1024,
                            ..Default::default()
                        },
                        None,
                    )?;
                    if out.status != 0 || out.timed_out || out.truncated {
                        return Err(CiOpsError::new(
                            "refused",
                            format!("tix request GET {route} exited {}", out.status),
                        ));
                    }
                    let text = std::str::from_utf8(&out.stdout)
                        .map_err(|_| CiOpsError::new("refused", "response not utf8"))?;
                    parse_unique_json(text)
                };
                migration::shadow_audit::collect_claims(
                    &mut getter,
                    project,
                    ticket,
                    request,
                    *page_size,
                )
                .map_err(map_err)?
            };
            let digest = if let Some(out_path) = output {
                Some(migration::shadow_audit::publish_claims(out_path, &pins).map_err(map_err)?)
            } else {
                None
            };
            let pin_strs: Vec<String> = pins
                .into_iter()
                .map(|b| String::from_utf8(b).map_err(|_| (2, "pin not utf8".to_owned())))
                .collect::<Result<Vec<_>, _>>()?;
            print_json(&json!({
                "pins": pin_strs,
                "sha256": digest,
            }))
        }
        MigrationCmd::ExpandMatrix { input } => {
            let v = read_json(input)?;
            let out = migration::evidence::expand_matrix(&v).map_err(map_err)?;
            print_json(&Value::Array(out))
        }
        MigrationCmd::ClassifyJob { input } => {
            let v = read_json(input)?;
            let out = migration::evidence::classify_job_row(&v).map_err(map_err)?;
            print_json(&out)
        }
        MigrationCmd::Distribution { input } => {
            let v = read_json(input)?;
            let vals: Vec<i64> = v
                .as_array()
                .ok_or_else(|| (2, "input must be JSON array".to_owned()))?
                .iter()
                .filter_map(Value::as_i64)
                .collect();
            print_json(&migration::evidence::distribution(&vals))
        }
    }
}

#[allow(dead_code)]
fn _unused_semver_check(s: SemVer) -> String {
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn repo_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
    }

    #[test]
    fn review_resolve_is_purely_config_driven_for_multiple_harnesses() {
        let cfg = repo_root().join(".tixology/config.toml");
        // Default repo config selects claude auto locally.
        execute_review_cmd(&ReviewCmd::Resolve {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: None,
            mode: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
        })
        .expect("default review resolve must succeed");

        // Swapping harness/model via CLI overrides switches to agy with zero hardcoded logic.
        execute_review_cmd(&ReviewCmd::Resolve {
            config: Some(cfg),
            overlay: None,
            no_overlay: true,
            harness: Some("agy".into()),
            mode: Some("auto".into()),
            placement: Some("local".into()),
            model: Some("neon".into()),
            args: Vec::new(),
            profile: None,
            preset: None,
        })
        .expect("agy review resolve must succeed");
    }

    #[test]
    fn review_sign_and_verify_are_deterministic_and_reject_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("reviewer.key");
        let secret = format!("{:064x}", 1);
        let pubkey = tixology_identity::public_key(&secret).unwrap();
        fs::write(&key_path, &secret).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        let record = json!({
            "schema_version": 1,
            "project": "tixology",
            "ticket": "task-13",
            "revision": 1,
            "request_id": "req-13",
            "request_sha256": "a".repeat(64),
            "check_id": "review",
            "run_id": "b".repeat(64),
            "attempt": 1,
            "repository": "Epiphytic/tixology",
            "pr": 13,
            "base": "c".repeat(40),
            "head": "d".repeat(40),
            "diff_sha256": "e".repeat(64),
            "prompt_sha256": "f".repeat(64),
            "verdict": "approved",
            "summary": "Verified clean",
            "blocking": 0,
            "advisory": 0,
            "findings": [],
            "invocation": {
                "plugin_id": "claude",
                "plugin_kind": "harness",
                "plugin_version": "0.1.0",
                "config_digest": "1".repeat(64),
                "harness": "claude",
                "harness_version": "0.1.0",
                "model": "opus",
                "mode": "auto",
                "placement": "local",
                "executable": "claude",
                "args": ["--permission-mode", "auto"],
                "launch_plan_digest": "2".repeat(64),
                "source_commit": "d".repeat(40)
            }
        });
        let rec_obj: ReviewRecord = serde_json::from_value(record).unwrap();
        let e1 = sign_review_record_deterministic(&secret, &rec_obj).unwrap();
        let e2 = sign_review_record_deterministic(&secret, &rec_obj).unwrap();
        assert_eq!(e1, e2);

        let env_path = tmp.path().join("review.dsse.json");
        fs::write(&env_path, &e1).unwrap();
        execute_review_cmd(&ReviewCmd::Verify {
            envelope: env_path.clone(),
            pubkey: pubkey.clone(),
            expected_record_sha256: Some(rec_obj.digest().unwrap()),
        })
        .expect("verify must succeed");

        let other_pub = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
        let (code, _) = execute_review_cmd(&ReviewCmd::Verify {
            envelope: env_path,
            pubkey: other_pub,
            expected_record_sha256: None,
        })
        .expect_err("wrong pubkey must fail");
        assert_eq!(code, 2);
    }

    #[test]
    fn review_runtime_config_rejects_non_loopback_http() {
        assert_eq!(
            validate_review_origin("https://TIX.EXAMPLE/").unwrap(),
            "https://tix.example"
        );
        assert_eq!(
            validate_review_origin("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(validate_review_origin("http://example.com").is_err());
        assert!(validate_review_origin("https://tix.example/subpath").is_err());
    }

    #[test]
    fn review_redaction_env_and_bounded_reads_fail_closed() {
        // Missing env var must be a hard error (never silently ignored).
        let missing =
            resolve_redaction_env_literals(&["RCP13_DEFINITELY_UNSET_VAR_999".into()]).unwrap_err();
        assert_eq!(missing.0, 2);

        // Oversized diff file rejected without unbounded read.
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.diff");
        fs::write(&big, vec![b'a'; MAX_REVIEW_DIFF_BYTES + 1]).unwrap();
        let err = read_bounded_file(&big, MAX_REVIEW_DIFF_BYTES, "review diff").unwrap_err();
        assert_eq!(err.0, 2);
    }

    #[test]
    fn devcontainer_teardown_by_id_recovers_on_fresh_unpreflighted_instance() {
        use std::sync::{Arc, Mutex};
        use tixology_plugin_sandbox_devcontainer::{
            DevcontainerPlugin, DevcontainerResolvedConfig, launch::PodmanBackend,
        };
        use tixology_plugin_sdk::{PluginError, SandboxSpec};

        #[derive(Clone, Default)]
        struct SharedBackend(Arc<Mutex<(BTreeSet<String>, Vec<String>)>>);

        impl PodmanBackend for SharedBackend {
            fn start_container(
                &mut self,
                op: &str,
                _img: &str,
                _argv: &[String],
            ) -> Result<String, PluginError> {
                let cid = format!("{:064x}", op.len());
                self.0.lock().unwrap().0.insert(cid.clone());
                Ok(cid)
            }
            fn exec_in_container(
                &mut self,
                _cid: &str,
                _cmd: &str,
                _argv: &[String],
                _timeout: u32,
            ) -> Result<tixology_plugin_sandbox_devcontainer::launch::BackendExecOutput, PluginError>
            {
                unreachable!()
            }
            fn remove_container(&mut self, cid: &str) -> Result<(), PluginError> {
                let mut g = self.0.lock().unwrap();
                g.0.remove(cid);
                g.1.push(cid.to_owned());
                Ok(())
            }
        }

        let image = format!("sha256:{}", "a".repeat(64));
        let cfg = DevcontainerResolvedConfig {
            image_digest: image.clone(),
            network: Some("none".into()),
            memory: Some("1g".into()),
            cpus: Some(1.0),
            pids_limit: Some(128),
            profile: None,
        };
        let shared = SharedBackend::default();
        let manifest = tixology_plugin_sandbox_devcontainer::manifest();
        let pcfg = cfg.to_plugin_config(1, manifest.permissions.clone());
        let pctx = PreflightContext {
            plugin_id: manifest.id.clone(),
            platform: current_platform(),
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: manifest.permissions.clone(),
            config: pcfg,
        };
        let mut p1 = DevcontainerPlugin::new(cfg.clone(), shared.clone()).unwrap();
        p1.preflight(&pctx).unwrap();
        let handle = p1
            .prepare(&SandboxSpec {
                operation_id: "op-restart-1".into(),
                revision: 1,
                profile: "default".into(),
                image_digest: image,
                workspace_path: "/tmp".into(),
                requested_permissions: manifest.permissions,
                secret_refs: Vec::new(),
            })
            .unwrap();
        assert_eq!(shared.0.lock().unwrap().0.len(), 1);
        drop(p1);

        // Fresh un-preflighted instance simulates process restart after crash.
        let mut p2 = DevcontainerPlugin::new(cfg, shared.clone()).unwrap();
        p2.teardown_by_id(&handle.handle_id).unwrap();
        assert_eq!(shared.0.lock().unwrap().0.len(), 0);
        assert_eq!(shared.0.lock().unwrap().1.len(), 1);
    }

    #[test]
    fn get_paginated_refuses_cross_origin_next_link_without_leaking_token() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let evil_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let evil_port = evil_listener.local_addr().unwrap().port();
        evil_listener.set_nonblocking(true).unwrap();
        let evil_hit = Arc::new(AtomicBool::new(false));
        let evil_hit_bg = evil_hit.clone();
        let evil_done = Arc::new(AtomicBool::new(false));
        let evil_done_bg = evil_done.clone();
        let evil_thread = std::thread::spawn(move || {
            while !evil_done_bg.load(Ordering::Relaxed) {
                match evil_listener.accept() {
                    Ok((mut s, _)) => {
                        evil_hit_bg.store(true, Ordering::SeqCst);
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_port = api_listener.local_addr().unwrap().port();
        api_listener.set_nonblocking(true).unwrap();
        let api_done = Arc::new(AtomicBool::new(false));
        let api_done_bg = api_done.clone();
        let api_thread = std::thread::spawn(move || {
            while !api_done_bg.load(Ordering::Relaxed) {
                match api_listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nLink: <http://127.0.0.1:{evil_port}/steal>; rel=\"next\"\r\nContent-Length: 10\r\n\r\n[{{\"id\":1}}]"
                        );
                        let _ = s.write_all(resp.as_bytes());
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let api_base = format!("http://127.0.0.1:{api_port}");
        let mut client = UreqReleaseGithubClient::new(
            api_base.clone(),
            api_base,
            "org/repo".into(),
            Some(Zeroizing::new("FAKE-TOKEN-123".into())),
        );
        let res = client.get_paginated("releases");
        api_done.store(true, Ordering::SeqCst);
        let _ = api_thread.join();
        evil_done.store(true, Ordering::SeqCst);
        let _ = evil_thread.join();

        assert!(res.is_err(), "cross-origin next link must be refused");
        assert!(
            !evil_hit.load(Ordering::SeqCst),
            "cross-origin server must NOT be contacted or receive Bearer token"
        );
    }

    #[test]
    fn shadow_runner_filtered_env_strips_secret_key_and_fixes_path() {
        let env = SubprocessTixShadowRunner::filtered_env();
        assert!(
            !env.contains_key("TIXOLOGY_SECRET_KEY"),
            "TIXOLOGY_SECRET_KEY must never be forwarded"
        );
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/usr/bin:/bin"),
            "PATH must be fixed sanitized /usr/bin:/bin"
        );
    }

    #[test]
    fn get_paginated_allows_same_origin_and_refuses_cycle() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s1.read(&mut buf);
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nLink: <http://127.0.0.1:{port}/repos/org/repo/releases?page=2>; rel=\"next\"\r\nContent-Length: 10\r\n\r\n[{{\"id\":1}}]"
            );
            let _ = s1.write_all(r1.as_bytes());
            let (mut s2, _) = listener.accept().unwrap();
            let _ = s2.read(&mut buf);
            let r2 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 10\r\n\r\n[{\"id\":2}]";
            let _ = s2.write_all(r2.as_bytes());
        });

        let api_base = format!("http://127.0.0.1:{port}");
        let mut client = UreqReleaseGithubClient::new(
            api_base.clone(),
            api_base,
            "org/repo".into(),
            Some(Zeroizing::new("TOKEN".into())),
        );
        let items = client.get_paginated("releases").unwrap();
        let _ = t.join();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["id"], json!(1));
        assert_eq!(items[1]["id"], json!(2));
    }

    #[test]
    fn validate_trusted_tix_and_origin_enforces_abs_path_and_scheme() {
        assert!(
            validate_trusted_tix_and_origin(Path::new("tix"), "https://tix.example", false)
                .is_err()
        );
        assert!(
            validate_trusted_tix_and_origin(Path::new("/bin/tix"), "http://tix.example", false)
                .is_err()
        );
        assert!(
            validate_trusted_tix_and_origin(Path::new("/bin/tix"), "http://tix.example", true)
                .is_err()
        );
        assert!(
            validate_trusted_tix_and_origin(Path::new("/bin/tix"), "http://127.0.0.1:8080", false)
                .is_err()
        );
        assert!(
            validate_trusted_tix_and_origin(Path::new("/bin/tix"), "http://127.0.0.1:8080", true)
                .is_ok()
        );
        assert!(
            validate_trusted_tix_and_origin(
                Path::new("/bin/tix"),
                "https://tix.example:8443",
                false
            )
            .is_ok()
        );
        assert!(
            validate_trusted_tix_and_origin(
                Path::new("/bin/tix"),
                "https://user:pass@tix.example",
                false
            )
            .is_err()
        );
        assert!(
            validate_trusted_tix_and_origin(
                Path::new("/bin/tix"),
                "https://tix.example/extra",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn parse_required_string_list_fails_closed() {
        assert!(parse_required_string_list(&json!({}), "existing_check_names").is_err());
        assert!(
            parse_required_string_list(
                &json!({"existing_check_names": null}),
                "existing_check_names"
            )
            .is_err()
        );
        assert!(
            parse_required_string_list(
                &json!({"existing_check_names": "Phase checks / smoke"}),
                "existing_check_names"
            )
            .is_err()
        );
        assert!(
            parse_required_string_list(
                &json!({"existing_check_names": ["ok", 42]}),
                "existing_check_names"
            )
            .is_err()
        );
        assert_eq!(
            parse_required_string_list(
                &json!({"existing_check_names": ["a", "b"]}),
                "existing_check_names"
            )
            .unwrap(),
            vec!["a".to_owned(), "b".to_owned()]
        );
    }

    #[test]
    fn check_tix_output_complete_refuses_truncated_output() {
        use tixology_ci_ops::process::ProcessOutput;
        let trunc = ProcessOutput {
            status: 0,
            stdout: b"partial".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            truncated: true,
        };
        assert_eq!(
            check_tix_output_complete(&trunc).unwrap_err().code,
            "refused"
        );
        let ok = ProcessOutput {
            status: 0,
            stdout: b"full".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            truncated: false,
        };
        assert!(check_tix_output_complete(&ok).is_ok());
    }

    #[test]
    fn validate_same_origin_handles_path_prefixed_api_base_without_duplication() {
        let got = validate_same_origin(
            "https://ghe.example.com/api/v3/repos/o/r/pulls?page=2",
            "https://ghe.example.com/api/v3",
        )
        .unwrap();
        assert_eq!(got, "https://ghe.example.com/api/v3/repos/o/r/pulls?page=2");

        // Trailing slash on api_base must also not duplicate prefix.
        let got_slash = validate_same_origin(
            "https://ghe.example.com/api/v3/repos/o/r/pulls?page=3",
            "https://ghe.example.com/api/v3/",
        )
        .unwrap();
        assert_eq!(
            got_slash,
            "https://ghe.example.com/api/v3/repos/o/r/pulls?page=3"
        );

        // Escape outside path-prefix must be refused.
        assert!(
            validate_same_origin(
                "https://ghe.example.com/other/repos/o/r/pulls?page=2",
                "https://ghe.example.com/api/v3",
            )
            .is_err()
        );
        // Cross-origin and userinfo must be refused.
        assert!(
            validate_same_origin(
                "https://evil.example.com/api/v3/repos/o/r/pulls?page=2",
                "https://ghe.example.com/api/v3",
            )
            .is_err()
        );
        assert!(
            validate_same_origin(
                "https://user:pass@ghe.example.com/api/v3/repos/o/r/pulls?page=2",
                "https://ghe.example.com/api/v3",
            )
            .is_err()
        );
        // Non-prefixed api_base works normally.
        let plain = validate_same_origin(
            "https://api.github.com/repos/o/r/releases?page=2",
            "https://api.github.com",
        )
        .unwrap();
        assert_eq!(plain, "https://api.github.com/repos/o/r/releases?page=2");
        // Prefix boundary: /api/v30 must NOT match /api/v3.
        assert!(
            validate_same_origin(
                "https://ghe.example.com/api/v30/repos/o/r",
                "https://ghe.example.com/api/v3",
            )
            .is_err()
        );
    }

    #[test]
    fn parse_compare_logs_input_rejects_missing_and_wrong_type_fields() {
        let log = "native signed read n=10 p95=1 ms\n";
        let sha = sha256_hex(log.as_bytes());
        let md = "### profile at `aaa` \u{2014} success\n\n    native signed read n=10 p95=1 ms\n";
        let valid = json!({
            "suite": "profile",
            "revision": "aaa",
            "attempt": 1,
            "outcome": "success",
            "github_log": log,
            "github_result_md": md,
            "artifact_name": "phase-profile-1",
            "retention_days": 30,
            "artifact_suite_log": log,
            "artifact_result_md": md,
            "tix_archive_complete": true,
            "tix_archive_sha256": sha,
            "tix_archive_bytes": log,
        });
        assert!(parse_compare_logs_input(&valid).is_ok());

        for field in [
            "suite",
            "revision",
            "attempt",
            "outcome",
            "github_log",
            "github_result_md",
            "artifact_name",
            "retention_days",
            "artifact_suite_log",
            "artifact_result_md",
            "tix_archive_complete",
            "tix_archive_sha256",
            "tix_archive_bytes",
        ] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                parse_compare_logs_input(&missing).is_err(),
                "missing field {field} must be rejected"
            );
        }

        // Absent fields must NOT silently match empty-string hash.
        let empty_sha = sha256_hex(b"");
        let empty_exploit = json!({
            "tix_archive_complete": true,
            "tix_archive_sha256": empty_sha,
        });
        assert!(parse_compare_logs_input(&empty_exploit).is_err());

        // Non-string error_tail element must be rejected.
        let mut bad_tail = valid.clone();
        bad_tail["error_tail"] = json!(["ok", 42]);
        assert!(parse_compare_logs_input(&bad_tail).is_err());
    }

    #[test]
    fn review_fix_resolve_is_config_driven_for_multiple_harnesses() {
        let cfg = repo_root().join(".tixology/config.toml");
        execute_review_fix_cmd(&ReviewFixCmd::Resolve {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
            max_slots: None,
            max_retries: None,
            base_branch: None,
        })
        .expect("default review-fix resolve must succeed");

        execute_review_fix_cmd(&ReviewFixCmd::Resolve {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: Some("agy".into()),
            placement: Some("local".into()),
            model: Some("neon".into()),
            args: Vec::new(),
            profile: None,
            preset: None,
            max_slots: Some(2),
            max_retries: Some(4),
            base_branch: Some("origin/main".into()),
        })
        .expect("agy review-fix resolve with --max-slots must succeed");

        // N4: ledger-status reads max_retries from config when omitted.
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("ledger");
        fs::create_dir(&state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        execute_review_fix_cmd(&ReviewFixCmd::LedgerStatus {
            state_dir,
            config: Some(cfg),
            overlay: None,
            no_overlay: true,
            max_retries: None,
        })
        .expect("ledger-status should read max_retries from config");
    }

    #[test]
    fn review_fix_classify_owns_changes_requested_and_acceptance_invalidated() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("snap.json");
        for (snap_json, expected) in [
            (
                json!({
                    "task_id": "t-1",
                    "state": "requeued",
                    "requeue_reason": "changes_requested"
                }),
                tixology_ci_ops::review_fix::TicketOwnership::OwnedByReviewFix {
                    used_interim_signal: false,
                },
            ),
            (
                json!({
                    "task_id": "t-2",
                    "state": "requeued",
                    "requeue_reason": "acceptance_invalidated"
                }),
                tixology_ci_ops::review_fix::TicketOwnership::OwnedByReviewFix {
                    used_interim_signal: false,
                },
            ),
            (
                json!({
                    "task_id": "t-3",
                    "state": "requeued",
                    "requeue_reason": "resumed"
                }),
                tixology_ci_ops::review_fix::TicketOwnership::NotOwned {
                    owner_role: "builder",
                },
            ),
            (
                json!({
                    "task_id": "t-4",
                    "state": "accepted"
                }),
                tixology_ci_ops::review_fix::TicketOwnership::NotOwned {
                    owner_role: "detached-integrator",
                },
            ),
        ] {
            let raw = serde_json::to_vec(&snap_json).unwrap();
            fs::write(&file, &raw).unwrap();
            let parsed: TicketSnapshot = serde_json::from_slice(&raw).unwrap();
            // S10: assert exact ownership role, not just Ok(())
            assert_eq!(classify_ticket_ownership(&parsed), expected);
            execute_review_fix_cmd(&ReviewFixCmd::Classify {
                input: file.clone(),
            })
            .expect("classify CLI command must succeed");
        }
    }

    #[test]
    fn review_fix_verify_verdict_enforces_distinct_signer_and_head_binding() {
        let tmp = tempfile::tempdir().unwrap();
        let reviewer_secret = format!("{:064x}", 21);
        let fixer_secret = format!("{:064x}", 22);
        let reviewer_pub = tixology_identity::public_key(&reviewer_secret).unwrap();
        let fixer_pub = tixology_identity::public_key(&fixer_secret).unwrap();
        let reviewer_npub = {
            let hrp = bech32::Hrp::parse("npub").unwrap();
            let raw = hex::decode(&reviewer_pub).unwrap();
            bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
        };
        let head = "d".repeat(40);
        let rec: ReviewRecord = serde_json::from_value(json!({
            "schema_version": 1,
            "project": "tixology",
            "ticket": "task-rf",
            "revision": 1,
            "request_id": "req-rf",
            "request_sha256": "a".repeat(64),
            "check_id": "review",
            "run_id": "b".repeat(64),
            "attempt": 1,
            "repository": "Epiphytic/tixology",
            "pr": 100,
            "base": "c".repeat(40),
            "head": head,
            "diff_sha256": "e".repeat(64),
            "prompt_sha256": "f".repeat(64),
            "verdict": "changes_requested",
            "summary": "Fix boundary",
            "blocking": 0,
            "advisory": 0,
            "findings": [],
            "invocation": {
                "plugin_id": "claude",
                "plugin_kind": "harness",
                "plugin_version": "0.1.0",
                "config_digest": "1".repeat(64),
                "harness": "claude",
                "harness_version": "0.1.0",
                "model": "opus",
                "mode": "auto",
                "placement": "local",
                "executable": "claude",
                "args": [],
                "launch_plan_digest": "2".repeat(64),
                "source_commit": head
            }
        }))
        .unwrap();
        let env = sign_review_record_deterministic(&reviewer_secret, &rec).unwrap();
        let env_path = tmp.path().join("verdict.dsse.json");
        fs::write(&env_path, &env).unwrap();

        execute_review_fix_cmd(&ReviewFixCmd::VerifyVerdict {
            envelope: env_path.clone(),
            reviewer_pubkey: reviewer_pub.clone(),
            fixer_pubkey: fixer_pub.clone(),
            project: "tixology".into(),
            repository: "Epiphytic/tixology".into(),
            pr: 100,
            revision: 1,
            handoff_operation_id: "req-rf".into(),
            task: "task-rf".into(),
            head: head.clone(),
        })
        .expect("distinct reviewer verdict must verify");

        // B3: Self-approval refused for identical hex, uppercase hex, AND matching npub!
        for bad_fixer in [
            reviewer_pub.clone(),
            reviewer_pub.to_ascii_uppercase(),
            reviewer_npub,
        ] {
            assert_eq!(
                execute_review_fix_cmd(&ReviewFixCmd::VerifyVerdict {
                    envelope: env_path.clone(),
                    reviewer_pubkey: reviewer_pub.clone(),
                    fixer_pubkey: bad_fixer.clone(),
                    project: "tixology".into(),
                    repository: "Epiphytic/tixology".into(),
                    pr: 100,
                    revision: 1,
                    handoff_operation_id: "req-rf".into(),
                    task: "task-rf".into(),
                    head: head.clone(),
                })
                .unwrap_err()
                .0,
                2,
                "fixer key {bad_fixer} must be rejected"
            );
        }

        // B5: mismatched project/repository/pr must fail
        assert_eq!(
            execute_review_fix_cmd(&ReviewFixCmd::VerifyVerdict {
                envelope: env_path,
                reviewer_pubkey: reviewer_pub,
                fixer_pubkey: fixer_pub,
                project: "other-project".into(),
                repository: "Epiphytic/tixology".into(),
                pr: 100,
                revision: 1,
                handoff_operation_id: "req-rf".into(),
                task: "task-rf".into(),
                head,
            })
            .unwrap_err()
            .0,
            2
        );
    }

    #[test]
    fn review_fix_verify_grants_enforces_spec_only_suggest() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("grants.json");
        fs::write(
            &path,
            serde_json::to_vec(&json!([
                {"tree": "task", "branch": "/task/aaf/", "actions": ["read", "claim"]},
                {"tree": "spec", "branch": "/spec/repository/", "actions": ["read", "suggest"]},
                {"tree": "history", "branch": "/history/repository/", "actions": ["read"]}
            ]))
            .unwrap(),
        )
        .unwrap();
        execute_review_fix_cmd(&ReviewFixCmd::VerifyGrants {
            grants: path.clone(),
        })
        .expect("exact AAF-01 grants must pass");

        fs::write(
            &path,
            serde_json::to_vec(&json!([
                {"tree": "task", "branch": "/task/aaf/", "actions": ["read", "claim"]},
                {"tree": "history", "branch": "/history/repository/", "actions": ["read", "suggest"]}
            ]))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            execute_review_fix_cmd(&ReviewFixCmd::VerifyGrants {
                grants: path.clone(),
            })
            .unwrap_err()
            .0,
            2
        );

        // S5: bare /task/ rejected through CLI too
        fs::write(
            &path,
            serde_json::to_vec(&json!([
                {"tree": "task", "branch": "/task/", "actions": ["read", "claim"]}
            ]))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            execute_review_fix_cmd(&ReviewFixCmd::VerifyGrants { grants: path })
                .unwrap_err()
                .0,
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn review_fix_tick_runs_end_to_end_with_real_git_ledger_fixer_and_mock_http() {
        use std::io::{BufRead, BufReader, Write as _};
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use std::sync::{Arc, Mutex};

        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("origin.git");
        let repo = tmp.path().join("repo");
        let wt_root = tmp.path().join("wt");
        let state_dir = tmp.path().join("ledger");
        fs::create_dir(&bare).unwrap();
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let git = |dir: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(dir)
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&bare, &["init", "--bare", "-b", "main"]);
        git(
            tmp.path(),
            &["clone", bare.to_str().unwrap(), repo.to_str().unwrap()],
        );
        fs::write(repo.join("base.txt"), "base\n").unwrap();
        git(&repo, &["add", "base.txt"]);
        git(&repo, &["commit", "-m", "init"]);
        git(&repo, &["push", "-u", "origin", "main"]);
        git(&repo, &["checkout", "-b", "feat"]);
        fs::write(repo.join("feat.txt"), "v1\n").unwrap();
        git(&repo, &["add", "feat.txt"]);
        git(&repo, &["commit", "-m", "feat"]);
        git(&repo, &["checkout", "main"]);

        // Real executable fake fixer script that commits a fix in the isolated worktree.
        let fixer_script = tmp.path().join("fake-fixer.sh");
        fs::write(
            &fixer_script,
            "#!/bin/sh\nset -e\ncat >/dev/null\necho fixed >> feat.txt\ngit add feat.txt\ngit -c commit.gpgsign=false -c user.name=Fixer -c user.email=fixer@example.invalid commit -m fix >/dev/null\necho 'applied fix'\n",
        )
        .unwrap();
        fs::set_permissions(&fixer_script, fs::Permissions::from_mode(0o755)).unwrap();

        // Real loopback mock HTTP server for AAF-05 broker + AAF-03 handoff.
        // Verifies NIP-98 Authorization header, bundle SHA-256, and `git bundle verify`!
        let reviewer_secret = format!("{:064x}", 31);
        let fixer_secret = format!("{:064x}", 32);
        let integrator_secret = format!("{:064x}", 33);
        let issuer_secret = format!("{:064x}", 34);
        let reviewer_pub = tixology_identity::public_key(&reviewer_secret).unwrap();
        let fixer_pub = tixology_identity::public_key(&fixer_secret).unwrap();
        let integrator_pub = tixology_identity::public_key(&integrator_secret).unwrap();
        let issuer_pub = tixology_identity::public_key(&issuer_secret).unwrap();
        let to_npub = |hex_pk: &str| {
            let hrp = bech32::Hrp::parse("npub").unwrap();
            let raw = hex::decode(hex_pk).unwrap();
            bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
        };

        let fixer_key_file = tmp.path().join("fixer.key");
        fs::write(&fixer_key_file, &fixer_secret).unwrap();
        fs::set_permissions(&fixer_key_file, fs::Permissions::from_mode(0o600)).unwrap();

        let reviewer_key_file = tmp.path().join("reviewer.key");
        fs::write(&reviewer_key_file, &reviewer_secret).unwrap();
        fs::set_permissions(&reviewer_key_file, fs::Permissions::from_mode(0o600)).unwrap();

        let enrollment_path = tmp.path().join("enrollment.json");
        fs::write(
            &enrollment_path,
            serde_json::to_vec(&json!({
                "id": "rf-e2e",
                "project": "tixology",
                "audience": "tix-dev",
                "fixer_npub": to_npub(&fixer_pub),
                "reviewer_npub": to_npub(&reviewer_pub),
                "issuer_npub": to_npub(&issuer_pub),
                "integrator_npub": to_npub(&integrator_pub),
                "capacity": 1,
                "max_retries": 3,
            }))
            .unwrap(),
        )
        .unwrap();

        // Copy real docs/ontology/ into the temp repo so NB1 (37k lines) cannot regress!
        let copy_dir = |src: &Path, dst: &Path| {
            fs::create_dir_all(dst).unwrap();
            for entry in fs::read_dir(src).unwrap() {
                let e = entry.unwrap();
                let sp = e.path();
                let dp = dst.join(e.file_name());
                if sp.is_dir() {
                    fs::create_dir_all(&dp).unwrap();
                    for sub in fs::read_dir(&sp).unwrap() {
                        let se = sub.unwrap();
                        if se.path().is_file() {
                            fs::copy(se.path(), dp.join(se.file_name())).unwrap();
                        }
                    }
                } else if sp.is_file() {
                    fs::copy(&sp, &dp).unwrap();
                }
            }
        };
        copy_dir(
            &repo_root().join("docs/ontology"),
            &repo.join("docs/ontology"),
        );
        git(&repo, &["checkout", "feat"]);
        git(&repo, &["add", "docs/ontology"]);
        git(&repo, &["commit", "-m", "include real repo ontology"]);
        let feat_head = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["checkout", "main"]);
        // Also seed bare origin with feat_head so `git bundle verify` in bare repo verifies incremental bundle!
        git(&repo, &["push", "origin", "feat"]);

        let bare_for_verify = bare.clone();
        let expected_fixer_pub = fixer_pub.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let seen_routes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen_routes);
        let server_url = base_url.clone();
        let server_thread = std::thread::spawn(move || {
            use base64::Engine as _;
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let parts: Vec<&str> = request_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("").to_owned();
                let path = parts.get(1).copied().unwrap_or("").to_owned();
                let mut content_len = 0usize;
                let mut auth_header = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                    if lower.starts_with("authorization:") {
                        auth_header = line.split_once(':').unwrap().1.trim().to_owned();
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body).unwrap();
                }
                // NB3: verify NIP-98 Authorization header matches derived fixer key!
                assert!(
                    !auth_header.is_empty(),
                    "missing Authorization header on {path}"
                );
                let full_url = format!("{server_url}{path}");
                let verified = tixology_identity::verify(
                    &auth_header,
                    &full_url,
                    &method,
                    &body,
                    now_unix_secs(),
                )
                .expect("NIP-98 signature must verify");
                assert_eq!(verified.principal, expected_fixer_pub);

                let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let resp_json = match path.as_str() {
                    "/v1/push" => {
                        // NB2: verify bundle SHA-256 and `git bundle verify` in bare origin!
                        let b64 = req_json["bundle_base64"].as_str().expect("bundle_base64");
                        let expected_sha =
                            req_json["bundle_sha256"].as_str().expect("bundle_sha256");
                        let bundle_bytes = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .expect("valid base64 bundle");
                        assert_eq!(sha256_hex(&bundle_bytes), expected_sha);
                        let bdir = tempfile::tempdir().unwrap();
                        let bpath = bdir.path().join("rx.bundle");
                        fs::write(&bpath, &bundle_bytes).unwrap();
                        let verify = Command::new("git")
                            .current_dir(&bare_for_verify)
                            .args(["bundle", "verify", bpath.to_str().unwrap()])
                            .env("GIT_CONFIG_NOSYSTEM", "1")
                            .env("GIT_CONFIG_GLOBAL", "/dev/null")
                            .output()
                            .unwrap();
                        assert!(
                            verify.status.success(),
                            "received bundle failed verification: {}",
                            String::from_utf8_lossy(&verify.stderr)
                        );
                        json!({
                            "confirmed": true,
                            "object_stored": true,
                            "head": req_json.get("head").cloned().unwrap_or(Value::Null),
                        })
                    }
                    "/v1/pulls/upsert" => json!({
                        "pr_number": 77,
                        "url": "https://github.com/Epiphytic/tixology/pull/77",
                        "head": req_json.get("head").cloned().unwrap_or(Value::Null),
                    }),
                    "/v1/review-handoff/resubmit" => {
                        json!({"resubmit_operation_id": "resub-e2e-1"})
                    }
                    _ => json!({"error": "unexpected"}),
                };
                seen_bg.lock().unwrap().push((path, req_json));
                let resp_bytes = serde_json::to_vec(&resp_json).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&resp_bytes).unwrap();
            }
        });

        let task_id = "plan-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df";
        let rec: ReviewRecord = serde_json::from_value(json!({
            "schema_version": 1,
            "project": "tixology",
            "ticket": task_id,
            "revision": 1,
            "request_id": "req-e2e-1",
            "request_sha256": "a".repeat(64),
            "check_id": "review",
            "run_id": "b".repeat(64),
            "attempt": 1,
            "repository": "Epiphytic/tixology",
            "pr": 77,
            "base": "c".repeat(40),
            "head": feat_head,
            "diff_sha256": "e".repeat(64),
            "prompt_sha256": "f".repeat(64),
            "verdict": "changes_requested",
            "summary": "Fix e2e finding",
            "blocking": 0,
            "advisory": 0,
            "findings": [],
            "invocation": {
                "plugin_id": "claude",
                "plugin_kind": "harness",
                "plugin_version": "0.1.0",
                "config_digest": "1".repeat(64),
                "harness": "claude",
                "harness_version": "0.1.0",
                "model": "opus",
                "mode": "auto",
                "placement": "local",
                "executable": "claude",
                "args": [],
                "launch_plan_digest": "2".repeat(64),
                "source_commit": feat_head
            }
        }))
        .unwrap();
        let env_bytes = sign_review_record_deterministic(&reviewer_secret, &rec).unwrap();

        let grants_path = tmp.path().join("grants.json");
        fs::write(
            &grants_path,
            serde_json::to_vec(&json!([
                {"tree": "task", "branch": "/task/aaf/", "actions": ["read", "claim"]},
                {"tree": "spec", "branch": "/spec/repository/", "actions": ["read", "suggest"]},
                {"tree": "history", "branch": "/history/repository/", "actions": ["read"]}
            ]))
            .unwrap(),
        )
        .unwrap();

        let item_path = tmp.path().join("item.json");
        let item = ReviewFixWorkItem {
            snapshot: TicketSnapshot {
                task_id: task_id.into(),
                state: "requeued".into(),
                requeue_reason: Some(tixology_ci_ops::review_fix::RequeueReason::ChangesRequested),
                reviewer: Some(reviewer_pub.clone()),
                builder_feedback: Some("Please append fixed".into()),
            },
            handoff_operation_id: "req-e2e-1".into(),
            repository: "Epiphytic/tixology".into(),
            revision: 1,
            artifact_head: feat_head.clone(),
            branch: "feat".into(),
            pr_number: Some(77),
            signed_verdict_envelope: env_bytes,
            now_secs: 1_798_209_000,
        };
        fs::write(&item_path, serde_json::to_vec(&item).unwrap()).unwrap();

        let cfg = repo_root().join(".tixology/config.toml");

        // NB3: mismatched --key-file (reviewer key vs --fixer-pubkey) MUST fail closed!
        let bad_key_err = execute_review_fix_cmd(&ReviewFixCmd::Tick {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
            max_slots: None,
            max_retries: None,
            base_branch: None,
            state_dir: state_dir.clone(),
            repo_root: repo.clone(),
            worktree_root: wt_root.clone(),
            work_item: item_path.clone(),
            grants: grants_path.clone(),
            enrollment: Some(enrollment_path.clone()),
            project: Some("tixology".into()),
            reviewer_pubkey: reviewer_pub.clone(),
            fixer_pubkey: fixer_pub.clone(),
            key_file: Some(reviewer_key_file),
            broker_endpoint: Some(base_url.clone()),
            handoff_endpoint: Some(base_url.clone()),
            allow_loopback_http: true,
            fixer_executable: Some(fixer_script.to_str().unwrap().to_owned()),
            verify_cmd: vec!["true".into()],
            ontology_cmd: vec!["true".into()],
            lean_drift_cmd: vec!["true".into()],
            redact_envs: Vec::new(),
            timeout_seconds: 30,
            recover_abandoned: false,
        })
        .unwrap_err();
        assert_eq!(bad_key_err.0, 2);
        assert!(bad_key_err.1.contains("signer_key_mismatch"));

        // NB4: missing --lean-drift-cmd MUST fail closed with ontology_unconfigured!
        let no_lean_err = execute_review_fix_cmd(&ReviewFixCmd::Tick {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
            max_slots: None,
            max_retries: None,
            base_branch: None,
            state_dir: state_dir.clone(),
            repo_root: repo.clone(),
            worktree_root: wt_root.clone(),
            work_item: item_path.clone(),
            grants: grants_path.clone(),
            enrollment: Some(enrollment_path.clone()),
            project: Some("tixology".into()),
            reviewer_pubkey: reviewer_pub.clone(),
            fixer_pubkey: fixer_pub.clone(),
            key_file: Some(fixer_key_file.clone()),
            broker_endpoint: Some(base_url.clone()),
            handoff_endpoint: Some(base_url.clone()),
            allow_loopback_http: true,
            fixer_executable: Some(fixer_script.to_str().unwrap().to_owned()),
            verify_cmd: vec!["true".into()],
            ontology_cmd: vec!["true".into()],
            lean_drift_cmd: Vec::new(),
            redact_envs: Vec::new(),
            timeout_seconds: 30,
            recover_abandoned: false,
        })
        .unwrap_err();
        assert_eq!(no_lean_err.0, 2);
        assert!(no_lean_err.1.contains("ontology_unconfigured"));

        let tick_cmd = ReviewFixCmd::Tick {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
            max_slots: None,
            max_retries: None,
            base_branch: None,
            state_dir: state_dir.clone(),
            repo_root: repo.clone(),
            worktree_root: wt_root,
            work_item: item_path.clone(),
            grants: grants_path.clone(),
            enrollment: Some(enrollment_path.clone()),
            project: Some("tixology".into()),
            reviewer_pubkey: reviewer_pub.clone(),
            fixer_pubkey: fixer_pub.clone(),
            key_file: Some(fixer_key_file.clone()),
            broker_endpoint: Some(base_url.clone()),
            handoff_endpoint: Some(base_url),
            allow_loopback_http: true,
            fixer_executable: Some(fixer_script.to_str().unwrap().to_owned()),
            verify_cmd: vec!["true".into()],
            ontology_cmd: vec!["true".into()],
            lean_drift_cmd: vec!["true".into()],
            redact_envs: Vec::new(),
            timeout_seconds: 30,
            recover_abandoned: false,
        };

        execute_review_fix_cmd(&tick_cmd).expect("e2e review-fix tick must succeed");
        server_thread.join().unwrap();

        // Replay must succeed idempotently with zero extra HTTP calls (server already exited).
        execute_review_fix_cmd(&tick_cmd).expect("replayed tick must succeed idempotently");

        // Verify broker/handoff HTTP requests matched the new commit SHA (not feat_head).
        let routes = seen_routes.lock().unwrap();
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].0, "/v1/push");
        assert_eq!(routes[1].0, "/v1/pulls/upsert");
        assert_eq!(routes[2].0, "/v1/review-handoff/resubmit");
        let pushed_head = routes[0].1["head"].as_str().unwrap();
        assert_ne!(pushed_head, feat_head);
        assert_eq!(
            routes[0].1["expected_old_head"].as_str().unwrap(),
            feat_head
        );
        assert_eq!(routes[1].1["head"].as_str().unwrap(), pushed_head);
        assert_eq!(routes[2].1["new_head"].as_str().unwrap(), pushed_head);

        // Verify original feat branch was NOT overwritten or deleted (B7).
        assert_eq!(git(&repo, &["rev-parse", "refs/heads/feat"]), feat_head);
        // Verify no leftover linked worktree or rf/* branch.
        assert_eq!(git(&repo, &["worktree", "list"]).lines().count(), 1);
        assert!(git(&repo, &["branch", "--list", "rf/*"]).is_empty());

        // Verify on-disk durable RetryLedger has 0600 file perms and completed == 1.
        let ledger_file = state_dir.join("review-fix-ledger.json");
        let meta = fs::symlink_metadata(&ledger_file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let ledger = tixology_agentd::review_fix::RetryLedger::open(&state_dir, 3).unwrap();
        assert_eq!(ledger.summary().unwrap().completed, 1);

        // NS9: unconfigured broker returns honest structured error BEFORE reserving/launching.
        let unconf_state_dir = tmp.path().join("ledger-unconf");
        fs::create_dir(&unconf_state_dir).unwrap();
        fs::set_permissions(&unconf_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let unconf_err = execute_review_fix_cmd(&ReviewFixCmd::Tick {
            config: Some(cfg),
            overlay: None,
            no_overlay: true,
            harness: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
            max_slots: None,
            max_retries: None,
            base_branch: None,
            state_dir: unconf_state_dir.clone(),
            repo_root: repo,
            worktree_root: tmp.path().join("wt2"),
            work_item: item_path,
            grants: grants_path,
            enrollment: Some(enrollment_path),
            project: Some("tixology".into()),
            reviewer_pubkey: reviewer_pub,
            fixer_pubkey: fixer_pub,
            key_file: Some(fixer_key_file),
            broker_endpoint: None,
            handoff_endpoint: None,
            allow_loopback_http: false,
            fixer_executable: Some(fixer_script.to_str().unwrap().to_owned()),
            verify_cmd: vec!["true".into()],
            ontology_cmd: vec!["true".into()],
            lean_drift_cmd: vec!["true".into()],
            redact_envs: Vec::new(),
            timeout_seconds: 30,
            recover_abandoned: false,
        })
        .unwrap_err();
        assert_eq!(unconf_err.0, 2);
        assert!(
            unconf_err.1.contains("broker_unconfigured"),
            "unexpected error: {unconf_err:?}"
        );
        // Ledger must have 0 records because broker check failed BEFORE reserving!
        let unconf_ledger =
            tixology_agentd::review_fix::RetryLedger::open(&unconf_state_dir, 3).unwrap();
        assert_eq!(unconf_ledger.summary().unwrap().total_records, 0);
    }

    #[cfg(unix)]
    #[test]
    fn sf3_sf5_bundle_handles_amend_via_merge_base_and_detached_head() {
        use std::process::Command;
        use tixology_ci_ops::review_fix::WorktreeManager;

        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("origin.git");
        let repo = tmp.path().join("repo");
        fs::create_dir(&bare).unwrap();
        let git = |dir: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(dir)
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&bare, &["init", "--bare", "-b", "main"]);
        git(
            tmp.path(),
            &["clone", bare.to_str().unwrap(), repo.to_str().unwrap()],
        );
        fs::write(repo.join("base.txt"), "base\n").unwrap();
        git(&repo, &["add", "base.txt"]);
        git(&repo, &["commit", "-m", "base"]);
        git(&repo, &["push", "-u", "origin", "main"]);
        git(&repo, &["checkout", "-b", "feat"]);
        fs::write(repo.join("feat.txt"), "v1\n").unwrap();
        git(&repo, &["add", "feat.txt"]);
        git(&repo, &["commit", "-m", "feat"]);
        let initial_head = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["push", "origin", "feat"]);

        let wt_mgr = LocalGitWorktreeManager::new(repo.clone(), tmp.path().join("wt")).unwrap();

        // SF3: Amended commit (initial_head is NOT an ancestor of amended_head)
        // must produce an incremental merge-base bundle that verifies in bare origin!
        let wt_amend = wt_mgr
            .create_worktree("t-amend", &initial_head, "feat")
            .unwrap();
        fs::write(wt_amend.path.join("feat.txt"), "v2-amended\n").unwrap();
        git(&wt_amend.path, &["add", "feat.txt"]);
        git(&wt_amend.path, &["commit", "--amend", "-m", "feat amended"]);
        let amended_head = git(&wt_amend.path, &["rev-parse", "HEAD"]);
        let amend_bundle =
            HttpPrBrokerClient::create_verified_bundle(&wt_amend, &amended_head).unwrap();
        assert!(amend_bundle.len() < 16 * 1024 * 1024);
        let bpath = tmp.path().join("amend.bundle");
        fs::write(&bpath, &amend_bundle).unwrap();
        git(&bare, &["bundle", "verify", bpath.to_str().unwrap()]);
        wt_mgr.cleanup_worktree(&wt_amend).unwrap();

        // SF5: Detached HEAD commit must sync refs/heads/rf/* before bundling so
        // the preserved branch ref always contains the fix commit!
        let wt_det = wt_mgr
            .create_worktree("t-det", &initial_head, "feat")
            .unwrap();
        let rf_branch = wt_det.created_branch.clone().unwrap();
        git(&wt_det.path, &["checkout", "--detach"]);
        fs::write(wt_det.path.join("detached.txt"), "fix\n").unwrap();
        git(&wt_det.path, &["add", "detached.txt"]);
        git(&wt_det.path, &["commit", "-m", "detached fix"]);
        let det_head = git(&wt_det.path, &["rev-parse", "HEAD"]);
        assert_ne!(
            git(&repo, &["rev-parse", &format!("refs/heads/{rf_branch}")]),
            det_head
        );
        let det_bundle = HttpPrBrokerClient::create_verified_bundle(&wt_det, &det_head).unwrap();
        assert_eq!(
            git(&repo, &["rev-parse", &format!("refs/heads/{rf_branch}")]),
            det_head
        );
        let dpath = tmp.path().join("det.bundle");
        fs::write(&dpath, &det_bundle).unwrap();
        git(&bare, &["bundle", "verify", dpath.to_str().unwrap()]);
        wt_mgr.cleanup_worktree(&wt_det).unwrap();
    }

    #[test]
    fn n2_interrupted_retire_with_disposition_op_id_triggers_partial_resume() {
        let mut cp = tixology_agentd::detached_integrator::StepCheckpoints::default();
        assert!(!has_partial_integrator_checkpoints(&cp));
        cp.disposition_operation_id = Some("int-ret-abc".to_owned());
        assert!(has_partial_integrator_checkpoints(&cp));
    }
}
