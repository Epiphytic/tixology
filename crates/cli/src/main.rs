mod access_request;
mod action_commands;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod activity_watch_files;
mod agent;
mod agent_cli;
mod artifact_links;
mod auth;
mod bounded_process;
mod chatgpt;
mod ci_commands;
mod ci_sign;
mod claim_commands;
mod cloud_cmd;
mod codex_release;
mod dashboard;
mod dashboard_invite;
mod detached_review_cli;
mod doctor;
mod execution_trace;
mod federation;
mod graph_check;
pub mod human_custody_platform;
mod human_home;
mod human_identity;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod human_identity_tests;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod human_listener;
mod init;
mod keystore;
mod knowledge;
mod lifecycle;
mod oidc;
mod passkey;
mod phase_register;
mod phase_retire;
mod project_status;
mod rdf_import;
mod rdf_preflight;
mod recovery_budget;
mod registry_sync;
mod retry;
mod role_help;
mod scope_config;
mod scoped_operation;
mod secrets_runtime;
mod session;
mod setup;
mod stale;
mod task_commands;
mod ticket_lint;
mod trace_report;
mod trace_store;
mod transcription;
mod watch_runtime;
mod worker_selection;
#[cfg(feature = "workflow-role-preview")]
mod workflow_build;
mod workflow_catalog;
mod workflow_dispatch;
#[cfg(feature = "workflow-role-preview")]
mod workflow_hold;
#[cfg(feature = "workflow-role-preview")]
mod workflow_integration;
#[cfg(feature = "workflow-role-preview")]
mod workflow_phase_coverage;
mod workflow_review;
mod workflow_status;
#[cfg(feature = "workflow-role-preview")]
mod workflow_task_authorization;
mod workload_tls;

use std::{
    env,
    error::Error,
    fs::File,
    io::{self, IsTerminal, Read, Seek, Write},
    path::Path,
    process::ExitCode,
    time::Duration,
};

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, parser::ValueSource};
use k256::schnorr::VerifyingKey;
use serde::Serialize;
use serde_json::{Value, json};
use tixology::{
    execution_capabilities::WorkerCapabilities,
    rdf::{packing::PackError, raw_sha256},
    validate_id, validate_path,
};
use tixology_identity::client::is_loopback;
use tixology_identity::jwt_principal;
use tungstenite::{Message, stream::MaybeTlsStream};
use ureq::{
    Agent,
    http::{self, Method, header::CONTENT_TYPE},
};
use url::{Host, Url};
use zeroize::Zeroizing;

use auth::Credentials;
use execution_trace::Clock;
use retry::{AttemptFailure, HttpResponse, http_bytes, http_transport_error, recover_http};
use trace_store::TraceKind;
use watch_runtime::{WatchSocket, connect_watch, watch};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type CliError = (u8, Box<dyn Error>);

use tixology::MAX_BODY_BYTES as MAX_BODY;

fn input_error(error: impl Into<Box<dyn Error>>) -> CliError {
    (2, error.into())
}

fn failure(error: impl Into<Box<dyn Error>>) -> CliError {
    (1, error.into())
}

fn unknown_outcome(error: impl std::fmt::Display) -> CliError {
    (3, format!("request outcome unknown: {error}").into())
}

fn check_principal(key: &str) -> Result<()> {
    const INVALID_KEY: &str = "expected a valid Nostr public key or a jwt: or spiffe: principal";
    if let Some(digest) = key
        .strip_prefix("jwt:")
        .or_else(|| key.strip_prefix("spiffe:"))
    {
        if digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Ok(());
        }
        return Err(INVALID_KEY.into());
    }
    let mut bytes = [0; 32];
    if key.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(INVALID_KEY.into());
    }
    hex::decode_to_slice(key, &mut bytes).map_err(|_| INVALID_KEY)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| INVALID_KEY)?;
    Ok(())
}

const CLI_VERSION: &str = match option_env!("TIX_RELEASE_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

fn parse_capability_map<T: serde::de::DeserializeOwned>(
    json: &str,
) -> std::result::Result<T, String> {
    if !json.trim_start().starts_with('{') {
        return Err("expected a JSON object of public capability labels".into());
    }
    serde_json::from_str(json).map_err(|error| error.to_string())
}

#[derive(Parser)]
#[command(
    name = env!("CARGO_BIN_NAME"),
    version = CLI_VERSION,
    about = "Send authenticated requests to a Tixology project",
    after_help = role_help::ROOT_GUIDE
)]
struct Options {
    /// Public HTTP(S) origin of the local server or Worker
    #[arg(long, global = true, env = "TIXOLOGY_ORIGIN")]
    origin: Option<String>,
    /// Use the named Cloudflare site and its default working signing profile
    #[arg(long, global = true, env = "TIXOLOGY_SITE")]
    site: Option<String>,
    /// Project ID
    #[arg(long, global = true, env = "TIXOLOGY_PROJECT")]
    project: Option<String>,
    /// Use a Nostr signing identity from native credential storage
    #[arg(long, global = true, env = "TIXOLOGY_PROFILE")]
    profile: Option<String>,
    /// Explicitly selected non-secret signer pointer
    #[arg(long, global = true, env = "TIXOLOGY_IDENTITY_FILE")]
    identity_file: Option<std::path::PathBuf>,
    /// Print structured execution diagnostics to standard error
    #[arg(long, global = true)]
    debug: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum WorkflowCommand {
    /// Manage the local workflow package catalog
    #[command(subcommand)]
    Catalog(workflow_catalog::Command),
    /// Validate a Turtle package locally (- for standard input)
    Validate { file: std::path::PathBuf },
    /// Manage workflow packages in the project
    #[command(subcommand)]
    Packages(WorkflowPackageCommand),
    /// Read the task's pinned workflow from the project
    Status { id: String },
    /// List the project's current workflow activations
    Activations,
    /// Activate a workflow package for new task pins
    Activate {
        workflow: String,
        /// Path to the exact approved qualification report for managed activation
        #[arg(long)]
        qualification_report: Option<std::path::PathBuf>,
        #[arg(long, value_parser = execution_trace::hex_id::<64>)]
        digest: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        expected_generation: u64,
        #[arg(long)]
        operation_key: String,
    },
    /// Block new explicit pins for a workflow
    Deactivate {
        workflow: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        expected_generation: u64,
        #[arg(long)]
        operation_key: String,
    },
    /// Accept a task and pin an explicit workflow package
    Accept {
        task: String,
        #[arg(long, value_parser = execution_trace::hex_id::<64>)]
        digest: String,
        #[arg(long)]
        enrollment_issuer: Option<String>,
        #[cfg(feature = "workflow-role-preview")]
        #[command(flatten)]
        target: workflow_integration::AcceptTarget,
    },
    /// Migrate a task to the active workflow package. The server checks stage eligibility.
    ///
    /// Schema 24 supports only the initial stage. Schema 25 also supports eligible
    /// tasks that completed intake before any builder enrollment grant is issued.
    Migrate {
        task: String,
        /// Current pin digest from workflow status
        #[arg(long, value_parser = execution_trace::hex_id::<64>)]
        from_digest: String,
        /// Target digest from workflow activations
        #[arg(long, value_parser = execution_trace::hex_id::<64>)]
        to_digest: String,
        /// Work revision from workflow status
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        work_revision: u64,
        /// Current stage IRI from workflow status. Migration keeps this stage.
        #[arg(long, value_name = "IRI")]
        state: String,
        /// Pin migration generation from workflow status (0 if absent)
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        migration_generation: u64,
        /// Target generation from workflow activations
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        activation_generation: u64,
        /// Reuse this key with identical input to recover a lost reply
        #[arg(long)]
        operation_key: String,
    },
    /// Approve an explicitly identified Git artifact after verifying its local commits
    Review(workflow_review::Args),
    /// Nominate an existing task-scoped hold controller grant
    #[cfg(feature = "workflow-role-preview")]
    HoldAuthority {
        #[arg(long)]
        task: String,
        #[arg(long)]
        grant: String,
    },
    /// Request, acknowledge, resume or inspect a builder hold
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    Hold(workflow_hold::Command),
    /// Start a leased build or dispatch its committed artifact
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    Build(workflow_build::Command),
    /// Request and decide optional pre-intake task authorization
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    TaskAuthorization(workflow_task_authorization::Command),
    /// Designate and record review coverage for a declared subset of phase children
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    PhaseCoverage(workflow_phase_coverage::Command),
    /// Verify and record scoped GitHub integration evidence
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    Integration(workflow_integration::IntegrationCommand),
}

#[derive(Subcommand)]
enum WorkflowPackageCommand {
    /// Admit a Turtle package to the project (- for standard input)
    Admit {
        #[arg(value_name = "FILE")]
        file: std::path::PathBuf,
    },
}

#[derive(clap::Args)]
struct RdfRetrievalPage {
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u8).range(1..=64))]
    page_size: u8,
    /// Resume the query with the same arguments
    #[arg(long)]
    cursor: Option<String>,
}

impl RdfRetrievalPage {
    fn request(self, operation: &str, mut body: Value) -> Request {
        body["page_size"] = json!(self.page_size);
        if let Some(cursor) = self.cursor {
            body["cursor"] = json!(cursor);
        }
        Request::post(format!("/imports/rdf-retrieval/{operation}"), body)
    }
}

#[derive(Subcommand)]
enum MirrorCommand {
    /// Read the RDF mirror state for a scope
    Status { scope: String },
    /// Request another attempt for the selected RDF mirror generation
    Retry {
        scope: String,
        /// Generation from mirror status
        #[arg(value_parser = execution_trace::hex_id::<64>)]
        generation: String,
    },
}

#[derive(Subcommand)]
enum PhaseCommand {
    /// List readable registered phases as JSON with .items and .next_after
    #[command(
        after_long_help = r#"List readable phase IDs and registered task paths. Continue using the returned .next_after ID.
  tix phase list --json | jq -r '.items[].id'
  tix phase list --json | jq -r '.items[] | [.id, .path] | @tsv'
  tix phase list --after release"#
    )]
    List {
        /// Print JSON (the default).
        #[arg(long)]
        json: bool,
        /// Continue after the returned phase ID
        #[arg(long)]
        after: Option<String>,
    },
    /// Create one task in an existing phase. An authorized acceptor then runs tix accept ID before claim.
    Append(task_commands::Append),
    /// Register a task path as a workflow phase
    Register(phase_register::Register),
    /// Retire a workflow phase
    Retire(phase_retire::Retire),
    /// Validate a versioned plan and print its proposed changes and digest
    Preview {
        /// Read the JSON plan from this file or standard input (-)
        file: std::path::PathBuf,
    },
    /// Create the reviewed phase and all its work in one transaction
    Apply {
        /// Read the JSON plan from this file or standard input (-)
        file: std::path::PathBuf,
        /// Require the exact digest returned by preview
        #[arg(long)]
        digest: String,
    },
    /// Report signed task counts, capacity and worker evidence
    #[command(
        after_help = r#"Find the registered phase ID and match the phase path to the ticket's canonical path.
  tix phase list --json | jq -r '.items[] | [.id, .path] | @tsv'
  tix list --phase PHASE --json --include-completed
  tix phase status PHASE --json | jq '[.visibility, .reason, .stages.build.ready]'
  Stages are keyed by build, review and integration. Null readiness means the state is unknown.
  tix read TASK
  tix graph dependencies --task TASK"#
    )]
    Status {
        /// Registered phase ID from tix phase list
        id: String,
        /// Print JSON (the default).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Sign a typed CI operation using a local native profile
    #[command(subcommand)]
    Ci(Box<ci_sign::Action>),
    /// Create one task and print the signed node receipt
    #[command(
        after_long_help = "Use tix add for a finding. For a batch in a new phase, use tix phase preview FILE followed by tix phase apply FILE --digest DIGEST. Use tix accept for ordinary admission or tix workflow accept for a pinned workflow."
    )]
    Create(task_commands::Create),
    /// Accept an ordinary task using the designated approval authority
    #[command(after_long_help = "Use tix workflow accept to admit work with a pinned workflow.")]
    Accept(task_commands::Accept),
    /// Set assigned priority on one or more exact task IDs
    #[command(
        after_long_help = "Reads all current versions before writing. Updates run in input order and stop on the first error. Earlier confirmed updates remain applied. JSON includes .items and .total."
    )]
    Priority(task_commands::Priority),
    /// Manage scoped Tix agents and the local listener service.
    Agent(Box<agent_cli::Agent>),
    /// Create, inspect, attach and resolve artifacts
    #[command(subcommand)]
    Artifact(Box<artifact_links::Command>),
    /// Coordinate transcription with a local-only adapter
    #[command(subcommand)]
    Transcription(transcription::Command),
    /// Diagnose CLI, plugin, signing session, and service compatibility
    Doctor(Box<doctor::OptionsDoctor>),
    /// Check the current role, revision and local readiness without taking work
    Preflight(doctor::preflight::Args),
    /// Capture a finding under an authorized parent
    ///
    /// A creation receipt records capture. Standalone tasks may be accepted automatically.
    /// For a phase task or pending policy, an authorized acceptor completes acceptance before claim.
    /// For a proposal receipt, have an authorized writer run tix approve PROPOSAL first.
    #[command(visible_aliases = ["report", "finding"])]
    Add(agent::add::CaptureArgs),
    /// Record or reopen a ticket resolution
    Resolve(agent::resolution::ResolveArgs),
    /// Defer acquisition of a ticket until an absolute time
    Defer(agent::deferral::Defer),
    /// End a ticket deferral early
    Undefer(agent::deferral::Update),
    /// Read scoped resolution history and replacement links
    Resolution { id: String },
    #[command(hide = true)]
    ActivityWatchFiles {
        root: std::path::PathBuf,
        #[arg(long)]
        git_dir: Option<std::path::PathBuf>,
    },
    /// Start a temporary signing session for a local command
    #[command(subcommand)]
    Session(session::Control),
    /// Run Codex with a local, profile-scoped signing session
    #[command(disable_help_flag = true)]
    Codex {
        #[arg(last = true, value_name = "CODEX_ARGS")]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Collect, inspect or delete checkout-scoped execution traces
    #[command(subcommand)]
    Trace(execution_trace::Control),
    /// Inspect task and phase dependencies and graph solvability
    #[command(
        subcommand,
        after_long_help = "To include completed tasks in dependencies, pass --include-completed."
    )]
    Graph(graph_check::Command),
    #[command(flatten)]
    Platform(PlatformCommand),
    /// Show effective signing scope and a verified assignment when available
    Context(agent::AssignmentArgs),
    /// Read the bound assignment or a tix selected by explicit ID
    Current(agent::AssignmentArgs),
    /// Diagnose stale work, bounded waits, and missing worker visibility
    Stale(stale::Options),
    /// Find applicable project knowledge or reread a source by ID
    #[command(
        subcommand_precedence_over_arg = true,
        args_conflicts_with_subcommands = true
    )]
    Knowledge(knowledge::Knowledge),
    /// Search readable project records by text
    Search(knowledge::Search),
    /// List readable tickets with filters and JSON fields .items and .total
    #[command(
        after_help = "--json response fields:\n  items        Readable tickets on this page.\n  next_cursor  Opaque token for the next page, or null on the last page.\n  total        Count of all readable matches before pagination, across all pages.\n\nPass next_cursor to --cursor with the same filters and signer. The count can change if the matching tickets change.\n  tix list --json | jq -r '.items[].id'"
    )]
    List(knowledge::List),
    /// Find ranked duplicate ticket candidates
    Duplicates(knowledge::Duplicates),
    /// Check readable tickets against issue type rules
    Lint(ticket_lint::Lint),
    /// Print a draft document for an issue type
    ///
    /// With --path, ask the selected project to preview its logical secret
    /// defaults. This signed request requires a signer authorized to write at
    /// the path. Inspect secret_references.effective in the returned draft.
    #[command(after_long_help = r#"Draft a task with no execution constraints.
  tix template task

Constrain a task by OS and allow either harness.
  tix template task --execution-requirements '{"host.os":"macos","harness":["codex","claude"]}'

Use public, case-sensitive labels. Standard keys are host.os, host.arch, harness,
llm, sandbox and network. Use a custom key such as project.renderer when the
project vocabulary permits it. Run tix eligibility-policy to read the vocabulary.
A string selects one label and an array lists alternatives for the key. A map
can contain up to 32 keys and each key can accept up to 16 labels.

Preview inherited secret references and add an explicit logical name.
  tix template task --path /task/release/pack/ --secret-reference registry-read

Use public names from the project's secret authoring policy. These examples
produce draft JSON. Use tix add to create a task."#)]
    Template(ticket_lint::Template),
    /// Print public worker capabilities for the local execution environment
    WorkerCapabilities {
        /// Add or override public labels with an explicit JSON capability map
        #[arg(long, value_name = "JSON", value_parser = parse_capability_map::<WorkerCapabilities>)]
        capabilities: Option<WorkerCapabilities>,
    },
    /// Read, validate against, or replace the project eligibility vocabulary
    #[command(args_conflicts_with_subcommands = true, disable_help_subcommand = true)]
    EligibilityPolicy {
        #[command(subcommand)]
        session: Option<worker_selection::Session>,
        /// Replacement policy JSON file or - for standard input
        #[arg(conflicts_with_all = ["rdf", "validate"])]
        file: Option<std::path::PathBuf>,
        /// Include the current vocabulary as Turtle in the JSON response
        #[arg(long, conflicts_with = "validate")]
        rdf: bool,
        /// Validate a JSON file with kind and labels fields for requirements or capabilities
        #[arg(long, value_name = "FILE")]
        validate: Option<std::path::PathBuf>,
    },
    /// Preview or apply a phase plan and inspect phase status
    #[command(subcommand)]
    Phase(PhaseCommand),
    /// Manage detached reviews and retained handoffs
    #[command(subcommand)]
    Review(Box<detached_review_cli::Command>),
    /// Find the history of a ticket, phase, file, component, or symbol
    History(knowledge::PreviousWork),
    /// Find decisions for a ticket, phase, file, component, or symbol
    Decisions(knowledge::PreviousWork),
    /// Record, read, and maintain scoped memory
    #[command(subcommand, disable_help_subcommand = true)]
    Learn(Box<knowledge::Learn>),
    /// Inspect workflows and review artifacts
    #[command(subcommand)]
    Workflow(WorkflowCommand),
    /// Synchronize signed content from a private registry
    #[command(subcommand)]
    Registry(registry_sync::Command),
    /// View a task subtree in a local browser
    Dashboard(dashboard::Args),
    /// Issue or cancel a read-only browser dashboard invitation
    #[command(subcommand)]
    DashboardInvite(dashboard_invite::Command),
    /// Show a compact read-only per-project status summary and dashboard link
    ProjectStatus(project_status::Args),
    /// Track worker processes and collect retired credentials
    #[command(subcommand)]
    Credentials(lifecycle::Command),
    /// Set up a local client or deploy a named Cloudflare site
    Init(init::InitArgs),
    /// Configure and deploy a Cloudflare site, then authorize its first epoch
    Setup(setup::SetupArgs),
    /// Inspect or administer deployment signing authority
    #[command(subcommand)]
    Authority(AuthorityCommand),
    /// Print the selected Nostr signing identity's public key
    Pubkey,
    /// Create or reuse a local Nostr identity in an explicit named profile
    Signup(human_identity::Signup),
    /// Print public identity information for the selected Nostr signer
    ///
    /// Use tix --profile NAME whoami to select a profile explicitly. Check tix --version
    /// and tix whoami --help before using this command in scripts. On v1.49.2 use tix pubkey
    /// and tix credentials workspace for the public key and checkout binding.
    Whoami,
    /// Create or reuse a local identity and request access to a deployment
    Join(access_request::Submit),
    /// Request, track, or administer access to a deployment
    #[command(subcommand)]
    Access(access_request::Command),
    /// Open the private project for the authenticated human
    Home(human_home::Args),
    /// Prepare and operate a local human-agent coding listener
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    HumanListener(human_listener::Args),
    /// Sign the reviewed agent-session manifest with the worker profile
    WorkerProof { manifest: std::path::PathBuf },
    /// Confirm a browser passkey registration with a local Nostr signing profile
    #[command(subcommand)]
    Passkey(passkey::Command),
    /// Create a Nostr signing identity in native credential storage
    #[command(subcommand)]
    Key(KeyCommand),
    /// Sign into a named OIDC profile using the system browser
    Login,
    /// Authorize a local Codex client for an explicit ChatGPT account
    #[command(subcommand)]
    Chatgpt(chatgpt::Action),
    /// Remove the named OIDC profile session from native credential storage
    Logout,
    /// Derive a project principal from an exact JWT issuer and subject
    JwtPrincipal {
        issuer: String,
        subject: String,
        project: String,
    },
    /// Derive a project principal from a canonical SPIFFE workload ID
    SpiffePrincipal { spiffe_id: String, project: String },
    /// Initialize a project and issue its root grants
    Bootstrap {
        /// Root-grant recipient, defaulting to the signing public key
        recipient: Option<String>,
    },
    /// Send a request to a project-relative route
    Request {
        method: String,
        route: String,
        /// Read the JSON body from a file or standard input (-)
        #[arg(long, value_name = "FILE")]
        json: Option<std::path::PathBuf>,
    },
    /// Retrieve a signed RDF neighborhood across readable project sources
    Neighborhood(Box<NeighborhoodArgs>),
    /// Find readable RDF entities by IRI or text
    RdfFind(Box<RdfFindArgs>),
    /// Follow readable RDF links from an IRI
    RdfFollow(Box<RdfFollowArgs>),
    /// Show readable origins and citations for an RDF assertion
    RdfExplain(Box<RdfExplainArgs>),
    /// Inspect or retry RDF mirrors
    #[command(subcommand)]
    Mirror(MirrorCommand),
    /// Import a source file (- for standard input) at a hierarchy path
    Import(Box<ImportArgs>),
    /// Export the readable graph using a JSON selection file (- for stdin)
    Export {
        #[arg(value_parser = ["jsonld", "yaml", "turtle"])]
        format: String,
        file: std::path::PathBuf,
    },
    /// Read a node by ID, canonical task path, or unique task path leaf
    ///
    /// Use tix comments ID to read comments and recorded turn updates.
    /// Task acceptance criteria are under .document.acceptance_criteria.
    /// Terminal output records foreground archive access when supported.
    /// Pipes and redirected output record it only with --record-access.
    #[command(visible_aliases = ["show", "get"])]
    Read {
        id: String,
        /// Emit the node as JSON (the default)
        #[arg(long)]
        json: bool,
        /// Record this foreground access even when stdout is redirected
        #[arg(long)]
        record_access: bool,
    },
    /// Attach or list references owned by a record
    #[command(subcommand)]
    Reference(claim_commands::ReferenceCommand),
    /// Delegate a capability using JSON from a file or standard input (-)
    Delegate { file: std::path::PathBuf },
    /// Atomically create, assign, and delegate access to a child task
    Handoff {
        /// JSON file or standard input (-)
        file: std::path::PathBuf,
    },
    /// List eligible unfinished tasks in priority order
    ///
    /// The default queue shows available work. Use --stage and --phase for a
    /// workflow queue. Ready is narrower than all unfinished work. A tix can be
    /// unfinished while it is blocked, held, or has an active claim. Use status
    /// to check a known tix when it is absent from the queue.
    #[command(after_long_help = r#"List ordinary ready IDs.
  tix ready --json | jq -r '.[].id'
The ordinary result is an array. Explanations are under .tasks, with each
ticket under .task. Workflow queues also put ready entries under .tasks.
  tix ready --json --explain | jq '.tasks[]'
For the general ticket inventory, use:
  tix list --json | jq '.items'

--limit shows the first N ready entries returned by the server.
Workflow live claims and expiry alerts are shown separately. For the
ordinary queue, continue with the last displayed task path and the same
filters. Use .path for the ordinary array or .tasks[].task.path with --explain.
  tix ready --limit 10 --after /task/example/

Stage queues require a workflow-role-preview server and --phase ID.
  tix ready --stage build --phase release
On a standard server, inspect the phase or list its readable tickets.
  tix phase status release
  tix list --phase release --json

Select by the local platform or supply explicit public labels.
  tix ready --discover-worker-capabilities
  tix ready --worker-capabilities '{"host.os":"macos"}'

Skip optional preferences for this invocation.
  tix ready --ignore-worker-requirements

Mandatory requirements still require a trusted session attestation."#)]
    Ready(Box<ReadyArgs>),
    /// List readable tasks that cannot be dispatched
    #[command(
        after_long_help = "List ordinary blocked IDs with: tix blocked --json | jq -r '.tasks[].id'"
    )]
    Blocked(Box<BlockedArgs>),
    /// Explain why a task can or cannot be dispatched
    #[command(after_long_help = r#"Read ordinary dispatch blockers.
  tix why TICKET_ID --json | jq '.blockers'
  tix why TICKET_ID --json | jq -r '.blockers[] | select(.code == "task_prerequisite") | .readable_tasks[]'

.readable_tasks contains only prerequisite IDs you can read. An empty list
can mean that none of the prerequisites are readable.

Check a mismatch against reviewed public labels.
  tix why TICKET_ID --worker-capabilities '{"host.os":"macos","project.renderer":"metal"}'

To pin the current eligibility-policy revision, supply its number with --eligibility-revision."#)]
    Why(Box<WhyArgs>),
    /// Read a task's current status
    ///
    /// An open task can have unfinished prerequisites. Read dependency_blocked
    /// to check task and inherited phase dependencies. An absent field from an
    /// older server means dependency status is unknown.
    Status { id: String },
    /// Stream committed task status changes as newline-delimited JSON
    #[command(
        after_long_help = "Watch the dispatch queue with --queue tasks. Use --task or --branch to filter by status. For proposal approvals use tix approvals list --wait."
    )]
    Watch(Box<WatchArgs>),
    /// Claim the next available task
    #[command(visible_alias = "next-task", group(clap::ArgGroup::new("dispatch_stages").args(["stage", "stages"])))]
    ClaimNext(Box<ClaimNextArgs>),
    #[command(flatten)]
    Ticket(claim_commands::TicketCommand),
    /// Read recorded task activity
    #[command(subcommand)]
    Actions(action_commands::ActionCommand),
    /// Manage scoped secret providers and retrieve the worker catalog
    #[command(subcommand)]
    Secrets(claim_commands::SecretsCommand),
    /// Claim a particular task
    Claim(Box<ClaimArgs>),
    /// Bind a coordinator-authorized exact claim in a managed signing session
    ClaimExact {
        /// JSON file with the authorized target and exact request
        #[arg(long)]
        operation: std::path::PathBuf,
        /// Absolute path to the private directory for operation.json and binding.json
        #[arg(long)]
        state_dir: std::path::PathBuf,
        /// Request a verified execution brief with a new exact claim operation
        #[arg(long)]
        execution_brief: bool,
    },
    /// Extend a task lease
    #[command(visible_alias = "renew")]
    Heartbeat {
        id: String,
        /// Read the token from a file or standard input (-), overriding TIXOLOGY_LEASE_TOKEN
        #[arg(long, value_name = "FILE")]
        token_file: Option<std::path::PathBuf>,
        /// Lease duration from 1 to 3600 seconds
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        lease_seconds: u64,
    },
    /// Voluntarily release an ordinary task lease you own
    Release(agent::release::Args),
    /// Complete a task using its lease
    Complete {
        id: String,
        /// Effective work revision the worker completed
        #[arg(long)]
        revision: Option<u64>,
        /// Include newly eligible dependent tasks in the completion receipt
        #[arg(long)]
        suggest_next: bool,
        /// Read the token from a file or standard input (-), overriding TIXOLOGY_LEASE_TOKEN
        #[arg(long, value_name = "FILE")]
        token_file: Option<std::path::PathBuf>,
    },
    /// Propose a scoped ticket or ontology change (JSON file or -)
    Suggest { file: std::path::PathBuf },
    /// Inspect and review pending proposals
    Approvals {
        #[command(subcommand)]
        command: Option<agent::QueueCommand>,
        #[arg(long, global = true)]
        wait: bool,
    },
    /// Accept a pending proposal
    Approve { id: String },
    /// Reject a pending proposal
    Reject { id: String },
    /// Provision or revoke a scoped Nostr identity
    #[command(
        subcommand,
        visible_alias = "subagents",
        after_long_help = "Start with tix context to inspect signing scope. Use tix subagent provision --help to provision an identity with scoped grants. The project bootstrap grant IDs are root-task, root-spec, and root-history. You still need live delegation authority to use a parent grant."
    )]
    Subagent(agent::SubagentCommand),
    /// Apply an authenticated hook update from standard input
    TurnUpdate {
        #[arg(
            long,
            required_unless_present = "capabilities",
            conflicts_with = "capabilities"
        )]
        stdin: bool,
        /// Print supported hook protocols without selecting a signer
        #[arg(long)]
        capabilities: bool,
    },
    /// Assign a task to a new principal
    Reassign { id: String, assignee: String },
}

#[derive(Subcommand)]
enum PlatformCommand {
    /// Inspect the local source code ontology
    #[command(subcommand)]
    Code(Box<tixology_cli::code_graph::CodeCommand>),
    /// Validate, inspect, and resolve central runtime configuration
    #[command(subcommand)]
    Config(Box<tixology_cli::config_cmd::ConfigCommand>),
    /// GCP cloud preflight, canary planning, inventory checks, and billing meter verification
    #[command(subcommand)]
    Cloud(Box<cloud_cmd::CloudCommand>),
    /// Validate, list, and inspect unified Tixology plugins
    #[command(subcommand)]
    Plugin(Box<tixology_cli::plugin_cmd::PluginCommand>),
    /// Run agent-turn hooks, update outbox, brief verification, and pool controls
    #[command(subcommand)]
    Turn(Box<tixology_cli::turn_cmd::TurnCommand>),
    /// Dev ontology batch coordination, merge preview, digests, preflight, and staged reads
    #[command(subcommand)]
    Ontology(Box<tixology_cli::ontology_cmd::OntologyCommand>),
    /// Native pool roster, held-alias, scheduler-guard, Slot 2, supervision, reconciliation, and custody controls
    #[command(subcommand)]
    Pool(Box<tixology_cli::pool_cmd::PoolCommand>),
    /// Cloudflare credential onboarding, discovery, and write-budget monitoring
    #[command(subcommand)]
    Cloudflare(Box<tixology_cli::cloudflare_cmd::CloudflareCommand>),
    /// DevContainer subscription pilot, receipts, native harness turns, and placement checks
    #[command(subcommand)]
    Devcontainer(Box<tixology_cli::devcontainer_cmd::DevcontainerCommand>),
}

#[derive(Args)]
struct NeighborhoodArgs {
    root: String,
    /// An IRI to follow when expanding edges. Repeat to include more predicates
    #[arg(long = "predicate")]
    predicates: Vec<String>,
    #[arg(long, default_value = "outgoing", value_parser = ["incoming", "outgoing", "both"])]
    direction: String,
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=2))]
    depth: u8,
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u8).range(1..=64))]
    page_size: u8,
    /// Resume a snapshot using the same query arguments
    #[arg(long, conflicts_with = "hash_only")]
    cursor: Option<String>,
    /// Return only the SHA-256 of the authorized result
    #[arg(long)]
    hash_only: bool,
    /// Verify this SHA-256 against the current authorized result
    #[arg(long, requires = "hash_only")]
    expected_sha256: Option<String>,
}

#[derive(Args)]
struct RdfFindArgs {
    query: String,
    #[command(flatten)]
    page: RdfRetrievalPage,
}

#[derive(Args)]
struct RdfFollowArgs {
    iri: String,
    #[arg(long)]
    predicate: Option<String>,
    #[arg(long, default_value = "outgoing", value_parser = ["incoming", "outgoing"])]
    direction: String,
    #[command(flatten)]
    page: RdfRetrievalPage,
}

#[derive(Args)]
struct RdfExplainArgs {
    subject: String,
    predicate: String,
    /// An N-Triples object term
    object: String,
    /// A predicate that links the subject to citation evidence
    #[arg(long = "citation-predicate")]
    citation_predicates: Vec<String>,
    #[command(flatten)]
    page: RdfRetrievalPage,
}

#[derive(Args)]
struct ImportArgs {
    #[arg(value_parser = ["turtle", "beads"])]
    format: String,
    destination: String,
    /// Stable source collection name, reused on subsequent imports
    source: String,
    file: std::path::PathBuf,
    #[arg(long, value_parser = ["conflict_on_change", "trust_import", "trust_tixology", "last_updated"])]
    policy: Option<String>,
    /// Use task synchronization defaults for a Beads import
    #[arg(long)]
    sync: bool,
    /// Offset-aware revision timestamp for the Turtle document
    #[arg(long)]
    updated_at: Option<String>,
    /// Absolute IRI used to resolve relative IRIs in Turtle input
    #[arg(long, value_name = "IRI")]
    base: Option<String>,
    /// Validate Turtle locally and print its v1 manifest and raw SHA-256
    #[arg(long)]
    preflight: bool,
    /// Compare packed Turtle with signed staging limits without publishing.
    /// Negative remaining counts indicate overflow. Current sizes require
    /// verified whole-project read access. A withheld size appears as null.
    #[arg(long, conflicts_with_all = ["preflight", "expected_version"])]
    check: bool,
    /// Give a deliberate new multipart Turtle publication a distinct retry identity
    #[arg(long, conflicts_with = "preflight")]
    operation: Option<String>,
    /// Publish Turtle under /spec/ or /history/ at this source version (0 means absent)
    #[arg(long, value_name = "VERSION", value_parser = clap::value_parser!(i64).range(0..9_007_199_254_740_991), conflicts_with = "preflight")]
    expected_version: Option<i64>,
}

#[derive(Args)]
struct ReadyArgs {
    /// Print JSON (the default).
    #[arg(long)]
    json: bool,
    /// Show the first N ready entries from the server-ordered page
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=100))]
    limit: Option<u16>,
    /// Continue the ordinary queue after the last displayed canonical task path
    #[arg(long, conflicts_with = "stage")]
    after: Option<String>,
    /// Include dispatch eligibility and next action
    #[arg(long)]
    explain: bool,
    #[command(flatten)]
    selection: workflow_dispatch::Selection,
    #[command(flatten)]
    worker: worker_selection::Args,
}

#[derive(Args)]
struct BlockedArgs {
    /// Print JSON (the default).
    #[arg(long)]
    json: bool,
    /// Resume the ordinary queue after this task path
    #[arg(long, conflicts_with = "stage")]
    after: Option<String>,
    #[command(flatten)]
    selection: workflow_dispatch::Selection,
    #[command(flatten)]
    worker: worker_selection::Args,
}

#[derive(Args)]
struct WhyArgs {
    /// Print JSON (the default).
    #[arg(long)]
    json: bool,
    id: String,
    #[command(flatten)]
    selection: workflow_dispatch::Selection,
    #[command(flatten)]
    worker: worker_selection::Args,
}

#[derive(Args)]
struct WatchArgs {
    /// Watch one task by ID
    #[arg(long, required_unless_present_any = ["branch", "stage", "queue"], conflicts_with = "branch")]
    task: Option<String>,
    /// Watch tasks at or below a canonical task path
    #[arg(long, required_unless_present_any = ["task", "stage", "queue"], conflicts_with = "stage")]
    branch: Option<String>,
    /// Watch the readable task queue
    #[arg(long, value_parser = watch_queue, conflicts_with_all = ["task", "branch", "stage"])]
    queue: Option<String>,
    /// Stream only events with this status
    #[arg(long, value_parser = ["open", "claimed", "completed", "deferred", "resolved", "awaiting_review", "reviewing", "held", "accepted"])]
    status: Option<String>,
    /// Subscribe to a working workflow queue
    #[arg(long, requires = "phase", conflicts_with = "status")]
    stage: Option<workflow_dispatch::Stage>,
    /// Restrict workflow wakeups to one phase
    #[arg(long, requires = "stage")]
    phase: Option<String>,
    /// Replay workflow notices after a previous cursor
    #[arg(long, requires = "stage")]
    cursor: Option<String>,
}

#[derive(Args)]
struct ClaimNextArgs {
    #[arg(long)]
    wait: bool,
    /// Report local claim-next protocol support without signing or network access
    #[arg(long, conflicts_with_all = ["wait", "turn_binding", "lease_seconds", "linked_intake", "execution_brief", "stage", "stages", "worker_capabilities", "discover_worker_capabilities", "ignore_worker_requirements", "eligibility_revision", "admission_operation"])]
    capabilities: bool,
    /// Request bounded indexed project context when the host supports it
    #[arg(long, conflicts_with_all = ["stage", "stages"])]
    linked_intake: bool,
    /// Request a verified execution brief when supported by the service
    #[arg(long, conflicts_with_all = ["linked_intake", "stage", "stages"])]
    execution_brief: bool,
    /// Write public hook binding and save lease in the native keystore
    #[arg(long, conflicts_with_all = ["stage", "stages"])]
    turn_binding: Option<std::path::PathBuf>,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    lease_seconds: u64,
    #[command(flatten)]
    selection: workflow_dispatch::ClaimSelection,
    /// Use a managed admission operation recorded by the supervising pool.
    #[arg(long, requires = "turn_binding", conflicts_with_all = ["wait", "stage", "stages"])]
    admission_operation: Option<String>,
    /// Retry a prior staged dispatch without taking a second lease
    #[arg(long, requires = "dispatch_stages")]
    operation_key: Option<String>,
    /// Supply fresh provider evidence for a gated integration task
    #[arg(long, requires_all = ["stage", "task"])]
    provider_observation: Option<std::path::PathBuf>,
    #[command(flatten)]
    worker: worker_selection::Args,
}

#[derive(Args)]
struct ClaimArgs {
    id: String,
    /// Take over a live claim
    #[arg(long)]
    force: bool,
    /// Request a verified execution brief when supported by the service
    #[arg(long)]
    execution_brief: bool,
    /// Write public hook binding and save lease in the native keystore
    #[arg(long)]
    turn_binding: Option<std::path::PathBuf>,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    lease_seconds: u64,
    #[command(flatten)]
    worker: worker_selection::Args,
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Generate a secret key and print its public key
    Generate,
    /// Read a 32-byte hex secret from standard input and print its public key
    Import,
}

#[derive(Subcommand)]
enum AuthorityCommand {
    /// Manage a reference across all projects in a cold-root deployment
    #[command(subcommand)]
    Secrets(claim_commands::SecretAdmin),
    /// Print the live deployment’s cold root and current epoch without a signing key
    #[command(
        after_long_help = "Example: tix authority status --origin https://tix.example
Use the public deployment origin or select a configured --site. This is a site-wide read."
    )]
    Status,
    /// Authorize an epoch using the cold root
    Epoch {
        id: String,
        /// Recipient's Nostr public key
        #[arg(required_unless_present = "working_profile")]
        recipient: Option<String>,
        /// Unix expiry time in seconds
        #[arg(long)]
        expires_at: Option<i64>,
        /// Create or reuse an OS signing profile and select it for this site after authorization
        #[arg(long, conflicts_with = "recipient")]
        working_profile: Option<String>,
    },
    /// Issue a deployment grant from JSON in a file or on standard input (-)
    Grant { file: std::path::PathBuf },
    /// Revoke a key and its delegation lineage across the deployment
    #[command(
        after_long_help = "Use tix subagent revoke KEY for grants you provisioned to a signer in one project. Run site-wide revocation in an operator shell outside tix session run."
    )]
    Revoke {
        key: String,
        /// Sign this revocation with the site's cold root
        #[arg(long)]
        cold: bool,
    },
}

fn canonical_origin(origin: &str) -> Result<(&str, Url)> {
    tixology_identity::client::canonical_origin(origin).map_err(Into::into)
}

fn agent_session_proof(
    manifest: &Path,
    origin: Option<&str>,
    profile: Option<&str>,
) -> std::result::Result<(), CliError> {
    let origin = origin.ok_or_else(|| input_error("worker-proof requires explicit --origin"))?;
    let (canonical, base) = canonical_origin(origin).map_err(input_error)?;
    let profile =
        profile.ok_or_else(|| input_error("worker-proof requires a distinct --profile"))?;
    let credentials = Credentials::from_env(Some(profile))?;
    let mut bytes = Vec::new();
    File::open(manifest)
        .map_err(failure)?
        .take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() > 16 * 1024 {
        return Err(input_error("reviewed manifest is too large"));
    }
    let reviewed: serde_json::Value = serde_json::from_slice(&bytes).map_err(input_error)?;
    let worker = credentials.public_key().map_err(input_error)?;
    if reviewed["origin"] != canonical
        || reviewed["worker"] != worker
        || reviewed["human"] == worker
        || reviewed["device"] == worker
    {
        return Err(input_error(
            "reviewed manifest does not match this worker and origin",
        ));
    }
    let url = base
        .join("/v1/passkeys/agent-sessions/proof")
        .map_err(input_error)?;
    let signature = credentials.sign_nostr(&url, "POST", &bytes)?;
    println!("{}", signature.as_str());
    Ok(())
}

fn nostr_public_key(key: &str) -> Result<()> {
    if key.contains(':') {
        return Err("expected a valid Nostr public key".into());
    }
    check_principal(key)
}

struct Request {
    method: Method,
    route: String,
    body: Option<Zeroizing<Vec<u8>>>,
    content_type: &'static str,
    legacy_turn_tail_probe: bool,
}

const WORKFLOW_ACTIVATIONS: &str = "/workflow/activations";

fn workflow_admission_request(file: &Path) -> Result<Request> {
    #[derive(Serialize)]
    struct AdmissionBody<'a> {
        digest: String,
        turtle: &'a str,
    }

    let source = read_workflow_source(file).map_err(|(_, error)| error)?;
    let package = tixology_workflow::Package::parse_turtle(&source)?;
    let body = serde_json::to_vec(&AdmissionBody {
        digest: hex::encode(package.digest()),
        turtle: &source,
    })?;
    if body.len() > MAX_BODY {
        return Err("request body exceeds 64 KiB".into());
    }
    Ok(Request::new(Method::POST, "/workflow/packages", Some(body)))
}

fn workflow_activation_request(
    workflow: &str,
    digest: Option<&str>,
    expected_generation: u64,
    idempotency_key: &str,
    report_file: Option<&Path>,
) -> Result<Request> {
    // The server uses the exact body bytes to identify a replay.
    #[derive(Serialize)]
    struct ActivationBody<'a> {
        workflow: &'a str,
        digest: Option<&'a str>,
        expected_generation: u64,
        idempotency_key: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        qualification_report: Option<&'a str>,
    }

    validate_id(idempotency_key)?;
    let qualification_report = report_file
        .map(|path| read_bounded_workflow_file(path, "qualification report"))
        .transpose()?;
    let body = serde_json::to_vec(&ActivationBody {
        workflow,
        digest,
        expected_generation,
        idempotency_key,
        qualification_report: qualification_report.as_deref(),
    })?;
    if body.len() > MAX_BODY {
        return Err("request body exceeds 64 KiB".into());
    }
    Ok(Request::new(Method::POST, WORKFLOW_ACTIVATIONS, Some(body)))
}

fn read_bounded_workflow_file(path: &Path, description: &str) -> Result<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(format!("{description} must be a regular file").into());
    }
    let mut report = Vec::new();
    file.take(MAX_BODY as u64 + 1).read_to_end(&mut report)?;
    if report.is_empty() || report.len() > MAX_BODY {
        return Err(format!("{description} must contain between 1 and 65536 bytes").into());
    }
    Ok(String::from_utf8(report)?)
}

impl Request {
    fn new(method: Method, route: impl Into<String>, body: Option<Vec<u8>>) -> Self {
        Self {
            method,
            route: route.into(),
            body: body.map(Zeroizing::new),
            content_type: "application/json",
            legacy_turn_tail_probe: false,
        }
    }

    fn post(route: impl Into<String>, body: Value) -> Self {
        Self::new(Method::POST, route, Some(body.to_string().into_bytes()))
    }

    fn lease(
        route: impl Into<String>,
        token: Option<&str>,
        lease_seconds: Option<u64>,
    ) -> Result<Self> {
        #[derive(Serialize)]
        struct LeaseBody<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            lease_seconds: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            token: Option<&'a str>,
        }

        let body = serde_json::to_vec(&LeaseBody {
            lease_seconds,
            token,
        })?;
        if body.len() > MAX_BODY {
            return Err("request body exceeds 64 KiB".into());
        }
        Ok(Self::new(Method::POST, route, Some(body)))
    }

    fn url(&self, origin: &str, project: &str) -> Result<Url> {
        tixology_identity::client::project_url(origin, project, &self.route).map_err(Into::into)
    }
}

impl Command {
    fn request(self, credentials: &Credentials) -> Result<Request> {
        Ok(match self {
            Self::Chatgpt(_)
            | Self::Ci(_)
            | Self::Agent(_)
            | Self::Add(_)
            | Self::Resolve(_)
            | Self::Defer(_)
            | Self::Undefer(_)
            | Self::Resolution { .. }
            | Self::Context(_)
            | Self::Current(_)
            | Self::Knowledge(_)
            | Self::Search(_)
            | Self::List(_)
            | Self::Duplicates(_)
            | Self::Lint(_)
            | Self::Template(_)
            | Self::WorkerCapabilities { .. }
            | Self::History(_)
            | Self::Decisions(_)
            | Self::Learn(_)
            | Self::Phase(PhaseCommand::Status { .. }) => {
                unreachable!("command has a signed dispatcher")
            }
            Self::Phase(PhaseCommand::Register(_) | PhaseCommand::Retire(_)) | Self::Review(_) => {
                unreachable!("signed command uses receipt validation")
            }
            Self::Create(_) | Self::Priority(_) | Self::Phase(PhaseCommand::Append(_)) => {
                unreachable!("task command uses a signed dispatcher")
            }
            Self::Accept(args) => args.request()?,
            Self::Artifact(command) => {
                if command.is_delegated_chat() && !credentials.is_nostr() {
                    return Err("chat attachment delegation requires a Nostr project signer".into());
                }
                command.request()?
            }
            Self::Transcription(_) => unreachable!("transcription dispatches locally"),
            Self::Phase(PhaseCommand::List { after, .. }) => {
                let route = if let Some(after) = after {
                    validate_id(&after)?;
                    format!("/phases?after={after}")
                } else {
                    "/phases".into()
                };
                Request::new(Method::GET, route, None)
            }
            Self::Phase(PhaseCommand::Preview { file }) => Request::new(
                Method::POST,
                "/phases/plan/preview",
                Some(read_json(&file)?),
            ),
            Self::Phase(PhaseCommand::Apply { file, digest }) => {
                let mut body: Value = serde_json::from_slice(&read_json(&file)?)?;
                body.as_object_mut()
                    .ok_or("phase plan must be a JSON object")?
                    .insert("expected_digest".into(), json!(digest));
                Request::post("/phases/plan", body)
            }
            Self::Stale(args) => args.request()?,
            Self::Actions(command) => command.request()?,
            Self::Approve { id } | Self::Reject { id } => {
                unreachable!("review command {id} handled separately")
            }
            Self::Suggest { file } => {
                Request::new(Method::POST, "/proposals", Some(read_json(&file)?))
            }
            Self::Secrets(cmd) => cmd.request()?,
            Self::EligibilityPolicy {
                session: Some(command),
                ..
            } => command.request(credentials)?,
            Self::EligibilityPolicy {
                session: None,
                file,
                rdf,
                validate,
            } => match (file, rdf, validate) {
                (Some(file), _, _) => {
                    Request::new(Method::PUT, "/eligibility-policy", Some(read_json(&file)?))
                }
                (_, true, _) => Request::new(Method::GET, "/eligibility-policy/rdf", None),
                (_, _, Some(file)) => Request::new(
                    Method::POST,
                    "/eligibility-policy/validate",
                    Some(read_json(&file)?),
                ),
                _ => Request::new(Method::GET, "/eligibility-policy", None),
            },
            Self::Workflow(WorkflowCommand::Status { id }) => {
                validate_id(&id)?;
                Request::new(Method::GET, format!("/tasks/{id}/workflow"), None)
            }
            Self::Workflow(WorkflowCommand::Packages(WorkflowPackageCommand::Admit { file })) => {
                workflow_admission_request(&file)?
            }
            Self::Workflow(WorkflowCommand::Activations) => {
                Request::new(Method::GET, WORKFLOW_ACTIVATIONS, None)
            }
            Self::Workflow(WorkflowCommand::Activate {
                workflow,
                digest,
                qualification_report,
                expected_generation,
                operation_key,
            }) => workflow_activation_request(
                &workflow,
                Some(&digest),
                expected_generation,
                &operation_key,
                qualification_report.as_deref(),
            )?,
            Self::Workflow(WorkflowCommand::Deactivate {
                workflow,
                expected_generation,
                operation_key,
            }) => workflow_activation_request(
                &workflow,
                None,
                expected_generation,
                &operation_key,
                None,
            )?,
            Self::Workflow(WorkflowCommand::Migrate {
                task,
                from_digest,
                to_digest,
                work_revision,
                state,
                migration_generation,
                activation_generation,
                operation_key,
            }) => {
                // Keep the field order stable for replay of the signed body.
                #[derive(Serialize)]
                struct MigrationBody<'a> {
                    expected_workflow_digest: &'a str,
                    expected_work_revision: u64,
                    expected_state: &'a str,
                    expected_migration_generation: u64,
                    expected_activation_generation: u64,
                    target_workflow_digest: &'a str,
                    target_state: &'a str,
                    idempotency_key: &'a str,
                }

                validate_id(&task)?;
                validate_id(&operation_key)?;
                let body = serde_json::to_vec(&MigrationBody {
                    expected_workflow_digest: &from_digest,
                    expected_work_revision: work_revision,
                    expected_state: &state,
                    expected_migration_generation: migration_generation,
                    expected_activation_generation: activation_generation,
                    target_workflow_digest: &to_digest,
                    target_state: &state,
                    idempotency_key: &operation_key,
                })?;
                if body.len() > MAX_BODY {
                    return Err("request body exceeds 64 KiB".into());
                }
                Request::new(
                    Method::POST,
                    format!("/tasks/{task}/workflow/migrate"),
                    Some(body),
                )
            }
            Self::Workflow(WorkflowCommand::Accept {
                task,
                digest,
                enrollment_issuer,
                #[cfg(feature = "workflow-role-preview")]
                target,
            }) => {
                #[derive(Serialize)]
                struct AcceptBody<'a> {
                    workflow_digest: &'a str,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    enrollment_issuer: Option<&'a str>,
                    #[cfg(feature = "workflow-role-preview")]
                    #[serde(skip_serializing_if = "Option::is_none")]
                    integration_target: Option<workflow_integration::Target>,
                    #[cfg(feature = "workflow-role-preview")]
                    #[serde(skip_serializing_if = "Option::is_none")]
                    owning_phase_id: Option<&'a str>,
                }

                validate_id(&task)?;
                if let Some(issuer) = &enrollment_issuer {
                    check_principal(issuer)?;
                }
                #[cfg(feature = "workflow-role-preview")]
                let (integration_target, owning_phase_id) =
                    target.into_target(&digest, enrollment_issuer.as_deref())?;
                let body = serde_json::to_vec(&AcceptBody {
                    workflow_digest: &digest,
                    enrollment_issuer: enrollment_issuer.as_deref(),
                    #[cfg(feature = "workflow-role-preview")]
                    integration_target,
                    #[cfg(feature = "workflow-role-preview")]
                    owning_phase_id: owning_phase_id.as_deref(),
                })?;
                Request::new(Method::POST, format!("/tasks/{task}/accept"), Some(body))
            }
            #[cfg(feature = "workflow-role-preview")]
            Self::Workflow(WorkflowCommand::HoldAuthority { task, grant }) => {
                workflow_hold::nominate(task, grant)?
            }
            #[cfg(feature = "workflow-role-preview")]
            Self::Workflow(WorkflowCommand::Hold(command)) => command.request()?,
            #[cfg(feature = "workflow-role-preview")]
            Self::Workflow(WorkflowCommand::Build(command)) => command.request()?,
            #[cfg(feature = "workflow-role-preview")]
            Self::Workflow(WorkflowCommand::TaskAuthorization(command)) => command.request()?,
            #[cfg(feature = "workflow-role-preview")]
            Self::Workflow(WorkflowCommand::PhaseCoverage(command)) => command.request()?,
            #[cfg(feature = "workflow-role-preview")]
            Self::Workflow(WorkflowCommand::Integration(_)) => {
                unreachable!("integration command uses scoped HTTP")
            }
            Self::Trace(_)
            | Self::Registry(_)
            | Self::Platform(_)
            | Self::Workflow(
                WorkflowCommand::Catalog(_)
                | WorkflowCommand::Validate { .. }
                | WorkflowCommand::Review(_),
            )
            | Self::Dashboard(_)
            | Self::DashboardInvite(_)
            | Self::ProjectStatus(_)
            | Self::Doctor(_)
            | Self::Preflight(_)
            | Self::ActivityWatchFiles { .. }
            | Self::Session(_)
            | Self::Codex { .. }
            | Self::Ticket(_)
            | Self::Reference(_)
            | Self::Credentials(_)
            | Self::Subagent(_)
            | Self::Approvals { .. }
            | Self::TurnUpdate { .. }
            | Self::Pubkey
            | Self::Signup(_)
            | Self::Whoami
            | Self::Join(_)
            | Self::Access(_)
            | Self::Passkey(_)
            | Self::Home(_)
            | Self::WorkerProof { .. }
            | Self::Key(_)
            | Self::Login
            | Self::Logout
            | Self::SpiffePrincipal { .. }
            | Self::JwtPrincipal { .. }
            | Self::Init(_)
            | Self::Setup(_)
            | Self::Authority(_) => {
                unreachable!("local command does not use HTTP")
            }
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Self::HumanListener(_) => unreachable!("local listener uses its own transport"),
            Self::Bootstrap { recipient } => {
                if !credentials.is_nostr() {
                    return Err("bootstrap requires the Nostr operator key".into());
                }
                let recipient = match recipient {
                    Some(recipient) => {
                        check_principal(&recipient)?;
                        recipient
                    }
                    None => credentials.public_key()?,
                };
                Request::post("/bootstrap", json!({ "recipient": recipient }))
            }
            Self::Request {
                method,
                route,
                json,
            } => Request::new(
                method
                    .to_ascii_uppercase()
                    .parse()
                    .map_err(|_| "invalid HTTP method")?,
                route,
                json.as_deref().map(read_json).transpose()?,
            ),
            Self::Graph(_) => unreachable!("graph checks render their assessment"),
            Self::Neighborhood(args) => {
                let NeighborhoodArgs {
                    root,
                    predicates,
                    direction,
                    depth,
                    page_size,
                    cursor,
                    hash_only,
                    expected_sha256,
                } = *args;
                let mut body = json!({
                    "root": root, "predicates": predicates, "direction": direction,
                    "depth": depth, "page_size": page_size, "hash_only": hash_only,
                });
                if let Some(cursor) = cursor {
                    body["cursor"] = json!(cursor);
                }
                if let Some(expected_sha256) = expected_sha256 {
                    body["expected_sha256"] = json!(expected_sha256);
                }
                Request::post("/imports/rdf-neighborhood", body)
            }
            Self::RdfFind(args) => {
                let RdfFindArgs { query, page } = *args;
                page.request("find", json!({"query":query}))
            }
            Self::RdfFollow(args) => {
                let RdfFollowArgs {
                    iri,
                    predicate,
                    direction,
                    page,
                } = *args;
                let mut body = json!({"iri":iri,"direction":direction});
                if let Some(predicate) = predicate {
                    body["predicate"] = json!(predicate);
                }
                page.request("follow", body)
            }
            Self::RdfExplain(args) => {
                let RdfExplainArgs {
                    subject,
                    predicate,
                    object,
                    citation_predicates,
                    page,
                } = *args;
                page.request(
                    "explain",
                    json!({
                        "subject":subject,"predicate":predicate,"object":object,
                        "citation_predicates":citation_predicates,
                    }),
                )
            }
            Self::Mirror(MirrorCommand::Status { scope }) => {
                if scope != "/" {
                    validate_path(&scope)?;
                }
                Request::post("/imports/rdf-mirror/status", json!({"scope": scope}))
            }
            Self::Mirror(MirrorCommand::Retry { scope, generation }) => {
                if scope != "/" {
                    validate_path(&scope)?;
                }
                Request::post(
                    "/imports/rdf-mirror/retry",
                    json!({"scope": scope, "generation": generation}),
                )
            }
            Self::Import(_) => {
                unreachable!("imports are prepared before selecting credentials")
            }
            Self::Export { format, file } => Request::new(
                Method::POST,
                format!("/exports/{format}"),
                Some(read_json(&file)?),
            ),
            Self::Read {
                id, record_access, ..
            } => {
                validate_id(&id)?;
                claim_commands::pages::detail_request(
                    &id,
                    record_access || io::stdout().is_terminal(),
                )
            }
            Self::Delegate { file } => {
                Request::new(Method::POST, "/grants", Some(read_json(&file)?))
            }
            Self::Handoff { file } => {
                Request::new(Method::POST, "/tasks/handoff", Some(read_json(&file)?))
            }
            Self::Ready(args) => {
                let ReadyArgs {
                    after,
                    explain,
                    selection,
                    worker,
                    ..
                } = *args;
                let mut request = if selection.stage.is_some() {
                    if explain {
                        selection.explain("explain", None)?
                    } else {
                        selection.ready()?
                    }
                } else {
                    Request::new(
                        Method::GET,
                        task_queue_route("ready", after, explain)?,
                        None,
                    )
                };
                request.route = worker.route(request.route)?;
                request
            }
            Self::Blocked(args) => {
                let BlockedArgs {
                    after,
                    selection,
                    worker,
                    ..
                } = *args;
                let mut request = if selection.stage.is_some() {
                    selection.explain("blocked", None)?
                } else {
                    Request::new(
                        Method::GET,
                        task_queue_route("blocked", after, false)?,
                        None,
                    )
                };
                request.route = worker.route(request.route)?;
                request
            }
            Self::Why(args) => {
                let WhyArgs {
                    id,
                    selection,
                    worker,
                    ..
                } = *args;
                validate_id(&id)?;
                let mut request = if selection.stage.is_some() {
                    selection.explain("why", Some(&id))?
                } else {
                    Request::new(Method::GET, format!("/tasks/{id}/why"), None)
                };
                request.route = worker.route(request.route)?;
                request
            }
            Self::Status { id } => {
                validate_id(&id)?;
                Request::new(Method::GET, format!("/tasks/{id}/status"), None)
            }
            Self::Watch(args) => {
                let WatchArgs {
                    task,
                    branch,
                    queue,
                    status,
                    ..
                } = *args;
                validate_watch_queue(queue.as_deref(), status.as_deref())?;
                let mut route = if let Some(queue) = queue {
                    format!("/watch?queue={queue}")
                } else if let Some(id) = task {
                    validate_id(&id)?;
                    format!("/watch?task={id}")
                } else {
                    let path = branch.ok_or("set either --task or --branch")?;
                    if !path.starts_with("/task/") || validate_path(&path).is_err() {
                        return Err("--branch requires a canonical /task/ path".into());
                    }
                    format!("/watch?branch={path}")
                };
                if let Some(status) = status {
                    route.push_str("&status=");
                    route.push_str(&status);
                }
                Request::new(Method::GET, route, None)
            }
            Self::ClaimNext(args) => {
                Request::lease("/tasks/claim-next", None, Some(args.lease_seconds))?
            }
            Self::Claim(args) => {
                let ClaimArgs {
                    id,
                    lease_seconds,
                    force,
                    worker,
                    ..
                } = *args;
                validate_id(&id)?;
                let action = if force { "force" } else { "claim" };
                let mut body = json!({"lease_seconds":lease_seconds});
                worker.apply(&mut body);
                worker_selection::claim_request(format!("/tasks/{id}/{action}"), body)?
            }
            Self::ClaimExact { .. } => unreachable!("exact claim handled by the binding lifecycle"),
            Self::Heartbeat {
                id,
                token_file,
                lease_seconds,
            } => {
                validate_id(&id)?;
                let token = read_token(token_file.as_deref())?;
                Request::lease(
                    format!("/tasks/{id}/heartbeat"),
                    Some(token.trim()),
                    Some(lease_seconds),
                )?
            }
            Self::Complete { .. } | Self::Release(_) => unreachable!("handled by lease lifecycle"),
            Self::Reassign { id, assignee } => {
                validate_id(&id)?;
                check_principal(&assignee)?;
                Request::post(
                    format!("/tasks/{id}/reassign"),
                    json!({ "assignee": assignee }),
                )
            }
        })
    }
}

enum ImportPreparation {
    Request(Request),
    Stage(rdf_import::StagedImport, bool),
    Preflight(Value),
}

fn prepare_import(command: &Command) -> Result<Option<ImportPreparation>> {
    let Command::Import(args) = command else {
        return Ok(None);
    };
    let ImportArgs {
        format,
        destination,
        source,
        file,
        policy,
        sync,
        updated_at,
        base,
        preflight,
        check,
        operation,
        expected_version,
    } = args.as_ref();
    validate_path(destination)?;
    if *sync && format != "beads" {
        return Err("--sync requires beads input".into());
    }
    if updated_at.is_some() && format != "turtle" {
        return Err("--updated-at requires turtle input".into());
    }
    if base.is_some() && format != "turtle" {
        return Err("--base requires turtle input".into());
    }
    if *check && format != "turtle" {
        return Err("--check requires turtle input".into());
    }
    if *preflight && format != "turtle" {
        return Err("--preflight requires turtle input".into());
    }
    if operation.is_some() && format != "turtle" {
        return Err("--operation requires turtle input".into());
    }

    if expected_version.is_some() {
        if format != "turtle" {
            return Err("--expected-version requires turtle input".into());
        }
        if !destination.starts_with("/spec/") && !destination.starts_with("/history/") {
            return Err("--expected-version requires a destination in /spec/ or /history/".into());
        }
    }

    let mut metadata = json!({"destination": destination, "source": source});
    if let Some(value) = policy {
        metadata["policy"] = value.as_str().into();
    }
    if let Some(value) = updated_at {
        metadata["updated_at"] = value.as_str().into();
    }
    let mut envelope = metadata.clone();
    envelope["format"] = format.as_str().into();

    if format == "turtle" {
        let raw = rdf_preflight::read_source(input_reader(file)?)?;
        if *preflight {
            let mut prepared = rdf_preflight::PreparedTurtle::pack(&raw, base.as_deref())?;
            prepared.verify_spool()?;
            return Ok(Some(ImportPreparation::Preflight(json!({
                "manifest": hex::encode(prepared.manifest.encode()),
                "raw_sha256": hex::encode(raw_sha256(raw.as_bytes())?),
            }))));
        }
        if !*check
            && operation.is_none()
            && expected_version.is_none()
            && let Some(content) = rdf_preflight::legacy_content(&raw, base.as_deref())?
        {
            envelope["content"] = content.as_ref().into();
            let body = serde_json::to_vec(&envelope)?;
            if body.len() <= MAX_BODY {
                return Ok(Some(ImportPreparation::Request(Request::new(
                    Method::POST,
                    "/imports",
                    Some(body),
                ))));
            }
        }
        let packed = rdf_preflight::PreparedTurtle::pack(&raw, base.as_deref())?;
        if let Some(operation) = operation {
            validate_id(operation)?;
            metadata["operation"] = operation.as_str().into();
        }
        return rdf_import::StagedImport::new(metadata, packed, *expected_version)
            .map(|upload| ImportPreparation::Stage(upload, *check))
            .map(Some);
    }

    envelope["content"] = String::from_utf8(read_input(file)?)?.into();
    if *sync {
        envelope["sync"] = true.into();
    }
    let body = serde_json::to_vec(&envelope)?;
    if body.len() > MAX_BODY {
        return Err("import envelope exceeds 64 KiB".into());
    }
    Ok(Some(ImportPreparation::Request(Request::new(
        Method::POST,
        "/imports",
        Some(body),
    ))))
}

fn input_reader(file: &Path) -> io::Result<Box<dyn Read>> {
    Ok(if file == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(file)?)
    })
}

fn read_input(file: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    input_reader(file)?
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_BODY {
        return Err("input exceeds 64 KiB".into());
    }
    Ok(data)
}

fn read_json(file: &Path) -> Result<Vec<u8>> {
    let body = read_input(file)?;
    serde_json::from_slice::<serde::de::IgnoredAny>(&body).map_err(|error| {
        format!(
            "invalid JSON input at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    Ok(body)
}

fn read_token(file: Option<&Path>) -> Result<Zeroizing<String>> {
    let token = Zeroizing::new(match file {
        Some(file) => String::from_utf8(read_input(file)?).map_err(|_| "invalid token encoding")?,
        None => env::var("TIXOLOGY_LEASE_TOKEN")
            .map_err(|_| "set TIXOLOGY_LEASE_TOKEN or use --token-file")?,
    });
    if token.len() > MAX_BODY {
        return Err("input exceeds 64 KiB".into());
    }
    if token.trim().is_empty() {
        return Err("lease token is empty".into());
    }
    Ok(token)
}

fn http_agent(url: &Url, timeout: Duration) -> Agent {
    http_agent_tls(url, timeout, None)
}
fn http_agent_tls(url: &Url, timeout: Duration, tls: Option<&ureq::tls::TlsConfig>) -> Agent {
    let mut config = Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout));
    if let Some(tls) = tls {
        config = config.tls_config(tls.clone());
    }
    if is_loopback(url) {
        config = config.proxy(None);
    }
    Agent::new_with_config(config.build())
}

fn resource_challenge<'a>(
    credentials: &Credentials,
    status: http::StatusCode,
    headers: &'a http::HeaderMap,
) -> Option<&'a str> {
    if status != http::StatusCode::UNAUTHORIZED
        || !matches!(
            credentials,
            Credentials::Oidc {
                dpop_secret: Some(_),
                ..
            }
        )
    {
        return None;
    }
    let requested = headers
        .get_all("WWW-Authenticate")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split_once(' '))
        .any(|(scheme, params)| {
            scheme.eq_ignore_ascii_case("DPoP")
                && params
                    .split(',')
                    .filter_map(|p| p.trim().split_once('='))
                    .any(|(key, value)| {
                        key.trim().eq_ignore_ascii_case("error")
                            && matches!(value.trim(), "use_dpop_nonce" | "\"use_dpop_nonce\"")
                    })
        });
    if !requested {
        return None;
    }
    headers
        .get("DPoP-Nonce")?
        .to_str()
        .ok()
        .filter(|s| !s.is_empty() && s.len() <= 512)
}

fn http_exchange(
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    deadline: Option<std::time::Instant>,
    retrying: bool,
) -> std::result::Result<HttpResponse, AttemptFailure> {
    http_exchange_inner(request, url, credentials, deadline, retrying, &mut None)
}

fn http_exchange_inner(
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    deadline: Option<std::time::Instant>,
    retrying: bool,
    signed_headers: &mut Option<http::HeaderMap>,
) -> std::result::Result<HttpResponse, AttemptFailure> {
    http_exchange_tracked(
        request,
        url,
        credentials,
        deadline,
        retrying,
        signed_headers,
        None,
    )
}

fn http_exchange_tracked(
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    deadline: Option<std::time::Instant>,
    retrying: bool,
    signed_headers: &mut Option<http::HeaderMap>,
    issued: Option<&std::cell::Cell<bool>>,
) -> std::result::Result<HttpResponse, AttemptFailure> {
    recovery_budget::with_attempt(deadline, |deadline| {
        #[cfg(all(test, unix))]
        let action_loss = action_response_loss::Armed::select(request, url, credentials)?;
        let tls = if let Credentials::X509(tls) = credentials {
            Some(&tls.http)
        } else {
            None
        };
        let mut attempt = |nonce: Option<&str>| {
            let clock = Clock::start();
            let mut exchange = || {
                let mut outgoing = http::Request::builder()
                    .method(request.method.clone())
                    .uri(url.as_str());
                let headers = outgoing
                    .headers_mut()
                    .ok_or_else(|| input_error("invalid HTTP request"))?;
                if let Some(saved) = signed_headers.as_ref().filter(|_| nonce.is_none()) {
                    *headers = saved.clone();
                } else {
                    credentials.headers_with_nonce(request, url, headers, nonce)?;
                    if retry::exact_rdf_event(request) {
                        *signed_headers = Some(headers.clone());
                    }
                }
                let timeout = deadline.map_or(Duration::from_secs(30), |deadline| {
                    deadline.saturating_duration_since(std::time::Instant::now())
                });
                if timeout.is_zero() {
                    return Err(AttemptFailure::Transient(retry::Transient::expired()));
                }
                let agent = http_agent_tls(url, timeout, tls);
                let send = |issued: Option<&std::cell::Cell<bool>>| {
                    if let Some(issued) = issued {
                        issued.set(true);
                    }
                };
                match request.body.as_ref() {
                    Some(body) => {
                        let outgoing = outgoing
                            .header(CONTENT_TYPE, request.content_type)
                            .body(body.as_slice())
                            .map_err(input_error)?;
                        send(issued);
                        agent.run(outgoing)
                    }
                    None => {
                        let outgoing = outgoing.body(()).map_err(input_error)?;
                        send(issued);
                        agent.run(outgoing)
                    }
                }
                .map_err(|error| http_transport_error(error, false))
            };
            let result = exchange();
            let (status, code) = match &result {
                Ok(response) => {
                    let status = response.status();
                    let code = retry::Transient::status(status, response.headers())
                        .map_or_else(|| u8::from(!status.is_success()), |error| error.error.0);
                    (Some(status.as_u16()), code)
                }
                Err(AttemptFailure::Terminal { error, .. }) => (None, error.0),
                Err(AttemptFailure::Transient(error)) => (None, error.error.0),
            };
            execution_trace::request(request, clock, status, code, retrying || nonce.is_some());
            result
        };
        let mut response = attempt(None)?;
        if let Some(nonce) = resource_challenge(credentials, response.status(), response.headers())
        {
            if let Some(issued) = issued {
                issued.set(false);
            }
            response = attempt(Some(nonce))?;
        }
        #[cfg(all(test, unix))]
        if let Some(loss) = action_loss {
            loss.discard(&mut response)?;
        }
        Ok(response)
    })
}

fn watch_queue(value: &str) -> std::result::Result<String, &'static str> {
    match value {
        "tasks" => Ok(value.into()),
        "approvals" => Err("watch proposal approvals with tix approvals list --wait"),
        _ => Err("expected tasks"),
    }
}

fn validate_watch_queue(queue: Option<&str>, status: Option<&str>) -> Result<()> {
    if queue.is_some() && status.is_some() {
        return Err(
            "watch --queue tasks cannot use --status. Use --task or --branch to filter by status"
                .into(),
        );
    }
    Ok(())
}

fn task_queue_route(queue: &str, after: Option<String>, explain: bool) -> Result<String> {
    let mut route = format!("/tasks/{queue}");
    if let Some(path) = after {
        if !path.starts_with("/task/") || validate_path(&path).is_err() {
            return Err("--after requires a canonical /task/ path".into());
        }
        route.push_str("?after=");
        route.push_str(&path);
    }
    if explain {
        route.push_str(if route.contains('?') {
            "&explain=1"
        } else {
            "?explain=1"
        });
    }
    Ok(route)
}

fn response(
    request: Request,
    url: Url,
    credentials: &Credentials,
) -> std::result::Result<HttpResponse, CliError> {
    let mut signed_headers = None;
    recover_http(
        &request,
        &url,
        credentials,
        retry::buffered_http,
        &mut |request, url, deadline, retrying| {
            http_exchange_inner(
                request,
                url,
                credentials,
                deadline,
                retrying,
                &mut signed_headers,
            )
        },
    )
}

fn send(
    request: Request,
    url: Url,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    send_with_readback(request, url, credentials, None, None)
}

fn send_with_readback(
    request: Request,
    url: Url,
    credentials: &Credentials,
    workflow_status_task: Option<&str>,
    ready_limit: Option<u16>,
) -> std::result::Result<(), CliError> {
    let mut signed_headers = None;
    let mut exchange = |request: &Request, url: &Url, deadline, retrying| {
        http_exchange_inner(
            request,
            url,
            credentials,
            deadline,
            retrying,
            &mut signed_headers,
        )
    };
    if request.route.starts_with("/exports/") {
        let mut export = recover_http(&request, &url, credentials, spool_export, &mut exchange)?;
        let mut output = io::stdout().lock();
        io::copy(&mut export, &mut output).map_err(unknown_outcome)?;
        return output.flush().map_err(unknown_outcome);
    }
    let body = Zeroizing::new(recover_http(
        &request,
        &url,
        credentials,
        http_bytes,
        &mut exchange,
    )?);
    if let Some(kind) = execution_trace::task_response_kind(&request)
        && let Ok(value) = serde_json::from_slice::<Value>(&body)
    {
        execution_trace::task_response(kind, &value);
    }
    let limited = ready_limit
        .map(|limit| limit_ready_body(&body, limit))
        .transpose()?
        .flatten()
        .map(Zeroizing::new);
    let body = limited.as_deref().map_or(body.as_slice(), Vec::as_slice);
    let mut output = io::stdout().lock();
    output.write_all(body).map_err(unknown_outcome)?;
    if !body.is_empty() && !body.ends_with(b"\n") {
        output.write_all(b"\n").map_err(unknown_outcome)?;
    }
    output.flush().map_err(unknown_outcome)?;
    if let Some(task) = workflow_status_task {
        drop(output);
        workflow_status::explain(task, body);
    }
    Ok(())
}

fn limit_ready_body(body: &[u8], limit: u16) -> std::result::Result<Option<Vec<u8>>, CliError> {
    let mut value: Value = serde_json::from_slice(body).map_err(failure)?;
    let entries = match &mut value {
        Value::Array(entries) => entries,
        Value::Object(fields) => fields
            .get_mut("tasks")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| failure("ready response lacks a tasks array"))?,
        _ => return Err(failure("invalid ready response")),
    };
    if entries.len() <= usize::from(limit) {
        return Ok(None);
    }
    entries.truncate(usize::from(limit));
    serde_json::to_vec(&value).map(Some).map_err(failure)
}

// Spool exports so a failed transfer can be replayed without emitting a
// partial export. Use an anonymous temporary file to keep memory usage flat.
fn spool_export(response: &mut HttpResponse) -> std::result::Result<File, AttemptFailure> {
    let mut export = tempfile::tempfile().map_err(failure)?;
    let mut input = response.body_mut().as_reader();
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let mut last = None;
    loop {
        let count = input
            .read(chunk.as_mut())
            .map_err(|error| http_transport_error(error.into(), true))?;
        if count == 0 {
            break;
        }
        export.write_all(&chunk[..count]).map_err(failure)?;
        last = Some(chunk[count - 1]);
    }
    if last.is_some_and(|byte| byte != b'\n') {
        export.write_all(b"\n").map_err(failure)?;
    }
    export.rewind().map_err(failure)?;
    Ok(export)
}

fn cli_matches(
    mut arguments: Vec<std::ffi::OsString>,
) -> std::result::Result<clap::ArgMatches, clap::Error> {
    let parser = Options::command();
    // Everything after the selected Codex subcommand belongs to Codex, including
    // flags that Tix otherwise understands and any literal argument separator.
    if let Some(index) = (1..arguments.len()).find(|&index| {
        arguments[index] == "codex"
            && parser
                .clone()
                .try_get_matches_from(&arguments[..=index])
                .is_ok_and(|matches| matches.subcommand_name() == Some("codex"))
    }) {
        arguments.insert(index + 1, "--".into());
    }
    parser.try_get_matches_from(arguments)
}

const RESUME_HINT: &str = "Run tix review inspect ID to read the held review. Then use tix review resume --help to requeue the ticket.";

fn parse_hint(error: &clap::Error) -> Option<&'static str> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    match (error.kind(), error.get(ContextKind::InvalidSubcommand)) {
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(name))) if name == "worktree" => {
            Some(
                "Run tix credentials workspace in the linked Git worktree to inspect its binding. To enroll it for a task, run tix init --worktree --task ID there from an operator shell outside a signing session. See tix init --help for other scopes.",
            )
        }
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(name))) if name == "admin" => {
            Some(
                "Use the profile authorized for the administrator operation with tix --profile NAME COMMAND. Inspect the current binding with tix credentials workspace.",
            )
        }
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(name))) if name == "profile" => {
            Some(
                "Select a signer with tix --profile NAME COMMAND. Inspect the checkout enrollment with tix credentials workspace.",
            )
        }
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(name))) if name == "resume" => {
            Some(RESUME_HINT)
        }
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(name))) if name == "closeout" => {
            Some("Use tix review closeout --help for detached review closeout.")
        }
        _ => None,
    }
}

fn nested_parse_hint(error: &clap::Error, args: &[std::ffi::OsString]) -> Option<&'static str> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    match (error.kind(), error.get(ContextKind::InvalidSubcommand)) {
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(name)))
            if args
                .windows(2)
                .any(|pair| pair[0] == "actions" && pair[1] == name.as_str()) =>
        {
            Some("Use tix actions list TASK to read a task's recorded actions.")
        }
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn ontology_parse_error_points_to_the_existing_check_without_other_hints() {
    let rejected = |name: &str| cli_matches(["tix", name].map(Into::into).into()).unwrap_err();
    let ontology_err = rejected("ontology");
    assert_eq!(ontology_err.exit_code(), 2);
    assert!(ontology_err.to_string().contains("verify-preflight"));
    assert!(parse_hint(&ontology_err).is_none());
    assert!(parse_hint(&rejected("not-a-tix-command")).is_none());
}

#[cfg(test)]
#[test]
fn worktree_parse_error_points_to_setup_and_credentials_without_running_them() {
    let error = cli_matches(["tix", "worktree"].map(Into::into).into()).unwrap_err();
    assert_eq!(error.exit_code(), 2);
    let hint = parse_hint(&error).expect("worktree discovery hint");
    let inspect = hint.find("tix credentials workspace").unwrap();
    let enroll = hint.find("tix init --worktree --task ID").unwrap();
    assert!(inspect < enroll);
    assert!(hint.contains("operator shell outside a signing session"));
    assert!(hint.contains("tix init --help"));
}

fn main() -> ExitCode {
    let arguments: Vec<_> = env::args_os().collect();
    if let Some(page) = role_help::page(&arguments) {
        return match io::stdout().lock().write_all(page.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    recovery_budget::initialize();
    let clock = Clock::start();
    let mut matches = cli_matches(arguments.clone()).unwrap_or_else(|error| {
        let code = u8::try_from(error.exit_code()).unwrap_or(2);
        if code != 0 {
            execution_trace::begin_recovery(vec!["parse".into()], false);
            execution_trace::finish_recovery(clock, code, true);
        }
        if code != 0
            && (1..arguments.len()).any(|index| {
                arguments[index] == "signup"
                    && Options::command()
                        .try_get_matches_from(&arguments[..=index])
                        .is_ok_and(|matches| matches.subcommand_name() == Some("signup"))
            })
        {
            eprintln!("Invalid signup arguments. See tix signup --help.");
            std::process::exit(error.exit_code());
        }
        if trace_store::TraceStore::might_be_enabled() {
            execution_trace::parse_exit(clock, &error);
        }
        let hint = parse_hint(&error);
        if hint == Some(RESUME_HINT)
            && (1..arguments.len()).any(|index| {
                arguments[index] == "resume"
                    && Options::command()
                        .subcommand_required(false)
                        .arg_required_else_help(false)
                        .try_get_matches_from(&arguments[..index])
                        .is_ok_and(|matches| matches.subcommand_name().is_none())
            })
        {
            eprintln!("Unrecognized command 'resume'. {RESUME_HINT}");
            std::process::exit(error.exit_code());
        }
        if let Some(hint) = hint
            .filter(|hint| *hint != RESUME_HINT)
            .or_else(|| nested_parse_hint(&error, &arguments))
        {
            let _ = error.print();
            eprintln!("{hint}");
            std::process::exit(error.exit_code());
        }
        error.exit()
    });
    let given = |name| matches.value_source(name) == Some(ValueSource::CommandLine);
    let ci_profile_explicit = given("profile");
    let origin_explicit = given("origin");
    let explicit_signer = given("profile") || given("identity_file");
    let explicit_site = given("site");
    let access_target_explicit = given("origin") && given("project");
    let explicit_agent_scope_override =
        explicit_signer || explicit_site || given("origin") || given("project");
    let mut command = Vec::new();
    let mut level = &matches;
    while let Some((name, child)) = level.subcommand() {
        command.push(name.to_owned());
        level = child;
    }
    let options = Options::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| {
        execution_trace::begin_recovery(command.clone(), false);
        execution_trace::finish_recovery(clock, u8::try_from(error.exit_code()).unwrap_or(2), true);
        error.exit()
    });
    let access = match &options.command {
        Command::Join(submit) => Some(access_request::Action::Join(submit)),
        Command::Access(command) => Some(access_request::Action::Access(command)),
        _ => None,
    };
    if let Some(access) = access {
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(io::stdin().is_terminal() && io::stderr().is_terminal());
        return match access.run(
            &options,
            access_target_explicit && ci_profile_explicit,
            access_target_explicit,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Command::HumanListener(listener) = &options.command {
        return match listener.run(options.origin.as_deref().filter(|_| origin_explicit)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::FAILURE
            }
        };
    }
    if let Command::WorkerProof { manifest } = &options.command {
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(io::stdin().is_terminal() && io::stderr().is_terminal());
        return match agent_session_proof(
            manifest,
            options.origin.as_deref().filter(|_| origin_explicit),
            options.profile.as_deref().filter(|_| ci_profile_explicit),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::Home(action) = &options.command {
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(io::stdin().is_terminal() && io::stderr().is_terminal());
        return match action.run(
            options.origin.as_deref().filter(|_| origin_explicit),
            options.profile.as_deref().filter(|_| ci_profile_explicit),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::Passkey(action) = &options.command {
        let explicit_origin = options.origin.as_deref().filter(|_| origin_explicit);
        let explicit_profile = options.profile.as_deref().filter(|_| ci_profile_explicit);
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(io::stdin().is_terminal() && io::stderr().is_terminal());
        return match action.run(&options, explicit_origin, explicit_profile) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::Chatgpt(action) = &options.command {
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(io::stdin().is_terminal() && io::stderr().is_terminal());
        return match action.run() {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::Ci(action) = &options.command
        && !matches!(
            action.as_ref(),
            ci_sign::Action::Project(_) | ci_sign::Action::Ops(_)
        )
    {
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(io::stdin().is_terminal() && io::stderr().is_terminal());
        return match action.run(options.profile.as_deref().filter(|_| ci_profile_explicit)) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::Secrets(claim_commands::SecretsCommand::Runtime(runtime)) = &options.command
        && let Err((code, error)) = runtime.fence_controller_channel()
    {
        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
        return ExitCode::from(code);
    }
    if let Command::Agent(agent) = &options.command {
        return agent.run(explicit_agent_scope_override);
    }
    if let Command::Watch(args) = &options.command
        && let Err(error) = validate_watch_queue(args.queue.as_deref(), args.status.as_deref())
    {
        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
        return ExitCode::from(2);
    }
    if let Command::Preflight(args) = &options.command {
        return doctor::preflight::run(args, &options);
    }
    if let Command::Doctor(args) = &options.command {
        return doctor::run(args, &options);
    }
    if let Command::Add(args) = &options.command
        && let Err((code, error)) = args.validate_input_mode()
    {
        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
        return ExitCode::from(code);
    }
    if let Command::Resolve(args) = &options.command
        && let Err((code, error)) = args.validate()
    {
        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
        return ExitCode::from(code);
    }
    if let Command::Ci(action) = &options.command
        && let ci_sign::Action::Ops(command) = action.as_ref()
    {
        return match command.execute() {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                if !error.is_empty() {
                    eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                }
                ExitCode::from(code)
            }
        };
    }
    if let Command::Platform(platform) = &options.command {
        return match platform {
            PlatformCommand::Code(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    ExitCode::FAILURE
                }
            },
            PlatformCommand::Cloud(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Config(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Ontology(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Pool(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Cloudflare(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Devcontainer(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Plugin(command) => match command.execute() {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, error)) => {
                    if !error.is_empty() {
                        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                    }
                    ExitCode::from(code)
                }
            },
            PlatformCommand::Turn(command) => {
                let disallowed_turn_override = if matches!(
                    command.as_ref(),
                    tixology_cli::turn_cmd::TurnCommand::VerifyBrief { .. }
                ) {
                    explicit_signer || explicit_site || origin_explicit
                } else {
                    explicit_agent_scope_override
                };
                if disallowed_turn_override {
                    eprintln!(
                        "{}: global --origin/--project/--profile/--site/--identity-file flags are not supported with 'tix turn'; pass environment selectors instead",
                        env!("CARGO_BIN_NAME")
                    );
                    return ExitCode::from(2);
                }
                match command.execute() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err((code, error)) => {
                        if !error.is_empty() {
                            eprintln!("{error}");
                        }
                        ExitCode::from(code)
                    }
                }
            }
        };
    }
    if let Command::WorkerCapabilities { capabilities } = options.command {
        let capabilities = match capabilities.unwrap_or_default().with_local_platform() {
            Ok(capabilities) => capabilities,
            Err(error) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                return ExitCode::from(2);
            }
        };
        return match writeln!(io::stdout().lock(), "{}", json!(capabilities)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    if let Some(capabilities) = command_capabilities(&options.command) {
        return match writeln!(io::stdout().lock(), "{capabilities}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    #[cfg(feature = "workflow-role-preview")]
    if let Some(result) = match &options.command {
        Command::Workflow(WorkflowCommand::Catalog(command)) => workflow_catalog::offline(command),
        Command::Registry(registry_sync::Command::Rehearse(command)) => {
            Some(workflow_catalog::rehearse_registry(command))
        }
        _ => None,
    } {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::ActivityWatchFiles { root, git_dir } = &options.command {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let result = activity_watch_files::run(root, git_dir.as_deref());
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let result = {
            let _ = (root, git_dir);
            writeln!(io::stdout().lock(), "{}", json!({"gap": "unavailable"}))
        };
        return if result.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if let Command::DashboardInvite(command) = &options.command {
        let report_error = command.can_report_error();
        #[cfg(target_os = "macos")]
        keystore::configure_interaction(false);
        return match run(options, explicit_signer, explicit_site) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                if report_error {
                    eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                }
                ExitCode::from(code)
            }
        };
    }
    if matches!(
        options.command,
        Command::Credentials(lifecycle::Command::Gc { dry_run: true, .. })
    ) {
        return match lifecycle::collect_explicit(true)
            .and_then(|report| writeln!(io::stdout().lock(), "{report}").map_err(failure))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    if let Command::Credentials(lifecycle::Command::Gc {
        interactive: true,
        limit,
        ..
    }) = &options.command
    {
        return match lifecycle::collect_interactive(*limit).and_then(|report| {
            writeln!(io::stdout().lock(), "{report}").map_err(failure)?;
            Ok(report["failed"].as_u64().unwrap_or_default() > 0
                || report["inspection_failed"].as_u64().unwrap_or_default() > 0
                || report["remaining"].is_null())
        }) {
            Ok(true) => ExitCode::FAILURE,
            Ok(false) => ExitCode::SUCCESS,
            Err((code, error)) => {
                eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
                ExitCode::from(code)
            }
        };
    }
    execution_trace::begin_recovery(command.clone(), options.debug);
    let is_trace_control = matches!(options.command, Command::Trace(_));
    let can_update_catalog = !matches!(
        options.command,
        Command::Trace(_)
            | Command::Init(_)
            | Command::Setup(_)
            | Command::Dashboard(_)
            | Command::Signup(_)
            | Command::Whoami
            | Command::Registry(_)
            | Command::Workflow(WorkflowCommand::Catalog(_) | WorkflowCommand::Validate { .. })
    );
    #[cfg(feature = "workflow-role-preview")]
    let can_update_catalog = can_update_catalog
        && !matches!(
            options.command,
            Command::Workflow(WorkflowCommand::Integration(
                workflow_integration::IntegrationCommand::Merge(_)
            ))
        );
    #[cfg(target_os = "macos")]
    keystore::configure_interaction(allows_keychain_ui(
        &options.command,
        io::stdin().is_terminal() && io::stderr().is_terminal(),
    ));
    let result = if is_trace_control {
        execution_trace::run_control(options)
    } else {
        execution_trace::begin(clock, &options, command);
        run(options, explicit_signer, explicit_site)
    };
    if can_update_catalog && result.is_ok() {
        workflow_catalog::on_cli_use();
    }
    let code = result.as_ref().err().map_or(0, |(code, _)| *code);
    execution_trace::finish_recovery(clock, code, false);
    if !is_trace_control {
        execution_trace::finish(clock, code);
    }
    if let Err((_, error)) = result {
        eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
    }
    ExitCode::from(code)
}

#[cfg(target_os = "macos")]
fn allows_keychain_ui(command: &Command, terminal: bool) -> bool {
    match command {
        Command::Session(session::Control::Run { no_prompt, .. }) => !no_prompt,
        Command::Session(session::Control::Daemon(daemon)) => {
            !daemon.no_prompt && !session::active()
        }
        Command::Codex { .. } => terminal && !session::active(),
        Command::Learn(command) if matches!(command.as_ref(), knowledge::Learn::Session(_)) => {
            terminal && !session::active()
        }
        Command::Key(_)
        | Command::Signup(_)
        | Command::Whoami
        | Command::Init(_)
        | Command::Setup(_)
        | Command::Authority(_)
        | Command::Login
        | Command::Logout
        | Command::Subagent(agent::SubagentCommand::New(_)) => terminal,
        _ => false,
    }
}

fn command_capabilities(command: &Command) -> Option<Value> {
    let protocols: &[&str] = match command {
        Command::TurnUpdate {
            capabilities: true, ..
        } => &[
            agent::DETACHED_REVIEW_PROTOCOL,
            agent::ATTENDED_RECOVERY_PROTOCOL,
        ],
        Command::ClaimNext(args) if args.capabilities => &[
            "bound-claim-next-v1",
            "managed-claim-admission-v1",
            agent::EXECUTION_BRIEF_PROTOCOL,
            "managed-secret-recipient-v1",
        ],
        _ => return None,
    };
    Some(json!({"protocols": protocols}))
}

fn read_workflow_source(path: &Path) -> std::result::Result<String, CliError> {
    use tixology_workflow::{MAX_SOURCE_BYTES, ValidationError};

    let reader: Box<dyn Read> = if path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(input_error)?)
    };
    let mut source = Vec::new();
    reader
        .take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut source)
        .map_err(input_error)?;
    if source.len() > MAX_SOURCE_BYTES {
        return Err(input_error(ValidationError::Limit));
    }
    String::from_utf8(source).map_err(input_error)
}

fn validate_workflow(path: &Path) -> std::result::Result<(), CliError> {
    let source = read_workflow_source(path)?;
    let package = tixology_workflow::Package::parse_turtle(&source).map_err(input_error)?;
    writeln!(
        io::stdout().lock(),
        "{}",
        json!({
            "id": package.id(),
            "version": package.version(),
            "digest": hex::encode(package.digest()),
            "initial": package.initial(),
        })
    )
    .map_err(failure)
}

fn run(
    mut options: Options,
    explicit_signer: bool,
    explicit_site: bool,
) -> std::result::Result<(), CliError> {
    if matches!(
        options.command,
        Command::Transcription(transcription::Command::FixtureDigest)
    ) {
        return writeln!(io::stdout().lock(), "{}", transcription::fixture_digest())
            .map_err(failure);
    }
    let invitation_delivery = if let Command::DashboardInvite(command) = &options.command {
        command.prepare(options.debug)?
    } else {
        None
    };
    if let Command::Learn(command) = &options.command {
        match command.as_ref() {
            knowledge::Learn::Session(args) => return args.run(),
            knowledge::Learn::CommitOrigin(args) => return args.run(),
            _ => {}
        }
    }
    if let Command::Stale(args) = &options.command
        && let Some(path) = &args.replay
    {
        return args.run_replay(path);
    }
    if matches!(&options.command, Command::Current(args) if args.id.is_none())
        && env::var_os("TIXOLOGY_TURN_BINDING").is_none()
    {
        return Err(input_error(
            "current requires a turn binding or an explicit tix ID",
        ));
    }
    if let Command::Workflow(WorkflowCommand::Catalog(command)) = &options.command {
        return workflow_catalog::run(command, &options);
    }
    if let Command::Dashboard(args) = &options.command {
        return dashboard::run(args, &options);
    }
    if let Command::ProjectStatus(args) = &options.command
        && args.is_url_only()
        && options.site.is_none()
        && let Some(origin) = options.origin.as_deref()
    {
        return args.print_url(origin);
    }
    if let Command::Workflow(WorkflowCommand::Validate { file }) = &options.command {
        return validate_workflow(file);
    }
    if let Command::Template(args) = &options.command
        && args.path.is_none()
    {
        return ticket_lint::template(args, options.project.as_deref(), None);
    }
    let import = prepare_import(&options.command).map_err(|error| {
        if matches!(error.downcast_ref::<PackError>(), Some(PackError::Sink(_))) {
            failure(error)
        } else {
            input_error(error)
        }
    })?;
    let import = match import {
        Some(ImportPreparation::Preflight(report)) => {
            return writeln!(io::stdout().lock(), "{report}").map_err(failure);
        }
        other => other,
    };
    #[cfg(not(target_os = "macos"))]
    if let Command::Session(session::Control::Run {
        no_prompt: true, ..
    }) = options.command
    {
        return Err(input_error(
            "session run --no-prompt is supported on macOS only",
        ));
    }
    #[cfg(not(target_os = "macos"))]
    if matches!(&options.command,Command::Session(session::Control::Daemon(daemon)) if daemon.no_prompt)
    {
        return Err(input_error(
            "session daemon --no-prompt is supported on macOS only",
        ));
    }
    let codex = matches!(options.command, Command::Codex { .. });
    let inherited_session = session::active();
    if codex {
        if env::var_os("TIXOLOGY_TURN_BINDING").is_some()
            || env::var_os("TIXOLOGY_HOOK_ACTIVATION").is_some()
            || env::var_os("TIXOLOGY_AUTHORIZED_ATTEMPT").is_some()
        {
            return Err(input_error("launch managed turns with agent-launch.py"));
        }
        if inherited_session {
            session::require_complete()?;
        }
    }
    if matches!(options.command, Command::Session(session::Control::Check)) {
        session::require_active()?;
    }
    let starting_session = matches!(
        options.command,
        Command::Session(session::Control::Run { .. } | session::Control::Daemon(_))
    ) || (codex && !inherited_session);
    if inherited_session
        && matches!(&options.command, Command::Init(args) if args.enrolls_worktree())
    {
        return Err(input_error(
            "run tix init --worktree from the linked checkout in an operator shell outside the signing session",
        ));
    }
    if inherited_session {
        let blocked = match &options.command {
            Command::Session(session::Control::Run { .. }) => Some("session run"),
            Command::Session(session::Control::Identity(_) | session::Control::Daemon(_)) => {
                Some("session")
            }
            Command::Key(_) => Some("key"),
            Command::Signup(_) => Some("signup"),
            Command::Init(_) => Some("init"),
            Command::Setup(_) => Some("setup"),
            Command::Authority(AuthorityCommand::Status) => Some("authority status"),
            Command::Authority(_) => Some("authority"),
            Command::Login => Some("login"),
            Command::Logout => Some("logout"),
            Command::Subagent(agent::SubagentCommand::New(_)) => Some("subagent new"),
            Command::Secrets(claim_commands::SecretsCommand::Runtime(command))
                if !command.allowed_in_signing_session() =>
            {
                Some("secrets")
            }
            _ => None,
        };
        if let Some(command) = blocked {
            return Err(input_error(format!(
                "Open a separate operator terminal outside tix session run and run tix {command} there."
            )));
        }
    }
    if let Command::Session(session::Control::Identity(op)) = options.command {
        let target = session::Target::new(options.origin.as_deref(), options.project.as_deref())?;
        let value = session::identity::apply(&target, op)?;
        return writeln!(io::stdout().lock(), "{value}").map_err(failure);
    }
    if matches!(
        options.command,
        Command::Session(session::Control::Daemon(_))
    ) && [
        "TIXOLOGY_TURN_BINDING",
        "TIXOLOGY_HOOK_ACTIVATION",
        "TIXOLOGY_AUTHORIZED_ATTEMPT",
        "TIXOLOGY_LEASE_TOKEN",
    ]
    .iter()
    .any(|name| env::var_os(name).is_some())
    {
        return Err(input_error("run the daemon outside a managed turn"));
    }
    if let Command::Credentials(lifecycle::Command::Gc { dry_run, .. }) = &options.command {
        let report = lifecycle::collect_explicit(*dry_run)?;
        return writeln!(io::stdout().lock(), "{report}").map_err(failure);
    }
    if matches!(
        options.command,
        Command::Credentials(lifecycle::Command::CleanupStatus)
    ) {
        let report = lifecycle::cleanup_status()?;
        return writeln!(io::stdout().lock(), "{report}").map_err(failure);
    }
    if let Command::Credentials(lifecycle::Command::Workspace { workspace }) = &options.command {
        return scope_config::print_workspace(&options, workspace.as_deref());
    }
    if matches!(
        options.command,
        Command::Authority(AuthorityCommand::Status)
    ) {
        let origin = authority_status_origin(&options)?;
        return run_authority(AuthorityCommand::Status, &origin, None, None);
    }
    if matches!(
        options.command,
        Command::Credentials(lifecycle::Command::Binding)
    ) {
        return scope_config::print_binding_diagnostic(&options);
    }
    if starting_session && init::has_env_credentials() {
        return Err(input_error(
            "signing session requires a native Nostr profile",
        ));
    }
    if let Command::Credentials(lifecycle::Command::Attach {
        pid,
        require_worker: true,
    }) = options.command
    {
        session::require_complete()?;
        let pointer = options
            .identity_file
            .as_deref()
            .map(agent::read_pointer)
            .transpose()?;
        if let (Some(profile), Some(pointer)) = (&options.profile, &pointer)
            && profile != &pointer.profile
        {
            return Err(input_error(
                "profile conflicts with the selected identity file",
            ));
        }
        let profile = pointer
            .as_ref()
            .map(|pointer| pointer.profile.as_str())
            .or(options.profile.as_deref());
        let expected_key = pointer.as_ref().map(|pointer| pointer.public_key.as_str());
        let target = session::Target::new(options.origin.as_deref(), options.project.as_deref())?;
        return session::attach_worker(&target, profile, expected_key, pid);
    }
    if let Command::Signup(command) = &options.command {
        return command.run(&options, explicit_signer);
    }
    let supplied_profile = options.profile.clone();
    let mut pointer_credentials = None;
    let pointer = if let Some(path) = options.identity_file.as_deref() {
        if (starting_session || codex) && path == Path::new("-") {
            return Err(input_error(
                "signing session requires an identity file path",
            ));
        }
        let pointer = agent::read_pointer(path)?;
        if options
            .profile
            .as_deref()
            .is_some_and(|selected| selected != pointer.profile)
        {
            return Err(input_error(
                "profile conflicts with the selected identity file",
            ));
        }
        if !starting_session {
            pointer_credentials = Some(agent::pointer_credentials(&pointer)?);
        }
        options.profile = Some(pointer.profile.clone());
        Some(pointer)
    } else {
        None
    };
    let use_client_defaults = !matches!(
        options.command,
        Command::Authority(_)
            | Command::Init(_)
            | Command::Setup(_)
            | Command::Key(_)
            | Command::SpiffePrincipal { .. }
            | Command::JwtPrincipal { .. }
    );
    let inherited_explicit_selection = options.profile.is_some() && session::explicit_selection();
    let checkout_clock = Clock::start();
    let resolved = if use_client_defaults {
        scope_config::apply_defaults(
            &mut options,
            explicit_signer || inherited_explicit_selection,
            explicit_site || inherited_explicit_selection,
            &mut pointer_credentials,
        )
    } else {
        Ok((false, None))
    };
    execution_trace::emit(TraceKind::Checkout, checkout_clock, |event| {
        event.outcome = Some(
            match &resolved {
                Ok((true, _)) => "scoped",
                Ok((false, _)) => "defaults",
                Err(_) => "failure",
            }
            .into(),
        );
    });
    let (scoped, scoped_credentials) = resolved?;
    if let Command::Credentials(lifecycle::Command::Attach { pid, .. }) = options.command {
        lifecycle::attach(options.profile.as_deref(), pid)?;
        return Ok(());
    }
    if matches!(options.command, Command::Approvals { wait: true, .. })
        || (matches!(&options.command, Command::ClaimNext(args) if args.wait)
            && env::var_os("TIXOLOGY_TURN_BINDING").is_none())
    {
        lifecycle::attach(options.profile.as_deref(), std::process::id())?;
    }
    if !starting_session
        && !matches!(options.command, Command::Whoami)
        && !matches!(&options.command, Command::ProjectStatus(args) if args.is_url_only())
        && !session::active()
        // A provisioning retry must reserve its existing worker before a
        // sweep can decide that the previous launch has expired.
        && !matches!(&options.command, Command::Subagent(agent::SubagentCommand::New(_)))
        && let Err((_, cause)) = lifecycle::collect(false)
    {
        eprintln!("Credential cleanup pending: {cause}. Retry with tix credentials gc.");
    }
    if let Command::Init(args) = &options.command {
        return init::run(args, &options);
    }
    if let Command::SpiffePrincipal { spiffe_id, project } = &options.command {
        validate_id(project).map_err(input_error)?;
        let principal =
            tixology_identity::spiffe_principal(spiffe_id, project).map_err(input_error)?;
        return writeln!(io::stdout().lock(), "{principal}").map_err(failure);
    }
    if let Command::JwtPrincipal {
        issuer,
        subject,
        project,
    } = &options.command
    {
        validate_id(project).map_err(input_error)?;
        if issuer.is_empty() || subject.is_empty() {
            return Err(input_error("JWT issuer and subject must be nonempty"));
        }
        let principal = jwt_principal(issuer, subject, project);
        return writeln!(io::stdout().lock(), "{principal}").map_err(failure);
    }
    if let Command::Key(command) = options.command {
        let profile = options
            .profile
            .as_deref()
            .unwrap_or(keystore::DEFAULT_PROFILE);
        let key = match command {
            KeyCommand::Generate => keystore::generate(profile)?,
            KeyCommand::Import => {
                let input = io::stdin();
                if input.is_terminal() {
                    return Err(input_error("key import requires redirected standard input"));
                }
                keystore::import(profile, input.lock())?
            }
        };
        return writeln!(io::stdout().lock(), "{key}").map_err(failure);
    }
    if let Command::Setup(args) = options.command {
        if options.profile.is_some() {
            return Err(input_error(
                "use setup's --url option and let setup manage its signing profiles",
            ));
        }
        return setup::run(args, options.site);
    }
    if use_client_defaults && !scoped && options.site.is_none() {
        if !matches!(options.command, Command::Whoami)
            && (options.origin.is_none() || options.project.is_none())
            && let Some(profile) = &options.profile
            && let Some((origin, project)) = lifecycle::project_target(profile)?
        {
            options.origin.get_or_insert(origin);
            options.project.get_or_insert(project);
        }
        init::apply_defaults(&mut options)?;
    }
    let site = options
        .site
        .as_deref()
        .map(setup::SiteConfig::load)
        .transpose()?;
    let mut origin = match (&site, options.origin) {
        (Some(site), Some(origin)) if origin.trim_end_matches('/') != site.origin => {
            return Err(input_error(
                "--origin must match the selected site's configured origin",
            ));
        }
        (Some(site), _) => Some(site.origin.clone()),
        (None, origin) => origin,
    };
    execution_trace::bind_recovery(origin.as_deref(), options.project.as_deref());
    if let Command::ProjectStatus(args) = &options.command
        && args.is_url_only()
    {
        let origin = origin.as_deref().ok_or_else(|| {
            input_error("--url requires --origin, a configured checkout, or a --profile")
        })?;
        return args.print_url(origin);
    }
    if let Command::Authority(command) = options.command {
        let origin = origin
            .ok_or_else(|| input_error("set TIXOLOGY_ORIGIN, use --origin or select --site"))?;
        return run_authority(command, &origin, site.as_ref(), options.profile.as_deref());
    }
    if matches!(options.command, Command::Login | Command::Logout) {
        let name = options
            .profile
            .as_deref()
            .ok_or_else(|| input_error("login requires a named OIDC profile"))?;
        let Some(federation::Profile::Oidc(config)) = federation::Profile::load(name)? else {
            return Err(input_error("login requires a named OIDC profile"));
        };
        if matches!(options.command, Command::Logout) {
            return config.logout(name);
        }
        let project = options
            .project
            .as_deref()
            .ok_or_else(|| input_error("login requires a project"))?;
        validate_id(project).map_err(input_error)?;
        return config.login(name, project, origin.as_deref());
    }
    let session_target = if codex || matches!(options.command, Command::Session(_)) {
        Some(session::Target::new(
            origin.as_deref(),
            options.project.as_deref(),
        )?)
    } else {
        None
    };
    let identity_clock = Clock::start();
    let selected = (|| match (&site, options.profile.as_deref()) {
        _ if let Some(credentials) = scoped_credentials.or(pointer_credentials) => Ok(credentials),
        (Some(site), None) => site.credentials(false),
        (_, profile) if session::active() || pointer.is_some() => Credentials::from_env(profile),
        (_, Some(name)) if starting_session && federation::Profile::load(name)?.is_some() => Err(
            input_error("signing session requires a native Nostr profile"),
        ),
        (_, Some(name))
            if options.identity_file.is_none()
                && let Some(profile) = federation::Profile::load(name)? =>
        {
            if matches!(options.command, Command::Whoami) {
                return Err(input_error("whoami requires a Nostr signing profile"));
            }
            origin.get_or_insert_with(|| profile.origin().to_owned());
            execution_trace::bind_recovery(origin.as_deref(), options.project.as_deref());
            profile.credentials(name, origin.as_deref())
        }
        (_, profile) => Credentials::from_env(profile),
    })();
    execution_trace::identity(identity_clock, &selected, options.project.as_deref());
    let credentials = selected?;
    if let Some(target) = session_target {
        if matches!(options.command, Command::Session(session::Control::Check)) {
            return session::check(&target, &credentials);
        }
        if let Some(pointer) = pointer
            && credentials.public_key().map_err(input_error)? != pointer.public_key
        {
            return Err(input_error(
                "selected identity does not match the pinned public key",
            ));
        }
        let site_profile = site.as_ref().map(|site| site.profile(false));
        let profile = options
            .profile
            .as_deref()
            .or(site_profile.as_deref())
            .unwrap_or(keystore::DEFAULT_PROFILE);
        let launch = session::Launch {
            profile,
            supplied_profile: supplied_profile.as_deref(),
            explicit_selection: explicit_signer,
            identity_file: options.identity_file.as_deref(),
            site: options.site.as_deref(),
            target,
            attended_recovery: matches!(
                options.command,
                Command::Session(session::Control::Run {
                    attended_recovery: true,
                    ..
                })
            ),
        };
        let command = match options.command {
            Command::Session(session::Control::Run { command, .. }) => command,
            Command::Session(session::Control::Daemon(daemon)) => {
                return daemon.run(launch, &credentials);
            }
            Command::Codex { mut arguments } => {
                arguments.insert(0, "codex".into());
                let signer = credentials.public_key().map_err(input_error)?;
                codex_release::command(arguments, signer)
            }
            _ => {
                unreachable!("validated signing session target requires a signing session command")
            }
        };
        return match (codex, inherited_session) {
            (true, true) => session::exec_inherited(&command, launch, &credentials),
            (true, false) => session::run_interactive(&command, launch, &credentials),
            (false, _) => session::run(&command, launch, &credentials),
        };
    }

    if matches!(options.command, Command::Whoami) {
        let site_profile = site.as_ref().map(|site| site.profile(false));
        let profile = options.profile.as_deref().or(site_profile.as_deref());
        let profile =
            profile.or_else(|| (!init::has_env_credentials()).then_some(keystore::DEFAULT_PROFILE));
        let key = credentials.public_key().map_err(input_error)?;
        return human_identity::print(profile, &key);
    }
    if matches!(options.command, Command::Pubkey) {
        let key = credentials.public_key().map_err(input_error)?;
        return writeln!(io::stdout().lock(), "{key}").map_err(failure);
    }
    let origin = origin.ok_or_else(|| input_error("set TIXOLOGY_ORIGIN or use --origin"))?;
    let project = options
        .project
        .ok_or_else(|| input_error("set TIXOLOGY_PROJECT or use --project"))?;
    if let Command::Artifact(command) = &options.command {
        use artifact_links::{Command, transfer};
        match command.as_ref() {
            Command::Upload(upload) => {
                return transfer::upload(upload, &origin, &project, &credentials);
            }
            Command::Download { id, output } => {
                return transfer::download(id, output, &origin, &project, &credentials);
            }
            _ => {}
        }
    }
    if let Command::Transcription(command) = options.command {
        return transcription::run(command, &origin, &project, &credentials);
    }
    if matches!(&options.command, Command::Ci(action) if matches!(action.as_ref(), ci_sign::Action::Project(_)))
    {
        if let Command::Ci(action) = options.command
            && let ci_sign::Action::Project(action) = *action
        {
            return action.run(&origin, &project, &credentials);
        }
        unreachable!();
    }
    if let Command::Template(args) = &options.command {
        let connection = knowledge::Connection::new(&origin, &project, &credentials);
        return ticket_lint::template(args, Some(&project), Some(&connection));
    }
    if let Command::Secrets(claim_commands::SecretsCommand::TaskReadiness {
        ticket,
        worker,
        expected_revision,
    }) = options.command
    {
        return secrets_runtime::task_readiness(
            &origin,
            &project,
            &credentials,
            &ticket,
            &worker,
            expected_revision,
        );
    }
    if let Command::Secrets(claim_commands::SecretsCommand::ClaimReadiness {
        ticket,
        generation,
        revision,
    }) = options.command
    {
        return secrets_runtime::claim_readiness(
            &origin,
            &project,
            &credentials,
            &ticket,
            &generation,
            revision,
        );
    }
    if let Command::Secrets(claim_commands::SecretsCommand::Runtime(cmd)) = options.command {
        let site_profile = site.as_ref().map(|site| site.profile(false));
        return secrets_runtime::run(
            cmd,
            &origin,
            &project,
            &credentials,
            options.profile.as_deref().or(site_profile.as_deref()),
        );
    }
    if let Command::DashboardInvite(command) = options.command {
        return command.run(invitation_delivery, &origin, &project, &credentials);
    }
    if let Command::ProjectStatus(args) = options.command {
        return args.run(&origin, &project, &credentials);
    }
    if let Command::Registry(registry_sync::Command::Sync(args)) = options.command {
        return registry_sync::run(args, &origin, &project, &credentials);
    }
    match import {
        Some(ImportPreparation::Request(request)) => {
            let url = request.url(&origin, &project).map_err(input_error)?;
            return send(request, url, &credentials);
        }
        Some(ImportPreparation::Stage(upload, check)) => {
            return upload.publish(&origin, &project, &credentials, check);
        }
        Some(ImportPreparation::Preflight(_)) => unreachable!("preflight already returned"),
        None => {}
    }
    match &options.command {
        Command::Ready(args) => args.worker.verify(&origin, &project, &credentials)?,
        Command::Blocked(args) => args.worker.verify(&origin, &project, &credentials)?,
        Command::Why(args) => args.worker.verify(&origin, &project, &credentials)?,
        Command::Claim(args) => args.worker.verify(&origin, &project, &credentials)?,
        Command::ClaimNext(args) => args.worker.verify(&origin, &project, &credentials)?,
        _ => {}
    }
    match &options.command {
        Command::Watch(args) => {
            if let WatchArgs {
                stage: Some(stage),
                phase: Some(phase),
                task,
                cursor,
                ..
            } = args.as_ref()
            {
                return workflow_dispatch::watch(
                    *stage,
                    phase,
                    task.as_deref(),
                    cursor.clone(),
                    &origin,
                    &project,
                    &credentials,
                );
            }
        }
        Command::ClaimNext(args) if args.selection.is_dispatch() => {
            return workflow_dispatch::claim(
                &args.selection,
                args.wait,
                args.lease_seconds,
                args.operation_key.as_deref(),
                (args.provider_observation.as_deref(), &args.worker),
                workflow_dispatch::Connection::new(&origin, &project, &credentials),
            );
        }
        _ => {}
    }
    if let Command::Ticket(claim_commands::TicketCommand::CommentsPaged(args)) = &options.command
        && args.collect()
    {
        return claim_commands::pages::Connection::new(&origin, &project, &credentials)
            .comments(args);
    }
    let command = agent::dispatch(options.command, &origin, &project, &credentials)?;
    let Some(command) = command else {
        return Ok(());
    };
    let command = match command {
        Command::Create(args) => {
            return task_commands::create(args, &origin, &project, &credentials);
        }
        Command::Phase(PhaseCommand::Append(args)) => {
            return task_commands::append(args, &origin, &project, &credentials);
        }
        Command::Priority(args) => {
            return task_commands::priority(args, &origin, &project, &credentials);
        }
        Command::Read {
            id, record_access, ..
        } => {
            return claim_commands::pages::Connection::new(&origin, &project, &credentials)
                .read(&id, record_access || io::stdout().is_terminal());
        }
        Command::Phase(PhaseCommand::Status { id, .. }) => {
            return claim_commands::pages::Connection::new(&origin, &project, &credentials)
                .phase_status(&id);
        }
        Command::Review(args) => return args.run(&origin, &project, &credentials),
        Command::Phase(PhaseCommand::Register(args)) => {
            return args.run(&origin, &project, &credentials);
        }
        Command::Phase(PhaseCommand::Retire(args)) => {
            return args.run(&origin, &project, &credentials);
        }
        Command::Graph(args) => {
            return args.run(&origin, &project, &credentials);
        }
        Command::Knowledge(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials).knowledge(args);
        }
        Command::List(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials).list(args);
        }
        Command::Duplicates(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials).duplicates(args);
        }
        Command::Lint(args) => {
            let connection = knowledge::Connection::new(&origin, &project, &credentials);
            return ticket_lint::run(&connection, &project, args);
        }
        Command::Search(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials).search(args);
        }
        Command::History(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials)
                .previous(args, "history");
        }
        Command::Decisions(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials)
                .previous(args, "decisions");
        }
        Command::Learn(args) => {
            return knowledge::Connection::new(&origin, &project, &credentials).learn(*args);
        }
        other => other,
    };
    let is_watch = matches!(command, Command::Watch(_));
    let workflow_status_task = match &command {
        Command::Workflow(WorkflowCommand::Status { id }) => Some(id.clone()),
        _ => None,
    };
    let ready_limit = match &command {
        Command::Ready(args) => args.limit,
        _ => None,
    };
    let request = command.request(&credentials).map_err(input_error)?;
    let url = request.url(&origin, &project).map_err(input_error)?;
    if is_watch {
        watch(request, url, &credentials)
    } else {
        send_with_readback(
            request,
            url,
            &credentials,
            workflow_status_task.as_deref(),
            ready_limit,
        )
    }
}

fn authority_status_origin(options: &Options) -> std::result::Result<String, CliError> {
    if let Some(name) = &options.site {
        let site = setup::SiteConfig::load(name)?;
        if let Some(origin) = options.origin.as_deref()
            && canonical_origin(origin).map_err(input_error)?.0 != site.origin
        {
            return Err(input_error(
                "--origin must match the selected site's configured origin",
            ));
        }
        return Ok(site.origin);
    }
    if let Some(origin) = &options.origin {
        return Ok(origin.clone());
    }
    init::trace_target()?.0.ok_or_else(|| input_error(
        "Choose the public deployment origin with tix authority status --origin URL or select a configured --site."
    ))
}

fn run_authority(
    command: AuthorityCommand,
    origin: &str,
    site: Option<&setup::SiteConfig>,
    profile: Option<&str>,
) -> std::result::Result<(), CliError> {
    if matches!(command, AuthorityCommand::Status) {
        let status = setup::read_status(origin)?;
        return writeln!(io::stdout().lock(), "{status}").map_err(failure);
    }
    let cold = matches!(
        command,
        AuthorityCommand::Epoch { .. } | AuthorityCommand::Revoke { cold: true, .. }
    );
    if site.is_some() && cold && profile.is_some() {
        return Err(input_error(
            "cold administration uses the selected site's pinned cold profile",
        ));
    }
    if let AuthorityCommand::Epoch {
        id,
        working_profile: Some(working_profile),
        expires_at,
        ..
    } = &command
    {
        validate_id(id).map_err(input_error)?;
        return site
            .ok_or_else(|| input_error("--working-profile requires --site"))?
            .rotate(id, working_profile, *expires_at);
    }
    let request = match command {
        AuthorityCommand::Epoch {
            id,
            recipient,
            expires_at,
            ..
        } => {
            validate_id(&id).map_err(input_error)?;
            let recipient = recipient.ok_or_else(|| input_error("expected an epoch recipient"))?;
            nostr_public_key(&recipient).map_err(input_error)?;
            setup::epoch_request(&id, &recipient, expires_at)
        }
        AuthorityCommand::Secrets(cmd) => {
            let mut request = cmd.request().map_err(input_error)?;
            request.route = format!("{}{}", setup::AUTHORITY, request.route);
            request
        }
        AuthorityCommand::Grant { file } => {
            let body = read_json(&file).map_err(input_error)?;
            Request::new(
                Method::POST,
                format!("{}/grants", setup::AUTHORITY),
                Some(body),
            )
        }
        AuthorityCommand::Revoke { key, .. } => {
            check_principal(&key).map_err(input_error)?;
            Request::new(
                Method::POST,
                format!("{}/keys/{key}/revoke", setup::AUTHORITY),
                None,
            )
        }
        AuthorityCommand::Status => unreachable!("status request is unsigned"),
    };
    let credentials = match (site, profile) {
        (Some(site), None) => site.credentials(cold)?,
        (_, profile) => Credentials::from_env(profile)?,
    };
    if site.is_some() && cold {
        setup::verify_live_cold(origin, &credentials)?;
    }
    setup::send_authority(origin, &credentials, request)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::net::{TcpListener, TcpStream};

    use super::{Duration, watch_runtime::configure_watch_keepalive};
    use socket2::SockRef;

    #[test]
    fn subagent_provision_alias_parses_as_new() {
        use super::{Command, Options, agent::SubagentCommand};
        use clap::Parser;

        for group in ["subagent", "subagents"] {
            for action in ["new", "provision"] {
                let options = Options::try_parse_from([
                    "tix",
                    group,
                    action,
                    "--operation",
                    "retry-123",
                    "--grant",
                    "claim:/task/jobs/",
                    "--identity-out",
                    "identity.json",
                ])
                .unwrap_or_else(|error| panic!("{group} {action}: {error}"));
                assert!(matches!(
                    options.command,
                    Command::Subagent(SubagentCommand::New(_))
                ));
            }
        }
    }

    #[test]
    fn subagent_provision_help_describes_alias_and_retries() {
        use super::Options;
        use clap::{Parser, error::ErrorKind};

        for group in ["subagent", "subagents"] {
            let help = Options::try_parse_from(["tix", group, "--help"])
                .err()
                .expect("group help");
            assert_eq!(help.kind(), ErrorKind::DisplayHelp);
            let help = help.to_string();
            assert!(
                help.lines().any(
                    |line| line.trim_start().starts_with("new ") && line.contains("provision]")
                ),
                "{help}"
            );

            for action in ["new", "provision"] {
                let help = Options::try_parse_from(["tix", group, action, "--help"])
                    .err()
                    .expect("provisioning help");
                assert_eq!(help.kind(), ErrorKind::DisplayHelp);
                let help = help
                    .to_string()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                assert!(
                    help.contains("same signer, arguments, and --operation"),
                    "{help}"
                );
                assert!(help.contains("public signer reference for --identity-file"));
                assert!(help.contains("replacing any existing file"));
            }
        }
    }

    #[test]
    fn neighborhood_command_accepts_scoped_checksum_arguments() {
        use super::Options;
        use clap::Parser;
        let command = [
            "tix",
            "neighborhood",
            "urn:fixture:root",
            "--predicate",
            "urn:fixture:link",
            "--direction",
            "both",
            "--depth",
            "2",
            "--page-size",
            "16",
            "--hash-only",
        ];
        assert!(Options::try_parse_from(command).is_ok());
        assert!(
            Options::try_parse_from(command.into_iter().chain(["--cursor", "opaque"])).is_err()
        );
        assert!(
            Options::try_parse_from(["tix", "neighborhood", "urn:fixture:root", "--depth", "3"])
                .is_err()
        );
        assert!(
            Options::try_parse_from([
                "tix",
                "neighborhood",
                "urn:fixture:root",
                "--page-size",
                "0"
            ])
            .is_err()
        );
    }

    #[test]
    fn watch_configures_tcp_keepalive_on_a_connected_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        assert!(!SockRef::from(&client).keepalive().unwrap());

        configure_watch_keepalive(&client).unwrap();
        let options = SockRef::from(&client);
        assert!(options.keepalive().unwrap());
        assert_eq!(
            options.tcp_keepalive_time().unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            options.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(10)
        );
        assert_eq!(options.tcp_keepalive_retries().unwrap(), 3);
        assert_eq!(client.read_timeout().unwrap(), None);
    }
}

#[cfg(test)]
mod agent_command_tests {
    use super::*;

    #[test]
    fn stale_requires_one_source_and_valid_thresholds() {
        for arguments in [
            vec!["tix", "stale", "--phase", "release"],
            vec![
                "tix",
                "stale",
                "--replay",
                "-",
                "--idle-seconds",
                "1",
                "--retry-limit",
                "3",
            ],
        ] {
            assert!(Options::try_parse_from(arguments).is_ok());
        }
        for arguments in [
            vec!["tix", "stale"],
            vec!["tix", "stale", "--phase", "release", "--replay", "-"],
            vec!["tix", "stale", "--phase", "release", "--idle-seconds", "0"],
            vec!["tix", "stale", "--phase", "release", "--retry-limit", "65"],
        ] {
            assert!(Options::try_parse_from(arguments).is_err());
        }
    }

    #[test]
    fn comments_cursor_alias_uses_the_same_bounded_sequence() {
        use claim_commands::TicketCommand;

        for flag in ["--after", "--cursor"] {
            let options =
                Options::try_parse_from(["tix", "comments", "ticket", flag, "7"]).unwrap();
            let Command::Ticket(TicketCommand::CommentsPaged(args)) = options.command else {
                panic!("expected comments");
            };
            assert_eq!(args.request().unwrap().route, "/tasks/ticket/turns?after=7");
            for invalid in ["opaque", "-1", "9007199254740992"] {
                assert!(
                    Options::try_parse_from(["tix", "comments", "ticket", flag, invalid]).is_err()
                );
            }
        }
        assert!(
            Options::try_parse_from(
                ["tix", "comments", "ticket", "--after", "7", "--cursor", "8",]
            )
            .is_err()
        );
    }

    #[test]
    fn help_explains_comment_fields_and_heartbeat_bounds() {
        let comments = Options::try_parse_from(["tix", "comments", "--help"])
            .err()
            .unwrap()
            .to_string();
        for field in [
            ".updates",
            ".cursor",
            ".next_cursor",
            "ordinary comments",
            "--cursor",
        ] {
            assert!(comments.contains(field), "{comments}");
        }
        let heartbeat = Options::try_parse_from(["tix", "heartbeat", "--help"])
            .err()
            .unwrap()
            .to_string();
        assert!(heartbeat.contains("1 to 3600 seconds"), "{heartbeat}");
        for bound in ["1", "3600"] {
            assert!(
                Options::try_parse_from(["tix", "heartbeat", "ticket", "--lease-seconds", bound])
                    .is_ok()
            );
        }
        for invalid in ["0", "3601"] {
            assert!(
                Options::try_parse_from(["tix", "heartbeat", "ticket", "--lease-seconds", invalid])
                    .is_err()
            );
        }
    }

    #[test]
    fn agent_commands_accept_documented_invocations() {
        for command in [
            vec!["next-task", "--wait", "--turn-binding", "/tmp/binding"],
            vec!["claim", "ticket", "--force"],
            vec!["ack", "ticket", "--revision", "2"],
            vec!["withdraw", "ticket", "--revision", "2"],
            vec!["complete", "ticket", "--revision", "2"],
            vec!["revise", "ticket", "--revision", "1", "--json", "-"],
            vec!["revision", "ticket", "1", "--cursor", "page"],
            vec!["comment", "ticket", "For information"],
            vec!["comments", "ticket", "--after", "7"],
            vec!["secrets", "designate", "-"],
            vec!["authority", "secrets", "checkout", "-"],
            vec!["secrets", "catalog", "ticket", "--generation", "generation"],
            vec!["approvals", "list"],
            vec!["approvals", "--wait"],
            vec!["approve", "p1"],
            vec!["suggest", "-"],
            vec!["turn-update", "--stdin"],
            vec!["turn-update", "--capabilities"],
            vec![
                "subagent",
                "new",
                "--tix",
                "-",
                "--parent",
                "parent",
                "--newkey",
                "--nogrants",
            ],
            vec![
                "subagent",
                "new",
                "--grant",
                "read:/task/",
                "--grant",
                "claim:/task/work/",
            ],
            vec!["subagent", "revoke", "worker"],
        ] {
            assert!(
                Options::try_parse_from(std::iter::once("tix").chain(command.clone())).is_ok(),
                "{command:?}"
            );
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod keychain_interaction_tests {
    use super::*;

    #[test]
    fn background_signing_and_explicit_no_prompt_never_enable_keychain_ui() {
        for (arguments, terminal, allowed) in [
            (&["tix", "pubkey"][..], true, false),
            (&["tix", "key", "generate"][..], false, false),
            (&["tix", "key", "generate"][..], true, true),
            (&["tix", "session", "run", "--", "true"][..], false, true),
            (
                &["tix", "session", "run", "--no-prompt", "--", "true"][..],
                true,
                false,
            ),
        ] {
            let options = Options::try_parse_from(arguments).unwrap();
            assert_eq!(allows_keychain_ui(&options.command, terminal), allowed);
        }
    }
}

#[cfg(test)]
mod rdf_retrieval_tests {
    use super::*;

    fn request(args: &[&str], route: &str, expected: serde_json::Value) {
        let options = Options::try_parse_from(["tix"].into_iter().chain(args.iter().copied()))
            .expect("parse RDF retrieval arguments");
        let request = options
            .command
            .request(&Credentials::Nostr(Zeroizing::new(String::new())))
            .expect("build RDF retrieval request");
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.route, route);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                request.body.as_deref().expect("JSON body")
            )
            .unwrap(),
            expected
        );
    }

    #[test]
    fn rdf_retrieval_request_shapes() {
        request(
            &["rdf-find", "release readiness"],
            "/imports/rdf-retrieval/find",
            json!({"query":"release readiness","page_size":16}),
        );
        request(
            &[
                "rdf-follow",
                "urn:example:decision",
                "--direction",
                "incoming",
                "--predicate",
                "urn:example:requires",
                "--page-size",
                "2",
                "--cursor",
                "next",
            ],
            "/imports/rdf-retrieval/follow",
            json!({"iri":"urn:example:decision","direction":"incoming","predicate":"urn:example:requires","page_size":2,"cursor":"next"}),
        );
        request(
            &[
                "rdf-explain",
                "urn:example:decision",
                "urn:example:status",
                "\"approved\"@en",
                "--citation-predicate",
                "urn:example:cites",
                "--citation-predicate",
                "urn:example:evidence",
            ],
            "/imports/rdf-retrieval/explain",
            json!({"subject":"urn:example:decision","predicate":"urn:example:status","object":"\"approved\"@en","citation_predicates":["urn:example:cites","urn:example:evidence"],"page_size":16}),
        );
    }
}

#[cfg(test)]
mod workflow_activation_tests {
    use super::*;

    const WORKFLOW: &str = "https://tixology.dev/workflows/predetermined-tree";
    const DIGEST: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
    const ISSUER: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

    fn request(args: &[&str]) -> Result<Request> {
        let options =
            Options::try_parse_from(["tix", "workflow"].into_iter().chain(args.iter().copied()))?;
        options
            .command
            .request(&Credentials::Nostr(Zeroizing::new(String::new())))
    }

    const MIGRATION_TARGET: &str =
        "b23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
    const MIGRATION_ARGS: [&str; 16] = [
        "migrate",
        "ticket",
        "--from-digest",
        DIGEST,
        "--to-digest",
        MIGRATION_TARGET,
        "--work-revision",
        "7",
        "--state",
        "urn:workflow:initial",
        "--migration-generation",
        "0",
        "--activation-generation",
        "3",
        "--operation-key",
        "relabel",
    ];

    #[test]
    fn workflow_migration_help_describes_stage_eligibility() {
        let error = Options::try_parse_from(["tix", "workflow", "migrate", "--help"])
            .err()
            .expect("--help must display help");
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = error.to_string();
        let text = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            text.contains("The server checks stage eligibility."),
            "{help}"
        );
        assert!(
            text.contains("Schema 24 supports only the initial stage. Schema 25 also supports eligible tasks that completed intake before any builder enrollment grant is issued."),
            "{help}"
        );
        assert!(
            text.contains("Current stage IRI from workflow status. Migration keeps this stage"),
            "{help}"
        );
    }

    #[test]
    fn workflow_migration_dispatches_exact_scoped_request() {
        let request = request(&MIGRATION_ARGS).unwrap();
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.route, "/tasks/ticket/workflow/migrate");
        assert_eq!(
            request
                .url("https://api.example", "sample")
                .unwrap()
                .as_str(),
            "https://api.example/projects/sample/tasks/ticket/workflow/migrate"
        );
        let expected = format!(
            concat!(
                r#"{{"expected_workflow_digest":"{}","expected_work_revision":7,"#,
                r#""expected_state":"urn:workflow:initial","expected_migration_generation":0,"#,
                r#""expected_activation_generation":3,"target_workflow_digest":"{}","#,
                r#""target_state":"urn:workflow:initial","idempotency_key":"relabel"}}"#,
            ),
            DIGEST, MIGRATION_TARGET,
        );
        assert_eq!(request.body.unwrap().as_slice(), expected.as_bytes());
    }

    #[test]
    fn workflow_migration_rejects_invalid_input_locally() {
        for (index, value, expected) in [
            (1, "bad/task", "id must contain"),
            (3, &DIGEST[..63], "lowercase hexadecimal"),
            (5, &MIGRATION_TARGET.to_uppercase(), "lowercase hexadecimal"),
            (7, "9223372036854775808", "--work-revision"),
            (11, "9223372036854775808", "--migration-generation"),
            (13, "9223372036854775808", "--activation-generation"),
            (15, "bad/key", "id must contain"),
        ] {
            let mut args = MIGRATION_ARGS;
            args[index] = value;
            let error = request(&args).err().expect("invalid command must fail");
            assert!(error.to_string().contains(expected), "{args:?}: {error}");
        }

        let oversized = format!("urn:{}", "a".repeat(32768));
        let mut args = MIGRATION_ARGS;
        args[9] = &oversized;
        let error = request(&args).err().expect("oversized body must fail");
        assert!(
            error.to_string().contains("request body exceeds 64 KiB"),
            "{error}"
        );
    }

    #[test]
    fn workflow_admission_dispatches_exact_bounded_request() {
        let source = include_str!("../../workflow/packages/predetermined-tree.ttl");
        let file = tempfile::NamedTempFile::new().unwrap();
        let args = ["packages", "admit", file.path().to_str().unwrap()];
        let envelope = |source: &str| {
            format!(
                r#"{{"digest":"{DIGEST}","turtle":{}}}"#,
                serde_json::to_string(source).unwrap()
            )
        };

        let padded = format!("{source}{}", " ".repeat(MAX_BODY - envelope(source).len()));
        std::fs::write(file.path(), &padded).unwrap();
        let admission = request(&args).unwrap();
        assert_eq!(admission.method, Method::POST);
        assert_eq!(admission.route, "/workflow/packages");
        let url = admission.url("https://api.example", "sample").unwrap();
        let credentials = Credentials::Workload {
            token: Zeroizing::new("fixture-token".into()),
            selector: "fixture".into(),
            origin: url.origin().ascii_serialization(),
        };
        let mut headers = http::HeaderMap::new();
        let (code, error) = credentials
            .headers(&admission, &url, &mut headers)
            .unwrap_err();
        assert_eq!(code, 2);
        assert_eq!(
            error.to_string(),
            "JWT-SVID bearer credentials can only read and watch"
        );
        assert!(headers.is_empty());

        let body = admission.body.unwrap();
        assert_eq!(body.len(), 65536);
        assert_eq!(body.as_slice(), envelope(&padded).as_bytes());

        for (source, error) in [
            (format!("{padded} "), "request body exceeds 64 KiB"),
            (
                format!("{source}{}", "\n".repeat(40 * 1024)),
                "request body exceeds 64 KiB",
            ),
            (
                " ".repeat(tixology_workflow::MAX_SOURCE_BYTES + 1),
                "exceeds a size limit",
            ),
        ] {
            std::fs::write(file.path(), source).unwrap();
            let Err(actual) = request(&args) else {
                panic!("expected {error}");
            };
            assert!(actual.to_string().contains(error), "{actual}");
        }
    }

    #[test]
    fn workflow_activation_passes_exact_qualification_report() {
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let path = fixture.path().to_str().unwrap();
        let args = [
            "activate",
            WORKFLOW,
            "--digest",
            DIGEST,
            "--expected-generation",
            "0",
            "--operation-key",
            "enable",
            "--qualification-report",
            path,
        ];
        let report = "{\n  \"fixture\": \"both gates\"\n}\n";
        std::fs::write(path, report).unwrap();
        let activation = request(&args).unwrap();
        assert_eq!(activation.route, WORKFLOW_ACTIVATIONS);
        let body: Value = serde_json::from_slice(activation.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["qualification_report"], report);
        for invalid in [Vec::new(), vec![0xff], vec![b' '; MAX_BODY + 1]] {
            std::fs::write(path, invalid).unwrap();
            assert!(request(&args).is_err());
        }
    }

    #[test]
    fn workflow_activation_commands_dispatch_exact_requests() {
        for (args, method, route, body) in [
            (
                &["activations"][..],
                Method::GET,
                "/workflow/activations",
                None,
            ),
            (
                &[
                    "activate",
                    WORKFLOW,
                    "--digest",
                    DIGEST,
                    "--expected-generation",
                    "0",
                    "--operation-key",
                    "enable",
                ],
                Method::POST,
                "/workflow/activations",
                Some(format!(
                    r#"{{"workflow":"{WORKFLOW}","digest":"{DIGEST}","expected_generation":0,"idempotency_key":"enable"}}"#
                )),
            ),
            (
                &[
                    "deactivate",
                    WORKFLOW,
                    "--expected-generation",
                    "1",
                    "--operation-key",
                    "disable",
                ],
                Method::POST,
                "/workflow/activations",
                Some(format!(
                    r#"{{"workflow":"{WORKFLOW}","digest":null,"expected_generation":1,"idempotency_key":"disable"}}"#
                )),
            ),
            (
                &["accept", "ticket", "--digest", DIGEST],
                Method::POST,
                "/tasks/ticket/accept",
                Some(format!(r#"{{"workflow_digest":"{DIGEST}"}}"#)),
            ),
            (
                &[
                    "accept",
                    "ticket",
                    "--digest",
                    DIGEST,
                    "--enrollment-issuer",
                    ISSUER,
                ],
                Method::POST,
                "/tasks/ticket/accept",
                Some(format!(
                    r#"{{"workflow_digest":"{DIGEST}","enrollment_issuer":"{ISSUER}"}}"#
                )),
            ),
        ] {
            let request = request(args).unwrap_or_else(|error| panic!("{args:?}: {error}"));
            assert_eq!(request.method, method);
            assert_eq!(request.route, route);
            assert_eq!(
                request.body.as_ref().map(|bytes| bytes.as_slice()),
                body.as_deref().map(str::as_bytes)
            );
        }
    }

    #[test]
    fn workflow_activation_commands_reject_invalid_input() {
        for (args, expected) in [
            (
                &["accept", "ticket", "--digest", &DIGEST[..63]][..],
                "lowercase hexadecimal",
            ),
            (
                &["accept", "ticket", "--digest", &DIGEST.to_uppercase()],
                "lowercase hexadecimal",
            ),
            (
                &[
                    "deactivate",
                    WORKFLOW,
                    "--expected-generation",
                    "9223372036854775808",
                    "--operation-key",
                    "disable",
                ],
                "9223372036854775807",
            ),
            (
                &[
                    "deactivate",
                    WORKFLOW,
                    "--expected-generation",
                    "1",
                    "--operation-key",
                    "bad/key",
                ],
                "id must contain",
            ),
            (
                &["accept", "bad/task", "--digest", DIGEST],
                "id must contain",
            ),
            (
                &[
                    "accept",
                    "ticket",
                    "--digest",
                    DIGEST,
                    "--enrollment-issuer",
                    "bad",
                ],
                "expected a valid Nostr public key",
            ),
            (
                &[
                    "deactivate",
                    WORKFLOW,
                    "--expected-generation",
                    "1",
                    "--operation-key",
                    "disable",
                    "--digest",
                    DIGEST,
                ],
                "unexpected argument '--digest'",
            ),
            (&["accept", "ticket"], "--digest"),
            (
                &[
                    "activate",
                    WORKFLOW,
                    "--digest",
                    DIGEST,
                    "--expected-generation",
                    "0",
                ],
                "--operation-key",
            ),
            (
                &[
                    "activate",
                    WORKFLOW,
                    "--digest",
                    DIGEST,
                    "--operation-key",
                    "enable",
                ],
                "--expected-generation",
            ),
        ] {
            let error = request(args).err().expect("invalid command must fail");
            assert!(error.to_string().contains(expected), "{args:?}: {error}");
        }
    }
}

#[cfg(test)]
mod workflow_hold_routing_tests {
    use super::*;

    #[test]
    fn builder_hold_commands_are_opt_in() {
        for command in ["hold", "hold-authority"] {
            let error = Options::try_parse_from(["tix", "workflow", command, "--help"])
                .err()
                .unwrap();
            let expected = if cfg!(feature = "workflow-role-preview") {
                clap::error::ErrorKind::DisplayHelp
            } else {
                clap::error::ErrorKind::InvalidSubcommand
            };
            assert_eq!(error.kind(), expected);
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn builder_hold_mutations_bind_exact_scope_and_evidence() {
        let request = |args: &[&str]| {
            Options::try_parse_from(["tix", "workflow"].into_iter().chain(args.iter().copied()))
                .unwrap()
                .command
                .request(&Credentials::Nostr(Zeroizing::new(String::new())))
                .unwrap()
        };
        let digest = "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582";
        let nomination = request(&[
            "hold-authority",
            "--task",
            "ticket",
            "--grant",
            "controller",
        ]);
        assert_eq!(nomination.route, "/workflow/hold-authority");
        assert_eq!(nomination.method, Method::POST);
        assert_eq!(
            serde_json::from_slice::<Value>(&nomination.body.unwrap()).unwrap(),
            json!({"task":"ticket","grant":"controller"})
        );

        let opening = request(&[
            "hold",
            "request",
            "--task",
            "ticket",
            "--attempt",
            "1",
            "--work-revision",
            "9",
            "--hold-grant",
            "controller",
            "--key",
            "open",
            "--expected-generation",
            "0",
            "--expected-active",
            "false",
            "--reason",
            "Wait for input",
        ]);
        let route = "/tasks/ticket/workflow/attempts/1/holds";
        assert_eq!(opening.route, route);
        assert_eq!(opening.method, Method::POST);
        assert_eq!(
            serde_json::from_slice::<Value>(&opening.body.unwrap()).unwrap(),
            json!({"workflow_digest":digest,"expected_revision":9,"hold_grant_id":"controller","idempotency_key":"open","expected_generation":0,"expected_active":false,"reason":"Wait for input"})
        );

        let ack = request(&[
            "hold",
            "ack",
            "--task",
            "ticket",
            "--attempt",
            "1",
            "--sequence",
            "2",
            "--work-revision",
            "9",
            "--enrollment-grant",
            "enroll",
            "--lease-generation",
            "3",
            "--key",
            "ack",
            "--no-progress",
        ]);
        assert_eq!(ack.route, format!("{route}/2/ack"));
        assert_eq!(ack.method, Method::POST);
        assert_eq!(
            serde_json::from_slice::<Value>(&ack.body.unwrap()).unwrap(),
            json!({"workflow_digest":digest,"expected_revision":9,"enrollment_grant_id":"enroll","lease_generation":3,"idempotency_key":"ack","no_progress":true})
        );

        let resume = request(&[
            "hold",
            "resume",
            "--task",
            "ticket",
            "--attempt",
            "1",
            "--sequence",
            "2",
            "--work-revision",
            "9",
            "--hold-grant",
            "controller",
            "--key",
            "resume",
        ]);
        assert_eq!(resume.route, format!("{route}/2/resume"));
        assert_eq!(resume.method, Method::POST);
        assert_eq!(
            serde_json::from_slice::<Value>(&resume.body.unwrap()).unwrap(),
            json!({"workflow_digest":digest,"expected_revision":9,"hold_grant_id":"controller","idempotency_key":"resume"})
        );

        let read = request(&[
            "hold",
            "checkpoint",
            "--task",
            "ticket",
            "--attempt",
            "1",
            "--sequence",
            "2",
        ]);
        assert_eq!(read.route, format!("{route}/2/checkpoint"));
        assert_eq!(read.method, Method::GET);
        assert!(read.body.is_none());
    }
}

#[cfg(all(test, unix))]
mod action_response_loss;

#[cfg(test)]
mod agent_cli_contract {
    use super::*;

    #[test]
    fn accepts_explicit_agent_dry_run() {
        assert!(
            Options::try_parse_from(["tix", "agent", "--dry-run", "start", "--root", "/root"])
                .is_ok()
        );
    }
}

#[cfg(test)]
mod ux_cli_tests;

#[cfg(test)]
mod task_commands_tests;
