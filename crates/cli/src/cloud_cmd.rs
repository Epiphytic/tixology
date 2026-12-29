use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_agent_cloud::gcp::{
    CleanupVerification, Compute, format_utc_timestamp_ms,
    http::{
        GcloudTransport, PostExpiryInventoryReport, evaluate_inventory_snapshot_json_all_zones,
        evaluate_inventory_snapshot_json_for_project, probe_full_inventory, probe_inventory,
    },
    instance_name,
    metering::{
        MeterCheckOptions, evaluate_bq_export_json, is_valid_currency_code, validate_bq_table_id,
    },
    parse_utc_timestamp_ms, request_id,
};
use tixology_agent_cloud::{
    CloudApi, Create, Definition, Evidence, Lookup, LookupKey, LookupMode, Placement,
};
use tixology_agent_provider::Fence;
use tixology_config_core::{CliOverrides, native::load_workspace_config};
use tixology_plugin_cloud_gcp::{
    GcpCanaryInputs, GcpCanaryPlan, GcpResolvedConfig, build_gcp_canary_plan, is_prod_project_id,
    resolve_gcp_config, validate_gcp_canary_config, validate_gcp_dev_target,
    validate_gcp_project_id,
};
use tixology_plugin_sdk::PluginError;

const INPUT_LIMIT: usize = 8 * 1024 * 1024;
const BQ_ROWS: usize = 10_001;

#[derive(Subcommand)]
pub(crate) enum CloudCommand {
    /// Check read-only Compute Engine inventory access.
    Probe(ProbeArgs),
    /// Check the inputs for a dev canary.
    Preflight(CanaryArgs),
    /// Print a dev canary plan for review.
    CanaryPlan(PlanArgs),
    /// Review or execute one bounded dev canary.
    CanaryRun(CanaryRunArgs),
    /// Check billing export freshness, attribution, and spend.
    MeterCheck(MeterArgs),
    /// Check for resources that remain after expiry.
    Inventory(InventoryArgs),
}

#[derive(Args)]
struct ConfigArgs {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long, conflicts_with = "no_overlay")]
    overlay: Option<PathBuf>,
    #[arg(long)]
    no_overlay: bool,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    json: bool,
    #[arg(long = "allow-project")]
    allow_projects: Vec<String>,
}

#[derive(Args)]
pub(crate) struct ProbeArgs {
    #[command(flatten)]
    config: ConfigArgs,
    #[arg(long)]
    zone: Option<String>,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout_secs: u64,
}

#[derive(Args)]
pub(crate) struct CanaryArgs {
    #[command(flatten)]
    config: ConfigArgs,
    #[arg(long)]
    zone: Option<String>,
    #[arg(long)]
    subnetwork: Option<String>,
    #[arg(long)]
    image_digest: Option<String>,
    #[arg(long)]
    image_id: Option<String>,
    #[arg(long)]
    image_name: Option<String>,
    #[arg(long)]
    public_debian_image: bool,
    #[arg(long)]
    provisioning_sa: Option<String>,
    #[arg(long)]
    spending_cap_micros: Option<u64>,
    #[arg(long)]
    max_instance_cost_micros: Option<u64>,
    #[arg(long)]
    max_total_cost_micros: Option<u64>,
    #[arg(long)]
    billing_export_table: Option<String>,
    #[arg(long)]
    billing_account_id: Option<String>,
    #[arg(long)]
    max_bq_lag_seconds: Option<u64>,
}

#[derive(Args)]
pub(crate) struct PlanArgs {
    #[command(flatten)]
    canary: CanaryArgs,
    #[arg(long)]
    machine_type: Option<String>,
    #[arg(long)]
    lifetime_seconds: Option<u64>,
    #[arg(long)]
    max_concurrency: Option<u32>,
    #[arg(long)]
    now_ms: Option<u64>,
}

#[derive(Args)]
pub(crate) struct CanaryRunArgs {
    #[command(flatten)]
    canary: CanaryArgs,
    #[arg(long)]
    execute: bool,
    #[arg(long)]
    confirm: Option<String>,
    #[arg(long)]
    max_lifetime_minutes: Option<u64>,
    #[arg(long, conflicts_with = "spending_cap_micros")]
    spending_cap_micro_usd: Option<u64>,
    #[arg(long)]
    now_ms: Option<u64>,
    #[arg(long)]
    receipt_dir: Option<PathBuf>,
    #[arg(long)]
    verify_post_expiry: bool,
    #[arg(long, conflicts_with = "billing_export_table")]
    bq_table: Option<String>,
    #[arg(long, default_value = "USD")]
    currency: String,
    #[command(flatten)]
    window: BillingWindow,
}

#[derive(Args)]
struct BillingWindow {
    #[arg(long, conflicts_with = "window_hours")]
    since_utc: Option<String>,
    #[arg(long, conflicts_with = "since_utc", value_parser = clap::value_parser!(u64).range(1..=744))]
    window_hours: Option<u64>,
}

#[derive(Args)]
pub(crate) struct MeterArgs {
    #[command(flatten)]
    window: BillingWindow,
    #[command(flatten)]
    config: ConfigArgs,
    #[arg(long)]
    project: Option<String>,
    #[arg(long)]
    input: Option<PathBuf>,
    #[arg(long)]
    bq_table: Option<String>,
    #[arg(long)]
    billing_account_id: Option<String>,
    #[arg(long)]
    spending_cap_micros: u64,
    #[arg(long, default_value_t = 6 * 3600)]
    max_lag_seconds: u64,
    #[arg(long, default_value = "USD")]
    currency: String,
    #[arg(long)]
    now_ms: Option<u64>,
}

#[derive(Args)]
pub(crate) struct InventoryArgs {
    #[command(flatten)]
    probe: ProbeArgs,
    #[arg(long, conflicts_with = "zone")]
    all_zones: bool,
    #[arg(long)]
    input: Option<PathBuf>,
    #[arg(long = "expect-absent-id")]
    expect_absent_ids: Vec<String>,
}

struct CloudError {
    code: String,
    message: String,
}

impl CloudError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl From<PluginError> for CloudError {
    fn from(error: PluginError) -> Self {
        Self::new(error.code, error.message)
    }
}

impl ConfigArgs {
    fn load(&self, zone: Option<String>) -> Result<GcpResolvedConfig, CloudError> {
        for id in &self.allow_projects {
            validate_gcp_project_id(id)?;
        }
        let cwd = std::env::current_dir()
            .map_err(|_| CloudError::new("config_error", "cannot resolve the working directory"))?;
        let root = cwd
            .ancestors()
            .find(|path| path.join(".tixology").is_dir() || path.join(".git").exists())
            .unwrap_or(&cwd);
        let central = load_workspace_config(
            root,
            self.config.as_deref(),
            self.overlay.as_deref(),
            !self.no_overlay,
            &CliOverrides::default(),
        )
        .map_err(|error| {
            let code = error
                .diagnostics
                .iter()
                .find(|diagnostic| {
                    diagnostic.path.starts_with("clouds.gcp")
                        && diagnostic.severity == tixology_config_core::DiagnosticSeverity::Error
                })
                .map_or(error.code.as_str(), |diagnostic| diagnostic.code.as_str());
            CloudError::new(
                code,
                "central configuration failed validation or could not be read",
            )
        })?;
        if is_prod_project_id(&central.config.clouds.gcp.project_id) {
            return Err(CloudError::new(
                "prod_project_refused",
                "production GCP project refused",
            ));
        }
        let mut resolved = resolve_gcp_config(&central.config, self.profile.as_deref())?;
        if zone.is_some() {
            resolved.zone = zone;
        }
        validate_gcp_dev_target(&resolved)?;
        self.require_allowed(&resolved.project_id)?;
        Ok(resolved)
    }

    fn require_allowed(&self, project: &str) -> Result<(), CloudError> {
        if !self.allow_projects.is_empty() && !self.allow_projects.iter().any(|id| id == project) {
            return Err(CloudError::new(
                "project_not_allowlisted",
                "the GCP project is outside the project allowlist",
            ));
        }
        Ok(())
    }
}

impl CanaryArgs {
    fn inputs(&self) -> GcpCanaryInputs {
        GcpCanaryInputs {
            subnetwork: self.subnetwork.clone(),
            image_digest: self.image_digest.clone(),
            image_id: self.image_id.clone(),
            image_name: self.image_name.clone(),
            public_debian_image: self.public_debian_image,
            provisioning_sa: self.provisioning_sa.clone(),
            spending_cap_micros: self.spending_cap_micros,
            max_instance_cost_micros: self.max_instance_cost_micros,
            max_total_cost_micros: self.max_total_cost_micros,
            billing_export_table: self.billing_export_table.clone(),
            billing_account_id: self.billing_account_id.clone(),
            max_bq_lag_seconds: self.max_bq_lag_seconds,
            ..Default::default()
        }
    }
}

impl ProbeArgs {
    fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(self.timeout_secs)
    }
}

impl CloudCommand {
    pub(crate) fn execute(&self) -> Result<(), (u8, String)> {
        let json_output = match self {
            Self::Probe(args) => args.config.json,
            Self::Preflight(args) => args.config.json,
            Self::CanaryPlan(args) => args.canary.config.json,
            Self::CanaryRun(args) => args.canary.config.json,
            Self::MeterCheck(args) => args.config.json,
            Self::Inventory(args) => args.probe.config.json,
        };
        let (report, passed) = match self.run() {
            Ok(result) => result,
            Err(error) => (
                json!({"ok":false, "code":error.code, "error":error.message}),
                false,
            ),
        };
        let output = if json_output {
            report.to_string()
        } else {
            format!("{report:#}")
        };
        println!("{output}");
        if passed {
            Ok(())
        } else {
            Err((1, String::new()))
        }
    }

    fn run(&self) -> Result<(Value, bool), CloudError> {
        match self {
            Self::Preflight(args) => {
                let config = args.config.load(args.zone.clone())?;
                let checked = validate_gcp_canary_config(&config, &args.inputs())?;
                Ok((json!({"ok":true, "checks":checked}), true))
            }
            Self::CanaryPlan(args) => {
                let config = args.canary.config.load(args.canary.zone.clone())?;
                let inputs = GcpCanaryInputs {
                    machine_type: args.machine_type.clone(),
                    lifetime_seconds: args.lifetime_seconds,
                    max_concurrency: args.max_concurrency,
                    now_ms: args.now_ms,
                    ..args.canary.inputs()
                };
                let plan = build_gcp_canary_plan(&config, &inputs)?;
                Ok((plan_json(&plan)?, true))
            }
            Self::CanaryRun(args) => args.run(&mut LiveCanaryBackend),
            Self::Probe(args) => args.run(),
            Self::MeterCheck(args) => args.run(),
            Self::Inventory(args) => args.run(),
        }
    }
}

impl ProbeArgs {
    fn run(&self) -> Result<(Value, bool), CloudError> {
        let target = self.config.load(self.zone.clone())?;
        let mut transport = read_transport(&target)?;
        let counts = probe_inventory(&mut transport, target.zone.as_deref(), self.deadline())
            .ok_or_else(incomplete_inventory)?;
        Ok((
            json!({
                "ok":true, "project":target.project_id, "zone":target.zone,
                "instances":counts.instances, "managed_instances":counts.managed_instances,
            }),
            true,
        ))
    }
}

impl InventoryArgs {
    fn run(&self) -> Result<(Value, bool), CloudError> {
        let mut target = self.probe.config.load(self.probe.zone.clone())?;
        if self.all_zones {
            target.zone = None;
        }
        let zone = target.zone.as_deref();
        let mut report = if let Some(path) = &self.input {
            let raw = read_input(path)?;
            let project = Some(target.project_id.as_str());
            if self.all_zones {
                evaluate_inventory_snapshot_json_all_zones(&raw, project, &self.expect_absent_ids)
            } else {
                evaluate_inventory_snapshot_json_for_project(
                    &raw,
                    project,
                    zone,
                    &self.expect_absent_ids,
                )
            }
        } else {
            let mut transport = read_transport(&target)?;
            probe_full_inventory(
                &mut transport,
                zone,
                &self.expect_absent_ids,
                self.probe.deadline(),
            )
        }
        .ok_or_else(incomplete_inventory)?;
        report.project = Some(target.project_id);
        Ok((serialize(&report)?, report.clean))
    }
}

fn validate_billing_currency(currency: &str) -> Result<(), CloudError> {
    if !is_valid_currency_code(currency) {
        return Err(CloudError::new(
            "invalid_billing_currency",
            "billing currency must be a 3-letter uppercase ISO-4217 code",
        ));
    }
    Ok(())
}

impl MeterArgs {
    fn run(&self) -> Result<(Value, bool), CloudError> {
        let target = self.config.load(None)?;
        let project = self.project.as_deref().unwrap_or(&target.project_id);
        validate_gcp_project_id(project)?;
        self.config.require_allowed(project)?;
        if self.bq_table.is_some() && self.input.is_none() && self.now_ms.is_some() {
            return Err(now_ms_refused_live());
        }
        if self.input.is_some() && self.window.is_set() {
            return Err(CloudError::new(
                "window_filter_requires_bq_table",
                "billing window filters require a live BigQuery table",
            ));
        }
        if self.spending_cap_micros == 0 {
            return Err(CloudError::new(
                "missing_spending_cap",
                "a positive spending cap is required",
            ));
        }
        validate_billing_currency(&self.currency)?;
        let now_ms = self.now_ms.map_or_else(wall_clock_ms, Ok)?;
        let (raw, queried) = match (&self.input, &self.bq_table) {
            (Some(path), _) => {
                if let Some(table) = &self.bq_table {
                    billing_table(table)?;
                }
                (read_input(path)?, false)
            }
            (None, Some(table)) => (
                query_billing(table, project, &self.window.since(now_ms)?)?,
                true,
            ),
            (None, None) => {
                return Err(CloudError::new(
                    "missing_billing_input",
                    "provide --input or --bq-table",
                ));
            }
        };
        meter_report(
            &raw,
            &MeterCheckOptions {
                expected_project: project.into(),
                expected_billing_account: self.billing_account_id.clone(),
                expected_currency: self.currency.clone(),
                spend_cap_micros: self.spending_cap_micros,
                max_lag_seconds: self.max_lag_seconds,
                now_ms,
            },
            queried,
        )
    }
}

fn meter_report(
    raw: &str,
    options: &MeterCheckOptions,
    queried: bool,
) -> Result<(Value, bool), CloudError> {
    let eval = evaluate_bq_export_json(raw, options)
        .map_err(|reason| CloudError::new("invalid_billing_export", reason))?;
    if queried && eval.row_count >= BQ_ROWS {
        return Err(CloudError::new(
            "incomplete_billing_export",
            "billing export exceeded the query row limit",
        ));
    }
    Ok((serialize(&eval)?, eval.ok))
}

impl BillingWindow {
    fn is_set(&self) -> bool {
        self.since_utc.is_some() || self.window_hours.is_some()
    }

    fn since(&self, now_ms: u64) -> Result<String, CloudError> {
        let since = match (&self.since_utc, self.window_hours) {
            (Some(since), _) => calendar_timestamp_ms(since).filter(|since| {
                now_ms
                    .checked_sub(*since)
                    .is_some_and(|age| age <= 744 * 3_600_000)
            }),
            (None, Some(hours)) => now_ms.checked_sub(hours * 3_600_000),
            (None, None) => Some(now_ms.saturating_sub(24 * 3_600_000)),
        };
        since.and_then(format_utc_timestamp_ms).ok_or_else(|| {
            CloudError::new(
                "invalid_billing_window",
                "billing window start must be within the last 744 hours",
            )
        })
    }
}

fn calendar_timestamp_ms(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    let suffix = bytes.get(19..)?;
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
        || !(suffix.ends_with(b"Z")
            || suffix.ends_with(b" UTC")
            || matches!(
                suffix,
                [.., b'+' | b'-', _, _] | [.., b'+' | b'-', _, _, b':', _, _]
            ))
    {
        return None;
    }
    parse_utc_timestamp_ms(value)
}

fn wall_clock_ms() -> Result<u64, CloudError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| elapsed.as_millis().try_into().ok())
        .ok_or_else(|| CloudError::new("invalid_clock", "cannot read the current time"))
}

fn now_ms_refused_live() -> CloudError {
    CloudError::new(
        "now_ms_refused_live",
        "live operations require the current time",
    )
}

fn incomplete_inventory() -> CloudError {
    CloudError::new(
        "incomplete_inventory",
        "inventory could not be read in full",
    )
}

fn read_transport(target: &GcpResolvedConfig) -> Result<GcloudTransport, CloudError> {
    GcloudTransport::read_only(&target.project_id)
        .ok_or_else(|| CloudError::new("invalid_gcp_project_id", "invalid GCP project ID"))
}

fn serialize(report: &impl Serialize) -> Result<Value, CloudError> {
    serde_json::to_value(report)
        .map_err(|_| CloudError::new("report_error", "could not serialize cloud report"))
}

fn read_input(path: &std::path::Path) -> Result<String, CloudError> {
    let error = || CloudError::new("invalid_cloud_input", "cannot read bounded UTF-8 input");
    let input: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(|_| error())?)
    };
    let mut raw = String::new();
    input
        .take(INPUT_LIMIT as u64 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| error())?;
    if raw.len() > INPUT_LIMIT {
        return Err(error());
    }
    Ok(raw)
}

fn billing_table(table: &str) -> Result<(&str, &str, &str), CloudError> {
    validate_bq_table_id(table).map_err(|code| {
        CloudError::new(
            code,
            "billing export table must identify a valid dev project and table",
        )
    })
}

fn billing_query_sql(table: &str) -> String {
    format!(
        "SELECT project.id AS project_id, billing_account_id, currency, CAST(cost AS STRING) AS cost, \
         ARRAY(SELECT AS STRUCT CAST(credit.amount AS STRING) AS amount FROM UNNEST(credits) credit) AS credits, \
         labels, FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E*SZ', export_time) AS export_time \
         FROM `{table}` WHERE project.id = @project \
         AND _PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@since_utc, DAY), INTERVAL 1 DAY) \
         AND export_time >= @since_utc LIMIT {BQ_ROWS}"
    )
}

fn query_billing(table: &str, project: &str, since_utc: &str) -> Result<String, CloudError> {
    let (job_project, _, _) = billing_table(table)?;
    let query = billing_query_sql(table);
    let error = || CloudError::new("billing_query_failed", "bounded BigQuery read failed");
    let (status, raw) = crate::bounded_process::process_output(
        Command::new("bq").args([
            "--quiet",
            "--format=json",
            &format!("--project_id={job_project}"),
            "query",
            "--use_legacy_sql=false",
            "--maximum_bytes_billed=1073741824",
            &format!("--max_rows={BQ_ROWS}"),
            &format!("--parameter=project:STRING:{project}"),
            &format!("--parameter=since_utc:TIMESTAMP:{since_utc}"),
            &query,
        ]),
        INPUT_LIMIT,
        Instant::now() + Duration::from_secs(30),
    )
    .map_err(|_| error())?;
    if !status.success() {
        return Err(error());
    }
    String::from_utf8(raw).map_err(|_| error())
}

fn plan_json(plan: &GcpCanaryPlan) -> Result<Value, CloudError> {
    let mut report = serialize(plan)?;
    report["scheduling"] = json!({
        "terminationTime": plan.termination_time,
        "instanceTerminationAction": plan.instance_termination_action,
    });
    report["disks"] = json!([{"boot": true, "autoDelete": plan.boot_disk_auto_delete}]);
    report["networkInterfaces"] = json!([{
        "stackType": plan.stack_type,
        "subnetwork": format!("projects/{}/regions/{}/subnetworks/{}",
            plan.validated.project_id, plan.validated.region, plan.validated.subnetwork),
    }]);
    report["serviceAccounts"] = json!(plan.service_accounts);
    Ok(report)
}

const POST_EXPIRY_GRACE: Duration = Duration::from_secs(180);
const POST_EXPIRY_POLL_INTERVAL: Duration = Duration::from_secs(5);

struct PostExpiryTiming {
    grace: Duration,
    poll_interval: Duration,
}

impl PostExpiryTiming {
    const LIVE: Self = Self {
        grace: POST_EXPIRY_GRACE,
        poll_interval: POST_EXPIRY_POLL_INTERVAL,
    };
}

struct ExpiryBilling<'a> {
    since_utc: &'a str,
    currency: &'a str,
}

struct CanaryIntent {
    request: Create,
    instance_name: String,
    request_id: String,
}

struct CanaryCreation {
    instance_name: String,
    request_id: String,
    ambiguous: bool,
    instance_id: Option<String>,
    cleanup: Option<CleanupVerification>,
}

trait CanaryBackend {
    fn pre_inventory(
        &mut self,
        target: &GcpResolvedConfig,
    ) -> Result<PostExpiryInventoryReport, CloudError>;

    fn create_and_verify(
        &mut self,
        plan: &GcpCanaryPlan,
        definition: Definition,
        intent: CanaryIntent,
    ) -> Result<CanaryCreation, CloudError>;

    fn post_expiry_inventory(
        &mut self,
        target: &GcpResolvedConfig,
        expected_absent_ids: &[String],
        deadline: Instant,
    ) -> Result<PostExpiryInventoryReport, CloudError>;

    fn meter_check(
        &mut self,
        table: &str,
        options: &MeterCheckOptions,
        since_utc: &str,
    ) -> Result<(Value, bool), CloudError>;
}

struct LiveCanaryBackend;

impl CanaryBackend for LiveCanaryBackend {
    fn pre_inventory(
        &mut self,
        target: &GcpResolvedConfig,
    ) -> Result<PostExpiryInventoryReport, CloudError> {
        self.post_expiry_inventory(target, &[], Instant::now() + Duration::from_secs(30))
    }

    fn create_and_verify(
        &mut self,
        plan: &GcpCanaryPlan,
        definition: Definition,
        intent: CanaryIntent,
    ) -> Result<CanaryCreation, CloudError> {
        let invalid = || CloudError::new("invalid_gcp_definition", "invalid canary definition");
        let approved = &plan.validated;
        let CanaryIntent {
            request,
            instance_name,
            request_id,
        } = intent;
        let transport = GcloudTransport::reviewed_insert(
            &approved.project_id,
            &approved.zone,
            &approved.provisioning_sa,
        )
        .ok_or_else(invalid)?;
        let mut compute = Compute::new(definition, &approved.zone, &approved.subnetwork, transport)
            .map_err(|_| invalid())?;
        let insert_deadline = Instant::now() + Duration::from_secs(30);
        let mut snapshot = compute.create(&request, insert_deadline);
        let settle_deadline = Instant::now() + Duration::from_secs(60);
        if snapshot.is_none() {
            let lookup = Lookup {
                account: request.placement.account.clone(),
                region: request.placement.region.clone(),
                owner: request.owner.clone(),
                key: LookupKey::CreateToken(request.token.clone()),
                mode: LookupMode::Settle,
                operation: request.token.clone(),
            };
            while Instant::now() < settle_deadline {
                snapshot = compute.lookup(&lookup, settle_deadline);
                if snapshot.is_some() {
                    break;
                }
                std::thread::sleep(
                    Duration::from_millis(500)
                        .min(settle_deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        let ambiguous = snapshot.is_none();
        let instance_id = snapshot
            .and_then(|snapshot| match snapshot.evidence {
                Evidence::Applied(instance) => Some(instance.identity.id),
                _ => None,
            })
            .or_else(|| compute.last_insert_id().map(str::to_owned));
        let cleanup = instance_id.as_deref().and_then(|id| {
            compute.verify_cleanup_schedule(
                &request.owner,
                id,
                Instant::now() + Duration::from_secs(15),
            )
        });
        Ok(CanaryCreation {
            instance_name,
            request_id,
            instance_id,
            cleanup,
            ambiguous,
        })
    }

    fn post_expiry_inventory(
        &mut self,
        target: &GcpResolvedConfig,
        expected_absent_ids: &[String],
        deadline: Instant,
    ) -> Result<PostExpiryInventoryReport, CloudError> {
        probe_full_inventory(
            &mut read_transport(target)?,
            target.zone.as_deref(),
            expected_absent_ids,
            deadline.min(Instant::now() + Duration::from_secs(30)),
        )
        .ok_or_else(incomplete_inventory)
    }

    fn meter_check(
        &mut self,
        table: &str,
        options: &MeterCheckOptions,
        since_utc: &str,
    ) -> Result<(Value, bool), CloudError> {
        let raw = query_billing(table, &options.expected_project, since_utc)?;
        meter_report(&raw, options, true)
    }
}

impl CanaryIntent {
    fn new(
        plan: &GcpCanaryPlan,
        definition: &Definition,
        definition_digest: [u8; 32],
    ) -> Result<Self, CloudError> {
        let approved = &plan.validated;
        let mut digest = Sha256::new();
        digest.update(b"tixology/gcp/canary-create/v1\0");
        digest.update(plan.plan_digest.as_bytes());
        digest.update(definition_digest);
        let token: [u8; 32] = digest.finalize().into();
        let request = Create {
            owner: Fence {
                project: approved.project_id.clone(),
                provider: "gcp".into(),
                generation: 1,
                shortage: "dev-canary".into(),
                token,
                definition: definition_digest,
                host_key: "cloud-canary".into(),
            },
            placement: Placement {
                account: definition.account.clone(),
                image: definition.image.clone(),
                region: definition.region.clone(),
                machine: approved.machine_type.clone(),
                units: 1,
                expires_at_ms: definition.instance_expiry_ms,
            },
            token: hex::encode(&token[..16]),
        };
        let instance_name = instance_name(&request.owner).ok_or_else(|| {
            CloudError::new("invalid_gcp_definition", "invalid canary instance name")
        })?;
        let request_id = request_id(&instance_name, &request.token);
        Ok(Self {
            request,
            instance_name,
            request_id,
        })
    }
}

fn wait_until_expiry(
    expiry: u64,
    mut clock: impl FnMut() -> Result<u64, CloudError>,
    mut sleep: impl FnMut(Duration),
) -> Result<u64, CloudError> {
    loop {
        let now = clock()?;
        if now >= expiry {
            return Ok(now);
        }
        sleep(Duration::from_millis((expiry - now).min(1000)));
    }
}

impl CanaryRunArgs {
    fn run(&self, backend: &mut impl CanaryBackend) -> Result<(Value, bool), CloudError> {
        self.run_with_timing(backend, PostExpiryTiming::LIVE, |expiry| {
            wait_until_expiry(expiry, wall_clock_ms, std::thread::sleep)
        })
    }

    fn run_with_timing(
        &self,
        backend: &mut impl CanaryBackend,
        timing: PostExpiryTiming,
        wait: impl FnOnce(u64) -> Result<u64, CloudError>,
    ) -> Result<(Value, bool), CloudError> {
        validate_billing_currency(&self.currency)?;
        if !self.execute && self.confirm.is_some() {
            return Err(CloudError::new(
                "confirm_requires_execute",
                "confirmation requires execution",
            ));
        }
        if self.execute && self.now_ms.is_some() {
            return Err(now_ms_refused_live());
        }
        if self.execute && self.spending_cap_micro_usd.is_none_or(|cap| cap == 0) {
            return Err(CloudError::new(
                "missing_spending_cap",
                "a positive spending cap is required",
            ));
        }
        if self.execute && (self.canary.image_id.is_none() || self.canary.image_name.is_none()) {
            return Err(CloudError::new(
                "missing_image_pin",
                "a pinned image ID and name are required",
            ));
        }
        let lifetime_seconds = match self.max_lifetime_minutes {
            Some(minutes @ 1..=30) => minutes * 60,
            None if !self.execute => 300,
            _ => {
                return Err(CloudError::new(
                    "invalid_gcp_lifetime",
                    "a lifetime of 1 to 30 minutes is required",
                ));
            }
        };

        let target = self.canary.config.load(self.canary.zone.clone())?;
        // Use a fixed review clock so the digest can be confirmed in a later invocation.
        // Bind the execution definition to the current clock immediately before creation.
        let inputs = GcpCanaryInputs {
            now_ms: Some(self.now_ms.unwrap_or(0)),
            lifetime_seconds: Some(lifetime_seconds),
            spending_cap_micros: self
                .spending_cap_micro_usd
                .or(self.canary.spending_cap_micros),
            billing_export_table: self
                .bq_table
                .clone()
                .or_else(|| self.canary.billing_export_table.clone()),
            ..self.canary.inputs()
        };
        let plan = build_gcp_canary_plan(&target, &inputs)?;
        let table = plan.validated.billing_export_table.as_deref();
        if self.window.is_set() && table.is_none() {
            return Err(CloudError::new(
                "window_filter_requires_bq_table",
                "billing window filters require a live BigQuery table",
            ));
        }
        let since_utc = table
            .map(|_| self.window.since(wall_clock_ms()?))
            .transpose()?;
        if !self.execute {
            let mut report = plan_json(&plan)?;
            report["dry_run"] = json!(true);
            report["currency"] = json!(self.currency);
            return Ok((report, true));
        }
        if self
            .confirm
            .as_deref()
            .is_none_or(|token| token != "canary-dev-30m" && token != plan.plan_digest)
        {
            return Err(CloudError::new(
                "invalid_confirmation",
                "a valid canary confirmation is required",
            ));
        }
        let path: PathBuf = self
            .receipt_dir
            .as_deref()
            .ok_or_else(invalid_receipt_dir)?
            .components()
            .collect();
        let receipt_dir = CanaryReceiptDir::open(&path)?;
        let pending = receipt_dir.reserve()?;
        if !receipt_dir.is_empty(&path, Some(".canary-receipt.tmp"))? {
            return Err(invalid_receipt_dir());
        }

        let pre = backend.pre_inventory(&target)?;
        if !pre.clean {
            return Err(CloudError::new(
                "dirty_pre_inventory",
                "managed resources remain before canary creation",
            ));
        }
        let mut pre_inventory = serialize(&pre)?;
        if let Some(summary) = pre_inventory.as_object_mut() {
            summary.remove("project");
            summary.remove("zone");
        }
        pre_inventory.sort_all_objects();
        let pre_inventory_digest = hex::encode(Sha256::digest(pre_inventory.to_string()));
        let now = wall_clock_ms()?;
        let expiry = now + lifetime_seconds * 1000;
        let definition = plan
            .validated
            .build_definition(&target, now + 30_000, expiry)?
            .ok_or_else(|| CloudError::new("missing_image_pin", "a pinned image is required"))?;
        let definition_digest = definition
            .digest()
            .map_err(|_| CloudError::new("invalid_gcp_definition", "invalid canary definition"))?;

        let intent = CanaryIntent::new(&plan, &definition, definition_digest)?;
        let mut receipt = json!({
            "ok": false,
            "status": "insert_dispatched",
            "dry_run": false,
            "plan_digest": plan.plan_digest,
            "definition_digest": hex::encode(definition_digest),
            "project": target.project_id,
            "zone": target.zone,
            "pre_inventory": pre_inventory,
            "pre_inventory_digest": pre_inventory_digest,
            "instance_name": intent.instance_name,
            "request_id": intent.request_id,
            "instance_id": null,
            "instance_id_resolved": false,
            "cleanup_verification": null,
        });
        pending.publish(&receipt)?;
        let creation = backend.create_and_verify(&plan, definition, intent);
        let cleanup = creation
            .as_ref()
            .ok()
            .and_then(|creation| creation.cleanup.as_ref());
        let cleanup = match cleanup {
            Some(CleanupVerification::ScheduledDeleteVerified {
                instance_id,
                termination_time,
                boot_disk_auto_delete,
                all_disks_auto_delete,
            }) => json!({
                "status": "scheduled_delete_verified",
                "instance_id": instance_id,
                "termination_time": termination_time,
                "boot_disk_auto_delete": boot_disk_auto_delete,
                "all_disks_auto_delete": all_disks_auto_delete,
            }),
            None => Value::Null,
        };
        let mut instance_id = None;
        match creation {
            Ok(creation) => {
                receipt["instance_name"] = json!(creation.instance_name);
                receipt["request_id"] = json!(creation.request_id);
                receipt["ambiguous"] = json!(creation.ambiguous);
                instance_id = creation.instance_id;
                if creation.ambiguous || instance_id.is_none() {
                    receipt["code"] = json!("create_unverified");
                } else if cleanup.is_null() {
                    receipt["code"] = json!("cleanup_verification_failed");
                }
            }
            Err(error) => {
                receipt["ambiguous"] = json!(true);
                receipt["code"] = json!("create_unverified");
                receipt["message"] = json!(error.message);
            }
        }
        let verified = receipt.get("code").is_none();
        receipt["status"] = if verified {
            json!("scheduled_delete_verified")
        } else {
            receipt["code"].clone()
        };
        receipt["instance_id"] = json!(instance_id);
        receipt["instance_id_resolved"] = json!(instance_id.is_some());
        receipt["cleanup_verification"] = cleanup;
        receipt["ok"] = json!(verified && !self.verify_post_expiry);
        let write = |receipt: &Value| {
            receipt_dir
                .reserve()
                .and_then(|pending| pending.publish(receipt))
        };
        let write_failed = write(&receipt).is_err();
        if self.verify_post_expiry {
            let expected = instance_id.as_slice();
            let (mut post, post_passed) = Self::verify_expiry(
                backend,
                &target,
                &plan,
                expected,
                timing,
                wait(expiry),
                since_utc.as_deref().map(|since_utc| ExpiryBilling {
                    since_utc,
                    currency: &self.currency,
                }),
            );
            post["instance_id_resolved"] = json!(instance_id.is_some());
            post["expected_absent_ids_used"] = json!(expected);
            let passed = post_passed && verified;
            receipt["post_expiry"] = post;
            receipt["ok"] = json!(passed);
            if write(&receipt).is_err() || write_failed {
                return Ok((receipt_write_failure(receipt), false));
            }
            return Ok((receipt, passed));
        }
        if write_failed {
            return Ok((receipt_write_failure(receipt), false));
        }
        Ok((receipt, verified))
    }

    fn verify_expiry(
        backend: &mut impl CanaryBackend,
        target: &GcpResolvedConfig,
        plan: &GcpCanaryPlan,
        expected_absent_ids: &[String],
        timing: PostExpiryTiming,
        now: Result<u64, CloudError>,
        billing: Option<ExpiryBilling<'_>>,
    ) -> (Value, bool) {
        let now = match now {
            Ok(now) => now,
            Err(error) => return (error_json(error), false),
        };
        let deadline = Instant::now() + timing.grace;
        let mut attempts = 0;
        let mut last_inventory = None;
        let (inventory, clean, inventory_error) = loop {
            attempts += 1;
            let last_error: Option<Value>;
            match backend.post_expiry_inventory(target, expected_absent_ids, deadline) {
                Ok(report) if report.clean => break (json!(report), true, None),
                Ok(report) => {
                    last_inventory = Some(json!(report));
                    last_error = None;
                }
                Err(error) => {
                    last_error = Some(error_json(error));
                }
            }
            if Instant::now() < deadline {
                std::thread::sleep(
                    timing
                        .poll_interval
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            if Instant::now() >= deadline {
                break match last_inventory {
                    Some(report) => (report, false, last_error),
                    None => (
                        last_error.expect("an inventory poll returned an error"),
                        false,
                        None,
                    ),
                };
            }
        };
        let approved = &plan.validated;
        let (meter, billed) = match approved.billing_export_table.as_deref().zip(billing) {
            Some((table, billing)) => match backend.meter_check(
                table,
                &MeterCheckOptions {
                    expected_project: target.project_id.clone(),
                    expected_billing_account: approved.billing_account_id.clone(),
                    expected_currency: billing.currency.into(),
                    spend_cap_micros: approved.spending_cap_micros,
                    max_lag_seconds: approved.max_bq_lag_seconds,
                    now_ms: now,
                },
                billing.since_utc,
            ) {
                Ok((report, passed)) => (report, passed),
                Err(error) => (error_json(error), false),
            },
            None => (Value::Null, true),
        };
        let mut post = json!({"inventory": inventory, "meter_check": meter, "attempts": attempts});
        if let Some(error) = inventory_error {
            post["inventory_error"] = error;
        }
        (post, clean && billed)
    }
}

fn error_json(error: CloudError) -> Value {
    json!({"ok": false, "code": error.code, "error": error.message})
}

fn invalid_receipt_dir() -> CloudError {
    CloudError::new(
        "invalid_receipt_dir",
        "an empty private receipt directory owned by the current user is required",
    )
}

struct CanaryReceiptDir(File);

impl CanaryReceiptDir {
    fn open(path: &Path) -> Result<Self, CloudError> {
        let meta = fs::symlink_metadata(path).map_err(|_| invalid_receipt_dir())?;
        if !meta.is_dir()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.permissions().mode() & 0o777 != 0o700
        {
            return Err(invalid_receipt_dir());
        }
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| invalid_receipt_dir())?;
        let opened = directory.metadata().map_err(|_| invalid_receipt_dir())?;
        if opened.dev() != meta.dev()
            || opened.ino() != meta.ino()
            || opened.uid() != meta.uid()
            || opened.permissions().mode() & 0o777 != 0o700
        {
            return Err(invalid_receipt_dir());
        }
        let result = Self(directory);
        if !result.is_empty(path, None)? {
            return Err(invalid_receipt_dir());
        }
        Ok(result)
    }

    fn is_empty(&self, path: &Path, except: Option<&str>) -> Result<bool, CloudError> {
        let mut entries = fs::read_dir(path).map_err(|_| invalid_receipt_dir())?;
        let empty = entries.all(|entry| {
            entry.is_ok_and(|entry| except.is_some_and(|name| entry.file_name() == name))
        });
        let current = fs::symlink_metadata(path).map_err(|_| invalid_receipt_dir())?;
        let opened = self.0.metadata().map_err(|_| invalid_receipt_dir())?;
        Ok(empty && current.dev() == opened.dev() && current.ino() == opened.ino())
    }

    fn reserve(&self) -> Result<PendingCanaryReceipt<'_>, CloudError> {
        // The open directory descriptor pins the destination across later path changes.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                c".canary-receipt.tmp".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(receipt_write_error());
        }
        Ok(PendingCanaryReceipt {
            file: unsafe { File::from_raw_fd(fd) },
            directory: self,
            published: false,
        })
    }
}

fn receipt_write_error() -> CloudError {
    CloudError::new("receipt_write_failed", "cannot write the canary receipt")
}

fn receipt_write_failure(mut receipt: Value) -> Value {
    receipt["ok"] = json!(false);
    receipt["code"] = json!("receipt_write_failed");
    receipt
}

struct PendingCanaryReceipt<'a> {
    file: File,
    directory: &'a CanaryReceiptDir,
    published: bool,
}

impl PendingCanaryReceipt<'_> {
    fn publish(mut self, receipt: &Value) -> Result<(), CloudError> {
        self.file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| self.file.write_all(receipt.to_string().as_bytes()))
            .and_then(|()| self.file.sync_all())
            .map_err(|_| receipt_write_error())?;
        let dirfd = self.directory.0.as_raw_fd();
        let rename = unsafe {
            libc::renameat(
                dirfd,
                c".canary-receipt.tmp".as_ptr(),
                dirfd,
                c"canary-receipt.json".as_ptr(),
            )
        };
        if rename != 0 {
            return Err(receipt_write_error());
        }
        self.published = true;
        self.directory
            .0
            .sync_all()
            .map_err(|_| receipt_write_error())
    }
}

impl Drop for PendingCanaryReceipt<'_> {
    fn drop(&mut self) {
        if !self.published {
            unsafe {
                libc::unlinkat(
                    self.directory.0.as_raw_fd(),
                    c".canary-receipt.tmp".as_ptr(),
                    0,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::collections::VecDeque;

    #[derive(Parser)]
    struct TestCommand {
        #[command(subcommand)]
        command: CloudCommand,
    }

    struct FakeBackend {
        directory: PathBuf,
        instance_id: Option<String>,
        ambiguous: bool,
        cleanup_verified: bool,
        fail_before_insert: bool,
        fail_after_insert: bool,
        creates: usize,
        polls: Vec<Vec<String>>,
        clean: VecDeque<bool>,
        inventory_error_on_last_poll: bool,
        billing_since: Option<String>,
        billing_currency: Option<String>,
    }

    impl FakeBackend {
        fn new(directory: &Path) -> Self {
            Self {
                directory: directory.to_owned(),
                instance_id: Some("101".into()),
                ambiguous: false,
                cleanup_verified: true,
                fail_before_insert: false,
                fail_after_insert: false,
                creates: 0,
                polls: Vec::new(),
                clean: VecDeque::from([true]),
                inventory_error_on_last_poll: false,
                billing_since: None,
                billing_currency: None,
            }
        }

        fn receipt_path(&self) -> PathBuf {
            self.directory.join("canary-receipt.json")
        }
    }

    impl CanaryBackend for FakeBackend {
        fn pre_inventory(
            &mut self,
            _: &GcpResolvedConfig,
        ) -> Result<PostExpiryInventoryReport, CloudError> {
            if self.fail_before_insert {
                fs::create_dir(self.receipt_path()).unwrap();
            }
            Ok(PostExpiryInventoryReport {
                clean: true,
                ..Default::default()
            })
        }

        fn create_and_verify(
            &mut self,
            _: &GcpCanaryPlan,
            _: Definition,
            intent: CanaryIntent,
        ) -> Result<CanaryCreation, CloudError> {
            self.creates += 1;
            let path = self.receipt_path();
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            let pre: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(pre["status"], "insert_dispatched");
            assert_eq!(pre["ok"], false);
            assert_eq!(pre["instance_id_resolved"], false);
            assert!(pre["instance_id"].is_null());
            assert!(pre["cleanup_verification"].is_null());
            assert_eq!(pre["instance_name"], intent.instance_name);
            assert_eq!(pre["request_id"], intent.request_id);
            if self.fail_after_insert {
                fs::create_dir(self.directory.join(".canary-receipt.tmp")).unwrap();
            }
            let cleanup =
                self.cleanup_verified
                    .then(|| CleanupVerification::ScheduledDeleteVerified {
                        instance_id: self.instance_id.clone().unwrap(),
                        termination_time: "2026-12-29T12:00:00Z".into(),
                        boot_disk_auto_delete: true,
                        all_disks_auto_delete: true,
                    });
            Ok(CanaryCreation {
                instance_name: intent.instance_name,
                request_id: intent.request_id,
                instance_id: self.instance_id.clone(),
                cleanup,
                ambiguous: self.ambiguous,
            })
        }

        fn post_expiry_inventory(
            &mut self,
            _: &GcpResolvedConfig,
            expected_absent_ids: &[String],
            deadline: Instant,
        ) -> Result<PostExpiryInventoryReport, CloudError> {
            self.polls.push(expected_absent_ids.to_vec());
            if self.inventory_error_on_last_poll && self.clean.is_empty() {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return Err(incomplete_inventory());
            }
            let clean = self.clean.pop_front().unwrap();
            Ok(PostExpiryInventoryReport {
                clean,
                leftover_managed_instance_ids: if clean {
                    Vec::new()
                } else {
                    vec!["101".into()]
                },
                ..Default::default()
            })
        }

        fn meter_check(
            &mut self,
            _: &str,
            options: &MeterCheckOptions,
            since_utc: &str,
        ) -> Result<(Value, bool), CloudError> {
            self.billing_since = Some(since_utc.to_owned());
            self.billing_currency = Some(options.expected_currency.clone());
            Ok((json!({"ok": true}), true))
        }
    }

    fn fixture() -> (tempfile::TempDir, CanaryRunArgs, FakeBackend) {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("receipts");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.path().join("config.toml");
        fs::write(
            &config,
            r#"
schema_version = 1
[clouds.gcp]
enabled = true
project_id = "prj-np-devex-backstage-z3brs"
region = "us-central1"
zone = "us-central1-a"
"#,
        )
        .unwrap();
        let args = parse_canary(
            root.path(),
            &[
                "--execute",
                "--verify-post-expiry",
                "--confirm",
                "canary-dev-30m",
            ],
        )
        .unwrap();
        (root, args, FakeBackend::new(&directory))
    }

    fn parse_canary(root: &Path, extra: &[&str]) -> Result<CanaryRunArgs, clap::Error> {
        let config = root.join("config.toml");
        let directory = root.join("receipts");
        let digest = format!("sha256:{}", "a".repeat(64));
        let TestCommand {
            command: CloudCommand::CanaryRun(args),
        } = TestCommand::try_parse_from(
            [
                "tix-cloud",
                "canary-run",
                "--no-overlay",
                "--config",
                config.to_str().unwrap(),
                "--receipt-dir",
                directory.to_str().unwrap(),
                "--max-lifetime-minutes",
                "1",
                "--subnetwork",
                "tix-dev-subnet",
                "--provisioning-sa",
                "tix-provisioner@prj-np-devex-backstage-z3brs.iam.gserviceaccount.com",
                "--allow-project",
                "prj-np-devex-backstage-z3brs",
                "--image-id",
                "1234",
                "--image-name",
                "reviewed-image",
                "--image-digest",
                &digest,
                "--spending-cap-micro-usd",
                "1000",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )?
        else {
            unreachable!()
        };
        Ok(args)
    }

    fn run(args: &CanaryRunArgs, backend: &mut FakeBackend) -> Result<(Value, bool), CloudError> {
        args.run_with_timing(
            backend,
            PostExpiryTiming {
                grace: Duration::from_secs(1),
                poll_interval: Duration::ZERO,
            },
            Ok,
        )
    }

    #[test]
    fn billing_query_prunes_partitions_and_filters_export_time() {
        let sql = billing_query_sql("project.dataset.table");
        assert!(sql.contains(
            "AND _PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@since_utc, DAY), INTERVAL 1 DAY)"
        ));
        assert!(sql.contains("AND export_time >= @since_utc"));
    }

    const TEST_BILLING_TABLE: &str =
        "badal-sandbox-309813.gcp_billing_test.gcp_billing_export_resource_v1_01DEF7_F9833E_AD765A";
    const HOUR_MS: u64 = 3_600_000;

    #[test]
    fn canary_passes_currency_and_rejects_invalid_currency() -> Result<(), String> {
        let (root, _, mut backend) = fixture();
        let args =
            parse_canary(root.path(), &["--currency", "CAD"]).map_err(|error| error.to_string())?;
        let (report, ok) = run(&args, &mut backend).map_err(|error| error.code)?;
        assert!(ok, "{report}");
        assert_eq!(report["currency"], "CAD");

        let args =
            parse_canary(root.path(), &["--currency", "cad"]).map_err(|error| error.to_string())?;
        assert_eq!(
            run(&args, &mut backend)
                .map_err(|error| error.code)
                .unwrap_err(),
            "invalid_billing_currency"
        );

        let input = root.path().join("input.json");
        let config = root.path().join("config.toml");
        let mut row = json!({
            "project": {"id": "prj-np-devex-backstage-z3brs"},
            "billing_account_id": "billing",
            "currency": "CAD",
            "export_time": "1799999999",
            "cost": "0.0005",
        });
        let meter = |currency| {
            let TestCommand {
                command: CloudCommand::MeterCheck(args),
            } = TestCommand::parse_from([
                "tix-cloud",
                "meter-check",
                "--no-overlay",
                "--config",
                config.to_str().unwrap(),
                "--input",
                input.to_str().unwrap(),
                "--spending-cap-micros",
                "1000",
                "--now-ms",
                "1800000000000",
                "--currency",
                currency,
            ])
            else {
                unreachable!()
            };
            args.run().map_err(|error| error.code)
        };
        fs::write(&input, json!([row]).to_string()).unwrap();
        let (report, ok) = meter("CAD")?;
        assert!(ok, "{report}");
        assert_eq!(report["currency"], "CAD");
        assert_eq!(meter("cad").unwrap_err(), "invalid_billing_currency");

        row["currency"] = json!("USD");
        fs::write(&input, json!([row]).to_string()).unwrap();
        let (report, ok) = meter("CAD")?;
        assert!(!ok, "{report}");
        assert_eq!(report["status"], "mismatch");

        let args = parse_canary(
            root.path(),
            &[
                "--execute",
                "--verify-post-expiry",
                "--confirm",
                "canary-dev-30m",
                "--bq-table",
                TEST_BILLING_TABLE,
                "--currency",
                "CAD",
            ],
        )
        .map_err(|error| error.to_string())?;
        let (report, ok) = run(&args, &mut backend).map_err(|error| error.code)?;
        assert!(ok, "{report}");
        assert_eq!(backend.billing_currency.as_deref(), Some("CAD"));
        Ok(())
    }

    #[test]
    fn canary_keeps_explicit_billing_start_after_window_age_limit() {
        let (_root, mut args, mut backend) = fixture();
        args.bq_table = Some(TEST_BILLING_TABLE.into());
        args.max_lifetime_minutes = Some(30);
        let before = wall_clock_ms().map_err(|error| error.code).unwrap();
        let since = format_utc_timestamp_ms(before - 743 * HOUR_MS - 50 * 60_000).unwrap();
        args.window.since_utc = Some(since.clone());
        let (receipt, ok) = args
            .run_with_timing(&mut backend, PostExpiryTiming::LIVE, |_| {
                Ok(before + 30 * 60_000)
            })
            .map_err(|error| error.code)
            .unwrap();
        assert!(ok, "{}", receipt["post_expiry"]);
        assert_eq!(backend.billing_since.as_deref(), Some(since.as_str()));
    }

    #[test]
    fn canary_resolves_relative_billing_start_at_preflight() {
        for hours in [None, Some(12)] {
            let (_root, mut args, mut backend) = fixture();
            args.bq_table = Some(TEST_BILLING_TABLE.into());
            args.window.window_hours = hours;
            let before = wall_clock_ms().map_err(|error| error.code).unwrap();
            let mut after = before;
            let (_, ok) = args
                .run_with_timing(&mut backend, PostExpiryTiming::LIVE, |_| {
                    after = wall_clock_ms()?;
                    Ok(after + 2 * HOUR_MS)
                })
                .map_err(|error| error.code)
                .unwrap();
            assert!(ok);
            let since = parse_utc_timestamp_ms(backend.billing_since.as_deref().unwrap()).unwrap();
            let window = hours.unwrap_or(24) * HOUR_MS;
            assert!((before..=after).contains(&(since + window)));
        }
    }

    #[test]
    fn inventory_error_preserves_the_last_successful_poll() {
        let (_root, args, mut backend) = fixture();
        backend.clean = VecDeque::from([false]);
        backend.inventory_error_on_last_poll = true;
        let (receipt, ok) = run(&args, &mut backend)
            .map_err(|error| error.code)
            .unwrap();
        assert!(!ok);
        assert_eq!(receipt["ok"], false);
        let post = &receipt["post_expiry"];
        assert_eq!(post["attempts"], 2);
        assert_eq!(
            post["inventory"]["leftover_managed_instance_ids"],
            json!(["101"])
        );
        assert_eq!(post["inventory_error"]["code"], "incomplete_inventory");
    }

    #[test]
    fn inventory_error_without_a_successful_poll_stays_in_inventory() {
        let (_root, args, mut backend) = fixture();
        backend.clean.clear();
        backend.inventory_error_on_last_poll = true;
        let (receipt, ok) = args
            .run_with_timing(
                &mut backend,
                PostExpiryTiming {
                    grace: Duration::ZERO,
                    poll_interval: Duration::ZERO,
                },
                Ok,
            )
            .map_err(|error| error.code)
            .unwrap();
        assert!(!ok);
        assert_eq!(receipt["ok"], false);
        let post = &receipt["post_expiry"];
        assert_eq!(post["inventory"]["code"], "incomplete_inventory");
        assert!(post.get("inventory_error").is_none());
    }

    #[test]
    fn expiry_wait_tolerates_a_backward_clock_step() {
        let mut readings = [9500, 9200, 10000].into_iter();
        let mut sleeps = Vec::new();
        let now = wait_until_expiry(
            10000,
            || Ok(readings.next().unwrap()),
            |delay| sleeps.push(delay),
        )
        .map_err(|error| error.code)
        .unwrap();
        assert_eq!(now, 10000);
        assert_eq!(
            sleeps,
            [Duration::from_millis(500), Duration::from_millis(800)]
        );
    }

    #[test]
    fn expiry_inventory_retries_until_clean() {
        let (_root, args, mut backend) = fixture();
        backend.clean = VecDeque::from([false, true]);
        let (receipt, ok) = run(&args, &mut backend)
            .map_err(|error| error.code)
            .unwrap();
        assert!(ok);
        assert_eq!(receipt["post_expiry"]["attempts"], 2);
        assert_eq!(backend.polls, [vec!["101"], vec!["101"]]);
    }

    #[test]
    fn ambiguous_insert_checks_inventory_with_or_without_a_resolved_id() {
        for id in [None, Some("101")] {
            let (_root, args, mut backend) = fixture();
            backend.instance_id = id.map(str::to_owned);
            backend.ambiguous = true;
            backend.cleanup_verified = id.is_some();
            let (receipt, ok) = run(&args, &mut backend)
                .map_err(|error| error.code)
                .unwrap();
            assert!(!ok);
            assert_eq!(backend.creates, 1);
            assert_eq!(receipt["code"], "create_unverified");
            assert_eq!(receipt["ambiguous"], true);
            assert_eq!(receipt["instance_id"], json!(id));
            assert_eq!(receipt["instance_id_resolved"], id.is_some());
            assert!(
                receipt["instance_name"]
                    .as_str()
                    .unwrap()
                    .starts_with("tix-")
            );
            assert!(receipt["request_id"].is_string());
            let expected: Vec<_> = id.into_iter().collect();
            assert_eq!(backend.polls, std::slice::from_ref(&expected));
            assert_eq!(receipt["post_expiry"]["instance_id_resolved"], id.is_some());
            assert_eq!(
                receipt["post_expiry"]["expected_absent_ids_used"],
                json!(expected)
            );
            let saved: Value =
                serde_json::from_slice(&fs::read(backend.receipt_path()).unwrap()).unwrap();
            assert_eq!(saved, receipt);
        }
    }

    #[test]
    fn failed_cleanup_retains_the_resolved_instance_id() {
        let (_root, args, mut backend) = fixture();
        backend.cleanup_verified = false;
        let (receipt, ok) = run(&args, &mut backend)
            .map_err(|error| error.code)
            .unwrap();
        assert!(!ok);
        assert_eq!(receipt["instance_id"], "101");
        assert_eq!(receipt["code"], "cleanup_verification_failed");
    }

    #[test]
    fn failed_intent_write_aborts_before_insert() {
        let (_root, args, mut backend) = fixture();
        backend.fail_before_insert = true;
        assert!(
            matches!(run(&args, &mut backend), Err(error) if error.code == "receipt_write_failed")
        );
        assert_eq!(backend.creates, 0);
        assert!(backend.polls.is_empty());
    }

    #[test]
    fn failed_receipt_update_reports_failure_and_preserves_intent() {
        let (_root, args, mut backend) = fixture();
        backend.fail_after_insert = true;
        let (receipt, ok) = run(&args, &mut backend)
            .map_err(|error| error.code)
            .unwrap();
        assert!(!ok);
        assert_eq!(receipt["ok"], false);
        assert_eq!(receipt["code"], "receipt_write_failed");
        assert_eq!(receipt["instance_id"], "101");
        let saved: Value =
            serde_json::from_slice(&fs::read(backend.receipt_path()).unwrap()).unwrap();
        assert_eq!(saved["status"], "insert_dispatched");
        assert_eq!(backend.polls, [vec!["101"]]);
    }
}
