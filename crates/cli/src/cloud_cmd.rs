use std::{
    fs::File,
    io::{self, Read},
    path::PathBuf,
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use tixology_agent_cloud::gcp::{
    http::{
        GcloudTransport, evaluate_inventory_snapshot_json, probe_full_inventory, probe_inventory,
    },
    metering::{MeterCheckOptions, evaluate_bq_export_json, validate_bq_table_id},
};
use tixology_config_core::{CliOverrides, native::load_workspace_config};
use tixology_plugin_cloud_gcp::{
    GcpCanaryInputs, GcpResolvedConfig, build_gcp_canary_plan, is_prod_project_id,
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
pub(crate) struct MeterArgs {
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
        Ok(resolved)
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
                let mut report = serialize(&plan)?;
                report["scheduling"] = json!({
                    "terminationTime":plan.termination_time,
                    "instanceTerminationAction":plan.instance_termination_action,
                });
                report["disks"] = json!([{"boot":true, "autoDelete":plan.boot_disk_auto_delete}]);
                report["networkInterfaces"] = json!([{"stackType":plan.stack_type}]);
                report["serviceAccounts"] = json!(plan.service_accounts);
                Ok((report, true))
            }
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
        let target = self.probe.config.load(self.probe.zone.clone())?;
        let zone = target.zone.as_deref();
        let mut report = if let Some(path) = &self.input {
            evaluate_inventory_snapshot_json(&read_input(path)?, zone, &self.expect_absent_ids)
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

impl MeterArgs {
    fn run(&self) -> Result<(Value, bool), CloudError> {
        let target = self.config.load(None)?;
        let project = self.project.as_deref().unwrap_or(&target.project_id);
        validate_gcp_project_id(project)?;
        if self.spending_cap_micros == 0 {
            return Err(CloudError::new(
                "missing_spending_cap",
                "a positive spending cap is required",
            ));
        }
        if self.currency != "USD" {
            return Err(CloudError::new(
                "invalid_billing_currency",
                "only USD billing checks are supported",
            ));
        }
        if let Some(table) = &self.bq_table {
            validate_bq_table_id(table).map_err(|code| {
                CloudError::new(
                    code,
                    "billing export table must identify a valid dev project and table",
                )
            })?;
        }
        let (raw, queried) = match (&self.input, &self.bq_table) {
            (Some(path), _) => (read_input(path)?, false),
            (None, Some(table)) => (query_billing(table, project)?, true),
            (None, None) => {
                return Err(CloudError::new(
                    "missing_billing_input",
                    "provide --input or --bq-table",
                ));
            }
        };
        let now_ms = self
            .now_ms
            .or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()?
                    .as_millis()
                    .try_into()
                    .ok()
            })
            .ok_or_else(|| CloudError::new("invalid_clock", "cannot read the current time"))?;
        let eval = evaluate_bq_export_json(
            &raw,
            &MeterCheckOptions {
                expected_project: project.into(),
                expected_billing_account: self.billing_account_id.clone(),
                expected_currency: self.currency.clone(),
                spend_cap_micros: self.spending_cap_micros,
                max_lag_seconds: self.max_lag_seconds,
                now_ms,
            },
        )
        .map_err(|reason| CloudError::new("invalid_billing_export", reason))?;
        if queried && eval.row_count >= BQ_ROWS {
            return Err(CloudError::new(
                "incomplete_billing_export",
                "billing export exceeded the query row limit",
            ));
        }
        Ok((serialize(&eval)?, eval.ok))
    }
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

fn query_billing(table: &str, project: &str) -> Result<String, CloudError> {
    let (job_project, _, _) = validate_bq_table_id(table).map_err(|code| {
        CloudError::new(
            code,
            "billing export table must identify a valid dev project and table",
        )
    })?;
    let query = format!(
        "SELECT project.id AS project_id, billing_account_id, currency, CAST(cost AS STRING) AS cost, \
         ARRAY(SELECT AS STRUCT CAST(credit.amount AS STRING) AS amount FROM UNNEST(credits) credit) AS credits, \
         labels, FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E*SZ', export_time) AS export_time \
         FROM `{table}` WHERE project.id = @project LIMIT {BQ_ROWS}"
    );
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
