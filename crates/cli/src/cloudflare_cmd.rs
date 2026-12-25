//! Thin CLI subcommands wrapping `tixology-plugin-cloud-cloudflare` for
//! credential onboarding, discovery, and Durable Object write-budget monitoring.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use tixology_plugin_cloud_cloudflare::{
    credentials::{
        BucketMetadata, CLOUDFLARE_API_TOKEN_ENV, CloudflareTokenApi, CredentialPurpose,
        IssuedToken, R2Credentials, build_token_policies, derive_r2_credentials,
        ensure_private_r2_bucket, issue_token_with_rollback, parse_env_settings, save_env_bytes,
        scrub_env, validate_bucket_name, validate_hex_id,
    },
    discovery::{
        AccountSummary, ZoneSummary, choose_account, select_authoritative_zone,
        validate_dns_hostname,
    },
    write_budget::{
        BILLING_UNAVAILABLE_MSG, build_graphql_query, evaluate_write_budget,
        parse_graphql_response, parse_suppression_state_compat, python_state_key,
        select_new_alerts, serialize_python_suppression_state,
    },
};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

const OFFICIAL_GRAPHQL_URL: &str = "https://api.cloudflare.com/client/v4/graphql";
const CREATE_TOKEN_TIMEOUT: Duration = Duration::from_secs(60);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
static CF_INTERRUPTED: AtomicBool = AtomicBool::new(false);
static CF_INTERRUPT_COUNT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn handle_cf_interrupt(_sig: libc::c_int) {
    CF_INTERRUPT_COUNT.fetch_add(1, Ordering::SeqCst);
    CF_INTERRUPTED.store(true, Ordering::SeqCst);
}

fn cf_interrupted_err() -> PluginError {
    PluginError::new(
        PluginErrorKind::Lifecycle,
        "interrupted",
        "Credential onboarding interrupted",
    )
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = path;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if p != cur && !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    for dir in missing.into_iter().rev() {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn validate_graphql_url(raw: &str) -> Result<(), &'static str> {
    if raw == OFFICIAL_GRAPHQL_URL {
        return Ok(());
    }
    let parsed = url::Url::parse(raw).map_err(|_| "ValueError")?;
    if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("ValueError");
    }
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) if ip.is_loopback() => Ok(()),
        Some(url::Host::Ipv6(ip)) if ip.is_loopback() => Ok(()),
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => Ok(()),
        _ => Err("ValueError"),
    }
}

#[derive(clap::Subcommand)]
pub enum CloudflareCommand {
    /// Discover deployment settings and issue scoped Cloudflare credentials
    #[command(subcommand)]
    Credentials(CredentialsCommand),
    /// Estimate Durable Object SQLite write usage and overage alerts
    WriteBudget(WriteBudgetArgs),
}

#[derive(clap::Subcommand)]
pub enum CredentialsCommand {
    /// Discover account and zone IDs using the authenticated cf CLI
    Discover {
        /// Choose an accessible Cloudflare account ID (32 lowercase hex)
        #[arg(long)]
        account_id: Option<String>,
        /// Development DNS hostname
        #[arg(long)]
        dev_hostname: Option<String>,
        /// Production DNS hostname
        #[arg(long)]
        prod_hostname: Option<String>,
        /// Name of the private R2 state bucket
        #[arg(long)]
        state_bucket: Option<String>,
        /// Repository root containing .env (defaults to current directory)
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Mint a local account-owned provisioning token for Terraform
    Terraform {
        /// Repository root containing .env (defaults to current directory)
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Bootstrap a private R2 state bucket and local S3 access keys
    R2 {
        /// Repository root containing .env (defaults to current directory)
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
pub struct WriteBudgetArgs {
    /// Deployment environment label
    #[arg(long, value_parser = ["dev", "prod"])]
    pub environment: String,
    /// Verified Durable Object namespace ID (32 lowercase hex)
    #[arg(long)]
    pub namespace: String,
    /// Project Durable Object instance name
    #[arg(long)]
    pub project: String,
    /// UTC billing cycle start date (YYYY-MM-DD)
    #[arg(long)]
    pub start: String,
    /// UTC billing cycle exclusive end date (YYYY-MM-DD)
    #[arg(long)]
    pub end: String,
    /// Private local state directory (0700)
    #[arg(long)]
    pub state: PathBuf,
    /// Included monthly SQLite rows written allowance
    #[arg(long, default_value_t = 50_000_000)]
    pub allowance: u64,
    /// Percentage thresholds (repeatable; defaults to 70, 90, 100)
    #[arg(long = "threshold")]
    pub thresholds: Vec<u64>,
    /// Last-hour project write rate alert threshold
    #[arg(long, default_value_t = 500_000)]
    pub hourly: u64,
    /// Unix publication timestamp for burst correlation (repeatable)
    #[arg(long = "publish-time")]
    pub publish_times: Vec<i64>,
    /// Cloudflare GraphQL endpoint override (for local loopback tests)
    #[arg(long, default_value = "https://api.cloudflare.com/client/v4/graphql")]
    pub graphql_url: String,
    /// Optional Unix epoch seconds override (for deterministic tests)
    #[arg(long)]
    pub now: Option<i64>,
}

impl CloudflareCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Credentials(cmd) => match run_credentials(cmd) {
                Ok(()) => Ok(()),
                Err(msg) => {
                    eprintln!("Credential onboarding failed: {msg}");
                    Err((1, String::new()))
                }
            },
            Self::WriteBudget(args) => match run_write_budget(args) {
                Ok(()) => Ok(()),
                Err(err_type) => {
                    eprintln!(
                        "Write analytics unavailable. Check dates, state and Account Analytics Read. Billing data unavailable. Error type {err_type}."
                    );
                    Err((2, String::new()))
                }
            },
        }
    }
}

fn resolve_root(root: Option<&Path>) -> Result<PathBuf, String> {
    match root {
        Some(p) => Ok(p.to_path_buf()),
        None => env::current_dir().map_err(|e| format!("cannot determine working directory: {e}")),
    }
}

fn current_scrubbed_env() -> BTreeMap<String, String> {
    let raw: BTreeMap<String, String> = env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    scrub_env(&raw)
}

fn lock_file_exclusive_nb(path: &Path, mode: u32) -> Result<File, String> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("cannot open lock file {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat lock file: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Expected a regular lock file".to_owned());
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(format!(
            "lock unavailable on {}: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(file)
}

fn save_env_atomic(path: &Path, raw: &[u8], changes: &[(String, String)]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "invalid .env path".to_owned())?;
    let encoded = save_env_bytes(raw, changes);
    let mut staged = tempfile::Builder::new()
        .prefix(".env.stage-")
        .tempfile_in(parent)
        .map_err(|e| format!("failed to create staging file: {e}"))?;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to set private permissions: {e}"))?;
    staged
        .write_all(&encoded)
        .map_err(|e| format!("failed to write staged .env: {e}"))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|e| format!("failed to sync staged .env: {e}"))?;
    staged
        .persist(path)
        .map_err(|e| format!("failed to replace .env: {}", e.error))?;
    Ok(())
}

fn run_cf(
    args: &[&str],
    account: Option<&str>,
    token: Option<&str>,
    missing_bucket: bool,
) -> Result<Option<Value>, PluginError> {
    run_cf_inner(args, account, token, missing_bucket, true, None, None)
}

fn spawn_accumulating_reader<R: Read + Send + 'static>(
    mut reader: Option<R>,
) -> (Arc<Mutex<Vec<u8>>>, std::sync::mpsc::Receiver<()>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let writer = buf.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        if let Some(r) = &mut reader {
            let mut chunk = [0u8; 8192];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
                        guard.extend_from_slice(&chunk[..n]);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        let _ = done_tx.send(());
    });
    (buf, done_rx)
}

fn drain_accumulated(
    buf: &Arc<Mutex<Vec<u8>>>,
    done_rx: &std::sync::mpsc::Receiver<()>,
    grace: Duration,
) -> Vec<u8> {
    let _ = done_rx.recv_timeout(grace);
    buf.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn run_cf_inner(
    args: &[&str],
    account: Option<&str>,
    token: Option<&str>,
    missing_bucket: bool,
    honor_interrupt: bool,
    timeout: Option<Duration>,
    escape_after_count: Option<usize>,
) -> Result<Option<Value>, PluginError> {
    if honor_interrupt && CF_INTERRUPTED.load(Ordering::SeqCst) {
        return Err(cf_interrupted_err());
    }
    let mut env_map = current_scrubbed_env();
    let cred = token.map(str::to_owned).or_else(|| {
        env::var_os(CLOUDFLARE_API_TOKEN_ENV)
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
    });
    if let Some(c) = cred {
        env_map.insert(CLOUDFLARE_API_TOKEN_ENV.to_owned(), c);
    }
    if let Some(acct) = account {
        let valid = validate_hex_id(acct)?;
        env_map.insert("CLOUDFLARE_ACCOUNT_ID".to_owned(), valid.to_owned());
    }
    let tmp = tempfile::tempdir().map_err(|_| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "tempdir_failed",
            "failed to create isolated directory for cf CLI",
        )
    })?;
    let mut child = Command::new("cf")
        .args(args)
        .current_dir(tmp.path())
        .env_clear()
        .envs(&env_map)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "cf_missing",
                    "Install the Cloudflare cf CLI, then run cf auth login",
                )
            } else {
                PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "cf_spawn_failed",
                    "failed to invoke Cloudflare cf CLI",
                )
            }
        })?;
    let pgid = child.id() as libc::pid_t;
    let (out_buf, out_rx) = spawn_accumulating_reader(child.stdout.take());
    let (err_buf, err_rx) = spawn_accumulating_reader(child.stderr.take());
    let deadline = timeout.map(|d| Instant::now() + d);
    let status = loop {
        if honor_interrupt && CF_INTERRUPTED.load(Ordering::SeqCst) {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(cf_interrupted_err());
        }
        if !honor_interrupt
            && let Some(baseline) = escape_after_count
            && CF_INTERRUPT_COUNT.load(Ordering::SeqCst) > baseline
        {
            // A signal arriving after this phase's escape baseline lets the operator break out.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(cf_interrupted_err());
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginError::new(
                PluginErrorKind::Timeout,
                "cf_timeout",
                "Cloudflare CLI request timed out",
            ));
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "cf_wait_failed",
                    "failed waiting for Cloudflare cf CLI",
                ));
            }
        }
    };
    let stdout_bytes = drain_accumulated(&out_buf, &out_rx, Duration::from_secs(1));
    let stderr_bytes = drain_accumulated(&err_buf, &err_rx, Duration::from_secs(1));
    if !status.success() {
        let detail = String::from_utf8_lossy(&stderr_bytes);
        if missing_bucket && detail.contains("[10006]") && detail.contains("404 Not Found") {
            return Ok(None);
        }
        if args.len() >= 4
            && args[0] == "accounts"
            && args[1] == "tokens"
            && args[2] == "get"
            && let Some(acct) = account
            && detail.contains(&format!(
                "404 Not Found · HTTP /accounts/{acct}/tokens/{}",
                args[3]
            ))
        {
            return Ok(None);
        }
        let cmd0 = args.first().copied().unwrap_or("cf");
        return Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "cf_request_failed",
            format!(
                "cf {cmd0} request failed. Check cf auth whoami, cf auth scopes, and permissions for the selected account."
            ),
        ));
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if stdout.trim().is_empty()
        && args.len() >= 3
        && args[0] == "accounts"
        && args[1] == "tokens"
        && args[2] == "delete"
        && args.contains(&"--force")
    {
        return Ok(None);
    }
    let cmd0 = args.first().copied().unwrap_or("cf");
    let value: Value = serde_json::from_str(&stdout).map_err(|_| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "cf_invalid_json",
            format!("Expected JSON output from cf {cmd0}"),
        )
    })?;
    if value.is_null() {
        return Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "cf_null_response",
            "Expected a resource in the Cloudflare CLI response",
        ));
    }
    Ok(Some(value))
}

fn cf_pages(resource: &str, filters: &[&str]) -> Result<Vec<Value>, String> {
    let mut seen = BTreeSet::new();
    let mut all_rows: Vec<Value> = Vec::new();
    let mut page_num = 1u32;
    loop {
        let page_str = page_num.to_string();
        let mut argv: Vec<&str> = vec![resource, "list"];
        argv.extend_from_slice(filters);
        argv.extend_from_slice(&["--page", &page_str, "--per-page", "50"]);
        let val = run_cf(&argv, None, None, false)
            .map_err(|e| e.message)?
            .ok_or_else(|| format!("Expected cf {resource} list to return an array"))?;
        let rows = val
            .as_array()
            .cloned()
            .ok_or_else(|| format!("Expected cf {resource} list to return an array"))?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Expected cf {resource} list rows to contain string id"))?;
            if !seen.insert(id.to_owned()) {
                return Err(
                    "Cloudflare returned duplicate IDs while paging. Retry discovery.".to_owned(),
                );
            }
            all_rows.push(row);
        }
        page_num += 1;
    }
    Ok(all_rows)
}

#[derive(Default)]
struct CfTokenApi {
    cleanup_baseline: Option<usize>,
}

impl CfTokenApi {
    fn cleanup_escape_baseline(&mut self) -> usize {
        // Absorb one interrupt after cleanup starts (matching create) so a stray second signal
        // arriving as cleanup begins cannot abort a healthy token revocation.
        *self
            .cleanup_baseline
            .get_or_insert_with(|| CF_INTERRUPT_COUNT.load(Ordering::SeqCst).saturating_add(1))
    }
}

fn parse_bucket_metadata(
    account: &str,
    name: &str,
    res: Value,
) -> Result<BucketMetadata, PluginError> {
    let bname = res
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let jurisdiction = match res.get("jurisdiction") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_bucket_jurisdiction",
                "State bucket jurisdiction is invalid",
            ));
        }
    };
    let managed = run_cf(
        &["r2", "buckets", "domains", "managed", "get", name],
        Some(account),
        None,
        false,
    )?
    .ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "missing_managed_domain",
            "missing r2.dev managed domain response",
        )
    })?;
    let managed_enabled = managed
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_managed_domain",
                "State bucket managed domain status is invalid",
            )
        })?;
    let custom_domains = if managed_enabled {
        Vec::new()
    } else {
        let custom = run_cf(
            &[
                "r2",
                "buckets",
                "domains",
                "custom",
                "list",
                "--bucket-name",
                name,
            ],
            Some(account),
            None,
            false,
        )?
        .ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "missing_custom_domains",
                "missing custom domains response",
            )
        })?;
        let domains = custom
            .get("domains")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_custom_domains",
                    "State bucket custom domains response missing domains array",
                )
            })?;
        domains.iter().map(|d| d.to_string()).collect()
    };
    Ok(BucketMetadata {
        name: bname,
        jurisdiction,
        managed_domain_enabled: managed_enabled,
        custom_domains,
    })
}

impl CloudflareTokenApi for CfTokenApi {
    fn create_token(
        &mut self,
        account: &str,
        name: &str,
        policies: &[Value],
    ) -> Result<IssuedToken, PluginError> {
        let (id, value) = self.create_token_maybe_value(account, name, policies)?;
        let value = value.ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "missing_token_value",
                "Cloudflare token response missing value",
            )
        })?;
        Ok(IssuedToken { id, value })
    }

    fn create_token_maybe_value(
        &mut self,
        account: &str,
        name: &str,
        policies: &[Value],
    ) -> Result<(String, Option<String>), PluginError> {
        let policies_json = serde_json::to_string(policies).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_policies",
                "failed to encode token policies",
            )
        })?;
        // Run create without aborting on the first signal so a created token's ID is never dropped.
        // A second signal during create (or CREATE_TOKEN_TIMEOUT) escapes with a clear warning.
        let create_baseline = CF_INTERRUPT_COUNT.load(Ordering::SeqCst);
        let val = match run_cf_inner(
            &[
                "accounts",
                "tokens",
                "create",
                "--name",
                name,
                "--policies",
                &policies_json,
            ],
            Some(account),
            None,
            false,
            false,
            Some(CREATE_TOKEN_TIMEOUT),
            Some(create_baseline.saturating_add(1)),
        ) {
            Ok(v) => v,
            Err(err) => {
                if err.code == "interrupted" || err.code == "cf_timeout" {
                    eprintln!(
                        "Token creation did not complete cleanly; a token named {name} may have been created and must be inspected and revoked in the Cloudflare dashboard."
                    );
                }
                return Err(err);
            }
        }
        .ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "missing_token_response",
                "Cloudflare returned empty token creation response",
            )
        })?;
        let id = val
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "missing_token_id",
                    "Cloudflare token response missing id",
                )
            })?
            .to_owned();
        let value = val.get("value").and_then(Value::as_str).map(str::to_owned);
        Ok((id, value))
    }

    fn delete_token(
        &mut self,
        account: &str,
        token_id: &str,
    ) -> Result<Option<String>, PluginError> {
        // Cleanup shares one escape baseline across delete_token and get_token_exists so
        // signals received before cleanup began cannot abort a healthy revocation.
        let baseline = self.cleanup_escape_baseline();
        let res = run_cf_inner(
            &["accounts", "tokens", "delete", token_id, "--force"],
            Some(account),
            None,
            false,
            false,
            Some(CLEANUP_TIMEOUT),
            Some(baseline),
        )?;
        Ok(res.and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_owned)))
    }

    fn get_token_exists(&mut self, account: &str, token_id: &str) -> Result<bool, PluginError> {
        let baseline = self.cleanup_escape_baseline();
        Ok(run_cf_inner(
            &["accounts", "tokens", "get", token_id],
            Some(account),
            None,
            false,
            false,
            Some(CLEANUP_TIMEOUT),
            Some(baseline),
        )?
        .is_some())
    }

    fn get_bucket(
        &mut self,
        account: &str,
        name: &str,
    ) -> Result<Option<BucketMetadata>, PluginError> {
        let Some(res) = run_cf(&["r2", "buckets", "get", name], Some(account), None, true)? else {
            return Ok(None);
        };
        parse_bucket_metadata(account, name, res).map(Some)
    }

    fn create_bucket(&mut self, account: &str, name: &str) -> Result<BucketMetadata, PluginError> {
        let res = run_cf(
            &["r2", "buckets", "create", "--name", name],
            Some(account),
            None,
            false,
        )?
        .ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "bucket_create_empty",
                "Cloudflare returned empty bucket creation response",
            )
        })?;
        parse_bucket_metadata(account, name, res)
    }
}

fn verify_identity(account: &str, token: &IssuedToken) -> Result<(), PluginError> {
    let identity = run_cf(
        &["accounts", "tokens", "verify"],
        Some(account),
        Some(&token.value),
        false,
    )?
    .ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "identity_empty",
            "Issued token failed identity verification",
        )
    })?;
    if identity.get("status").and_then(Value::as_str) != Some("active")
        || identity.get("id").and_then(Value::as_str) != Some(token.id.as_str())
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "identity_verification_failed",
            "Issued token failed identity verification",
        ));
    }
    Ok(())
}

fn random_bytes(buf: &mut [u8]) -> Result<(), PluginError> {
    getrandom::fill(buf).map_err(|_| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "rng_failed",
            "failed to generate random probe bytes",
        )
    })
}

fn verify_r2(account: &str, bucket: &str, keys: &R2Credentials) -> Result<(), PluginError> {
    let acct = validate_hex_id(account)?;
    let bname = validate_bucket_name(bucket)?;
    let key_id = validate_hex_id(&keys.access_key_id)?;
    let secret = keys.secret_access_key.as_str();
    if secret.len() != 64
        || !secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_r2_secret",
            "Invalid R2 secret access key",
        ));
    }
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce)?;
    let url = format!(
        "https://{acct}.r2.cloudflarestorage.com/{bname}/.tixology-onboarding/{}",
        hex::encode(nonce)
    );
    let auth_cfg = format!("user = \"{key_id}:{secret}\"\n");
    let env_map = current_scrubbed_env();

    let send =
        |method: &str, extra: &[&str], honor_interrupt: bool| -> Result<Vec<u8>, PluginError> {
            for attempt in 0..5 {
                if honor_interrupt && CF_INTERRUPTED.load(Ordering::SeqCst) {
                    return Err(cf_interrupted_err());
                }
                let mut cmd = Command::new("curl");
                cmd.args([
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--max-time",
                    "30",
                    "--aws-sigv4",
                    "aws:amz:auto:s3",
                    "--config",
                    "-",
                    "--write-out",
                    "%{http_code}",
                    "--request",
                    method,
                ]);
                cmd.args(extra);
                cmd.arg(&url);
                cmd.env_clear()
                    .envs(&env_map)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .process_group(0);
                let mut child = cmd.spawn().map_err(|_| {
                    PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "curl_missing",
                        format!("R2 probe {method} failed (curl unavailable)"),
                    )
                })?;
                let pgid = child.id() as libc::pid_t;
                let mut out_pipe = child.stdout.take();
                let mut err_pipe = child.stderr.take();
                let (out_tx, out_rx) = std::sync::mpsc::channel();
                thread::spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(r) = &mut out_pipe {
                        let _ = r.read_to_end(&mut buf);
                    }
                    let _ = out_tx.send(buf);
                });
                thread::spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(r) = &mut err_pipe {
                        let _ = r.read_to_end(&mut buf);
                    }
                });
                if let Some(mut stdin) = child.stdin.take() {
                    let cfg_bytes = auth_cfg.as_bytes().to_vec();
                    thread::spawn(move || {
                        let _ = stdin.write_all(&cfg_bytes);
                    });
                }
                let status = loop {
                    if honor_interrupt && CF_INTERRUPTED.load(Ordering::SeqCst) {
                        unsafe {
                            libc::kill(-pgid, libc::SIGKILL);
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(cf_interrupted_err());
                    }
                    match child.try_wait() {
                        Ok(Some(st)) => break st,
                        Ok(None) => thread::sleep(Duration::from_millis(20)),
                        Err(_) => {
                            unsafe {
                                libc::kill(-pgid, libc::SIGKILL);
                            }
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(PluginError::new(
                                PluginErrorKind::Lifecycle,
                                "curl_wait_failed",
                                format!("R2 probe {method} failed (wait error)"),
                            ));
                        }
                    }
                };
                let stdout = out_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_default();
                if status.success() {
                    let len = stdout.len();
                    return Ok(stdout[..len.saturating_sub(3)].to_vec());
                }
                let code = status.code().unwrap_or(1);
                let status_code = (stdout.len() == 3 && stdout.iter().all(u8::is_ascii_digit))
                    .then(|| std::str::from_utf8(&stdout).ok())
                    .flatten();
                if attempt < 4 && code == 22 && matches!(status_code, Some("401" | "403")) {
                    for _ in 0..40 {
                        if honor_interrupt && CF_INTERRUPTED.load(Ordering::SeqCst) {
                            return Err(cf_interrupted_err());
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    continue;
                }
                let reason = match status_code {
                    Some(sc) => format!("HTTP {sc}"),
                    None => format!("curl exit {code}"),
                };
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "r2_probe_failed",
                    format!("R2 probe {method} failed ({reason})"),
                ));
            }
            unreachable!()
        };

    let mut expected = [0u8; 64];
    random_bytes(&mut expected)?;
    let mut body = tempfile::NamedTempFile::new().map_err(|_| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "temp_probe_failed",
            "failed to create R2 probe payload file",
        )
    })?;
    body.write_all(&expected).map_err(|_| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "temp_probe_failed",
            "failed to write R2 probe payload",
        )
    })?;
    body.flush().map_err(|_| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "temp_probe_failed",
            "failed to flush R2 probe payload",
        )
    })?;

    use sha2::{Digest, Sha256};
    let sha_hdr = format!(
        "x-amz-content-sha256: {}",
        hex::encode(Sha256::digest(expected))
    );
    let upload_path = body.path().to_str().ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "temp_probe_failed",
            "probe path is not UTF-8",
        )
    })?;

    let probe_res = (|| -> Result<(), PluginError> {
        send(
            "PUT",
            &["--header", &sha_hdr, "--upload-file", upload_path],
            true,
        )?;
        let got = send("GET", &[], true)?;
        if got != expected {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "r2_round_trip_failed",
                "R2 probe failed its binary round trip",
            ));
        }
        Ok(())
    })();

    if let Err(orig) = probe_res {
        if let Err(cleanup) = send("DELETE", &[], false) {
            eprintln!("R2 probe cleanup failed for {url}: {}", cleanup.message);
        }
        return Err(orig);
    }
    send("DELETE", &[], false)?;
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    let fd = io::stdin().as_raw_fd();
    loop {
        if CF_INTERRUPTED.load(Ordering::SeqCst) {
            return Err(cf_interrupted_err().message);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.to_string());
        }
        if prc == 0 {
            continue;
        }
        let mut ch = 0u8;
        let n = unsafe { libc::read(fd, (&mut ch as *mut u8).cast(), 1) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.to_string());
        }
        if n == 0 || ch == b'\n' {
            break;
        }
        bytes.push(ch);
    }
    String::from_utf8(bytes)
        .map(|s| s.trim().to_owned())
        .map_err(|e| e.to_string())
}

fn run_discover(
    env_path: &Path,
    raw: &[u8],
    config: &BTreeMap<String, String>,
    account_id: Option<&str>,
    dev_hostname: Option<&str>,
    prod_hostname: Option<&str>,
    state_bucket: Option<&str>,
) -> Result<(), String> {
    let mut changes: Vec<(String, String)> = Vec::new();
    let mut current_map = config.clone();

    let mut select = |key: &str, supplied: Option<&str>| -> Result<Option<String>, String> {
        let supplied = supplied.filter(|s| !s.is_empty());
        let current = current_map.get(key).filter(|s| !s.is_empty()).cloned();
        if let (Some(curr), Some(sup)) = (current.as_deref(), supplied)
            && curr != sup
        {
            return Err(format!(
                "{key} differs from the existing .env setting. Review that setting and retry."
            ));
        }
        if let Some(sup) = supplied
            && current.is_none()
        {
            changes.push((key.to_owned(), sup.to_owned()));
            current_map.insert(key.to_owned(), sup.to_owned());
        }
        Ok(supplied.map(str::to_owned).or(current))
    };

    let raw_accounts = cf_pages("accounts", &[])?;
    let accounts: Vec<AccountSummary> = raw_accounts
        .iter()
        .map(|row| AccountSummary {
            id: row
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            name: row
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .collect();

    let selected_acct = select("CLOUDFLARE_ACCOUNT_ID", account_id)?;
    let chosen_account = match selected_acct.as_deref() {
        Some(sel) => choose_account(&accounts, Some(sel)).map_err(|e| e.message)?,
        None if accounts.len() == 1 => accounts[0].id.clone(),
        None if accounts.is_empty() => {
            return Err("cf login returned no accessible Cloudflare accounts".to_owned());
        }
        None => {
            for (idx, a) in accounts.iter().enumerate() {
                println!("{}. {} ({})", idx + 1, a.name, a.id);
            }
            if !io::stdin().is_terminal() {
                return Err("Select a listed account with --account-id".to_owned());
            }
            let choice = prompt_line("Cloudflare account number: ")?;
            let n: usize = choice
                .parse()
                .map_err(|_| "Invalid Cloudflare account number".to_owned())?;
            if !(1..=accounts.len()).contains(&n) {
                return Err("Invalid Cloudflare account number".to_owned());
            }
            accounts[n - 1].id.clone()
        }
    };
    let account = validate_hex_id(&chosen_account)
        .map_err(|e| e.message)?
        .to_owned();
    select("CLOUDFLARE_ACCOUNT_ID", Some(&account))?;

    let raw_zones = cf_pages("zones", &["--account-id", &account, "--status", "active"])?;
    let zones: Vec<ZoneSummary> = raw_zones
        .iter()
        .filter(|z| {
            z.get("status").and_then(Value::as_str) == Some("active")
                && z.pointer("/account/id").and_then(Value::as_str) == Some(account.as_str())
        })
        .map(|z| ZoneSummary {
            id: z.get("id").and_then(Value::as_str).unwrap_or("").to_owned(),
            name: z
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            account_id: z
                .pointer("/account/id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            status: z
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .collect();

    let sites = [("DEV", dev_hostname), ("PROD", prod_hostname)];
    let is_tty = io::stdin().is_terminal();
    if is_tty
        && sites.iter().any(|(site, sup)| {
            sup.is_none()
                && config
                    .get(&format!("{site}_HOSTNAME"))
                    .is_none_or(String::is_empty)
        })
    {
        let mut names: Vec<String> = zones
            .iter()
            .map(|z| z.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        names.sort();
        println!("Active zones: {}", names.join(", "));
    }

    let mut seen_hosts = BTreeSet::new();
    for (site, supplied) in sites {
        let host_key = format!("{site}_HOSTNAME");
        let mut host = select(&host_key, supplied)?;
        if host.is_none() && is_tty {
            let input = prompt_line(&format!("{} hostname: ", site.to_ascii_lowercase()))?;
            host = select(&host_key, Some(&input))?;
        }
        let host = host.filter(|h| !h.is_empty()).ok_or_else(|| {
            format!(
                "Supply a lowercase DNS hostname with --{}-hostname",
                site.to_ascii_lowercase()
            )
        })?;
        if !validate_dns_hostname(&host) {
            return Err(format!(
                "Supply a lowercase DNS hostname with --{}-hostname",
                site.to_ascii_lowercase()
            ));
        }
        if !seen_hosts.insert(host.clone()) {
            return Err("Dev and prod hostnames must be distinct".to_owned());
        }
        let zone = select_authoritative_zone(&zones, &account, &host).map_err(|e| e.message)?;
        let zone_id = validate_hex_id(&zone.id).map_err(|e| e.message)?.to_owned();
        select(&format!("{site}_ZONE_ID"), Some(&zone_id))?;
    }

    let bucket = select("R2_STATE_BUCKET", state_bucket)?;
    if bucket.as_deref().is_none_or(str::is_empty) {
        let default = "tixology-terraform-state";
        let chosen = if is_tty {
            let input = prompt_line(&format!("State bucket [{default}]: "))?;
            if input.is_empty() {
                default.to_owned()
            } else {
                input
            }
        } else {
            default.to_owned()
        };
        let valid = validate_bucket_name(&chosen).map_err(|e| e.message)?;
        select("R2_STATE_BUCKET", Some(valid))?;
    } else {
        validate_bucket_name(bucket.as_deref().unwrap()).map_err(|e| e.message)?;
    }

    if CF_INTERRUPTED.load(Ordering::SeqCst) {
        return Err(cf_interrupted_err().message);
    }
    if !changes.is_empty() || !env_path.exists() {
        save_env_atomic(env_path, raw, &changes)?;
    }
    println!("Verified the Cloudflare account, dev and prod zones, and local state bucket name.");
    Ok(())
}

fn fetch_permission_groups(
    account: &str,
    roles: &[&str],
) -> Result<BTreeMap<String, String>, String> {
    let mut groups = BTreeMap::new();
    for role in roles {
        let val = run_cf(
            &[
                "accounts",
                "tokens",
                "permission-groups",
                "list",
                "--name",
                role,
            ],
            Some(account),
            None,
            false,
        )
        .map_err(|e| e.message)?
        .ok_or_else(|| format!("Issuer cannot select the required permission {role}"))?;
        let arr = val
            .as_array()
            .ok_or_else(|| format!("Issuer cannot select the required permission {role}"))?;
        let matches: Vec<&Value> = arr
            .iter()
            .filter(|g| {
                g.get("name").and_then(Value::as_str) == Some(*role)
                    && g.get("is_selectable").and_then(Value::as_bool) != Some(false)
            })
            .collect();
        if matches.len() != 1 {
            return Err(format!(
                "Issuer cannot select the required permission {role}"
            ));
        }
        let gid = matches[0]
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Missing permission group ID for {role}"))?;
        groups.insert((*role).to_owned(), gid.to_owned());
    }
    Ok(groups)
}

fn run_credentials(cmd: &CredentialsCommand) -> Result<(), String> {
    CF_INTERRUPTED.store(false, Ordering::SeqCst);
    CF_INTERRUPT_COUNT.store(0, Ordering::SeqCst);
    let mut old_int: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut old_term: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut old_hup: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut new_sa: libc::sigaction = unsafe { std::mem::zeroed() };
    new_sa.sa_sigaction = handle_cf_interrupt as *const () as libc::sighandler_t;
    unsafe {
        libc::sigemptyset(&mut new_sa.sa_mask);
        libc::sigaction(libc::SIGINT, &new_sa, &mut old_int);
        libc::sigaction(libc::SIGTERM, &new_sa, &mut old_term);
        libc::sigaction(libc::SIGHUP, &new_sa, &mut old_hup);
    }
    let result = run_credentials_inner(cmd);
    unsafe {
        libc::sigaction(libc::SIGINT, &old_int, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &old_term, std::ptr::null_mut());
        libc::sigaction(libc::SIGHUP, &old_hup, std::ptr::null_mut());
    }
    result
}

fn run_credentials_inner(cmd: &CredentialsCommand) -> Result<(), String> {
    let root = match cmd {
        CredentialsCommand::Discover { root, .. }
        | CredentialsCommand::Terraform { root }
        | CredentialsCommand::R2 { root } => resolve_root(root.as_deref())?,
    };
    let _lock = lock_file_exclusive_nb(&root.join(".env.lock"), 0o600)?;

    let env_path = root.join(".env");
    let meta = fs::symlink_metadata(&env_path);
    if let Ok(m) = &meta
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        return Err("Use a regular .env file".to_owned());
    }
    let check_ignore = Command::new("git")
        .args(["check-ignore", "-q", ".env"])
        .current_dir(&root)
        .env_clear()
        .envs(current_scrubbed_env())
        .status()
        .map_err(|e| format!("git check-ignore failed: {e}"))?;
    if !check_ignore.success() {
        return Err(".env must be git-ignored before onboarding credentials".to_owned());
    }

    let raw = if env_path.exists() {
        fs::read(&env_path).map_err(|e| format!("cannot read .env: {e}"))?
    } else {
        fs::read(root.join(".env.example")).map_err(|e| format!("cannot read .env.example: {e}"))?
    };
    let raw_str = std::str::from_utf8(&raw).map_err(|_| ".env must be valid UTF-8".to_owned())?;
    let config = parse_env_settings(raw_str).map_err(|e| e.message)?;

    match cmd {
        CredentialsCommand::Discover {
            account_id,
            dev_hostname,
            prod_hostname,
            state_bucket,
            ..
        } => run_discover(
            &env_path,
            &raw,
            &config,
            account_id.as_deref(),
            dev_hostname.as_deref(),
            prod_hostname.as_deref(),
            state_bucket.as_deref(),
        ),
        CredentialsCommand::Terraform { .. } => {
            let account = validate_hex_id(
                config
                    .get("CLOUDFLARE_ACCOUNT_ID")
                    .map(String::as_str)
                    .unwrap_or(""),
            )
            .map_err(|e| e.message)?
            .to_owned();
            if config
                .get(CLOUDFLARE_API_TOKEN_ENV)
                .is_some_and(|v| !v.is_empty())
            {
                println!("A local provisioning token is already configured.");
                return Ok(());
            }
            let groups = fetch_permission_groups(
                &account,
                &["Workers Scripts Write", "Workers Routes Write"],
            )?;
            let zones: Vec<String> = config
                .iter()
                .filter(|(k, v)| k.ends_with("_ZONE_ID") && !v.is_empty())
                .map(|(_, v)| v.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let grants = build_token_policies(
                CredentialPurpose::Terraform,
                &account,
                &groups,
                &zones,
                None,
            )
            .map_err(|e| e.message)?;
            let mut api = CfTokenApi::default();
            issue_token_with_rollback(
                &mut api,
                &account,
                "Tixology local Terraform",
                &grants,
                |token| {
                    if CF_INTERRUPTED.load(Ordering::SeqCst) {
                        return Err(cf_interrupted_err());
                    }
                    verify_identity(&account, token)?;
                    if CF_INTERRUPTED.load(Ordering::SeqCst) {
                        return Err(cf_interrupted_err());
                    }
                    save_env_atomic(
                        &env_path,
                        &raw,
                        &[(CLOUDFLARE_API_TOKEN_ENV.to_owned(), token.value.clone())],
                    )
                    .map_err(|msg| {
                        PluginError::new(PluginErrorKind::Lifecycle, "save_env_failed", msg)
                    })
                },
            )
            .map_err(|e| {
                if e.code == "token_revocation_unconfirmed" {
                    eprintln!("Could not confirm revocation. {}", e.message);
                }
                e.message
            })
        }
        CredentialsCommand::R2 { .. } => {
            let account = validate_hex_id(
                config
                    .get("CLOUDFLARE_ACCOUNT_ID")
                    .map(String::as_str)
                    .unwrap_or(""),
            )
            .map_err(|e| e.message)?
            .to_owned();
            let has_id = config
                .get("R2_ACCESS_KEY_ID")
                .is_some_and(|v| !v.is_empty());
            let has_secret = config
                .get("R2_SECRET_ACCESS_KEY")
                .is_some_and(|v| !v.is_empty());
            if has_id || has_secret {
                if !has_id || !has_secret {
                    return Err("Incomplete local R2 credentials".to_owned());
                }
                println!("Local R2 credentials are already configured.");
                return Ok(());
            }
            let groups =
                fetch_permission_groups(&account, &["Workers R2 Storage Bucket Item Write"])?;
            let bucket = validate_bucket_name(
                config
                    .get("R2_STATE_BUCKET")
                    .map(String::as_str)
                    .unwrap_or(""),
            )
            .map_err(|e| e.message)?
            .to_owned();
            let mut api = CfTokenApi::default();
            ensure_private_r2_bucket(&mut api, &account, &bucket).map_err(|e| e.message)?;
            let grants =
                build_token_policies(CredentialPurpose::R2, &account, &groups, &[], Some(&bucket))
                    .map_err(|e| e.message)?;
            issue_token_with_rollback(
                &mut api,
                &account,
                &format!("Tixology state {bucket}"),
                &grants,
                |token| {
                    if CF_INTERRUPTED.load(Ordering::SeqCst) {
                        return Err(cf_interrupted_err());
                    }
                    let keys = derive_r2_credentials(token)?;
                    verify_r2(&account, &bucket, &keys)?;
                    if CF_INTERRUPTED.load(Ordering::SeqCst) {
                        return Err(cf_interrupted_err());
                    }
                    save_env_atomic(
                        &env_path,
                        &raw,
                        &[
                            ("R2_ACCESS_KEY_ID".to_owned(), keys.access_key_id),
                            ("R2_SECRET_ACCESS_KEY".to_owned(), keys.secret_access_key),
                        ],
                    )
                    .map_err(|msg| {
                        PluginError::new(PluginErrorKind::Lifecycle, "save_env_failed", msg)
                    })
                },
            )
            .map_err(|e| {
                if e.code == "token_revocation_unconfirmed" {
                    eprintln!("Could not confirm revocation. {}", e.message);
                }
                e.message
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Write-budget monitoring (`tix cloudflare write-budget`)
// ---------------------------------------------------------------------------

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn format_utc_iso(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let sod = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let h = sod / 3600;
    let min = (sod % 3600) / 60;
    let s = sod % 60;
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

fn parse_utc_ymd(s: &str) -> Result<i64, &'static str> {
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err("ValueError");
    }
    let y: i64 = s[0..4].parse().map_err(|_| "ValueError")?;
    let m: u32 = s[5..7].parse().map_err(|_| "ValueError")?;
    let d: u32 = s[8..10].parse().map_err(|_| "ValueError")?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err("ValueError");
    }
    let days = days_from_civil(y, m, d);
    if civil_from_days(days) != (y, m, d) {
        return Err("ValueError");
    }
    Ok(days * 86_400)
}

fn parse_utc_iso_unix(s: &str) -> Result<i64, PluginError> {
    let err = || {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_timestamp",
            "invalid ISO-8601 timestamp",
        )
    };
    let core = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix("+00:00"))
        .ok_or_else(err)?;
    let (date, time) = core.split_once('T').ok_or_else(err)?;
    let base = parse_utc_ymd(date).map_err(|_| err())?;
    let tb = time.as_bytes();
    if tb.len() < 8
        || tb[2] != b':'
        || tb[5] != b':'
        || !tb[0..2].iter().all(u8::is_ascii_digit)
        || !tb[3..5].iter().all(u8::is_ascii_digit)
        || !tb[6..8].iter().all(u8::is_ascii_digit)
    {
        return Err(err());
    }
    let h: i64 = time[0..2].parse().map_err(|_| err())?;
    let m: i64 = time[3..5].parse().map_err(|_| err())?;
    let sec: i64 = time[6..8].parse().map_err(|_| err())?;
    if h > 23 || m > 59 || sec > 59 {
        return Err(err());
    }
    Ok(base + h * 3600 + m * 60 + sec)
}

fn run_write_budget(args: &WriteBudgetArgs) -> Result<(), &'static str> {
    let now = args.now.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let asof = now.div_euclid(300) * 300 - 300;
    let start = parse_utc_ymd(&args.start)?;
    let end = parse_utc_ymd(&args.end)?;
    if !(start < asof && asof < end && end - start <= 32 * 86_400) {
        return Err("ValueError");
    }
    validate_hex_id(&args.namespace).map_err(|_| "ValueError")?;
    validate_graphql_url(&args.graphql_url)?;

    let state_dir = &args.state;
    if !state_dir.exists() {
        create_private_dir_all(state_dir).map_err(|_| "OSError")?;
    }
    let smeta = fs::symlink_metadata(state_dir).map_err(|_| "OSError")?;
    let euid = unsafe { libc::geteuid() };
    if smeta.file_type().is_symlink() || smeta.uid() != euid || smeta.mode() & 0o077 != 0 {
        return Err("ValueError");
    }

    let account_id = env::var("CLOUDFLARE_ACCOUNT_ID").map_err(|_| "KeyError")?;
    let token = env::var("CLOUDFLARE_API_TOKEN").map_err(|_| "KeyError")?;
    let key = python_state_key(
        &account_id,
        &args.environment,
        &args.namespace,
        &args.project,
    );
    let state_path = state_dir.join(&key);
    let lock_path = state_dir.join(format!("{key}.lock"));
    let _lock = lock_file_exclusive_nb(&lock_path, 0o600).map_err(|_| "OSError")?;

    let start_iso = format_utc_iso(start);
    let asof_iso = format_utc_iso(asof);
    let recent_iso = format_utc_iso(asof - 3600);
    let gql = build_graphql_query(
        &start_iso,
        &asof_iso,
        &recent_iso,
        &args.namespace,
        &args.project,
    )
    .map_err(|_| "ValueError")?;
    let body = serde_json::to_vec(&json!({
        "query": gql,
        "variables": { "account": account_id },
    }))
    .map_err(|_| "ValueError")?;

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(25)))
        .max_redirects(0)
        .build()
        .into();
    let started = Instant::now();
    let mut response = agent
        .post(&args.graphql_url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("User-Agent", "tixology-write-budget")
        .send(&body[..])
        .map_err(|_| "OSError")?;
    let payload = response
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_vec()
        .map_err(|_| "OSError")?;
    let collection_ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let today_ymd = format_utc_iso(asof - 1)[..10].to_owned();
    let parsed = parse_graphql_response(
        &payload,
        start,
        end,
        asof,
        &args.environment,
        &args.namespace,
        &args.project,
        &today_ymd,
        &args.publish_times,
        parse_utc_iso_unix,
    )
    .map_err(|_| "ValueError")?;

    let thresholds = if args.thresholds.is_empty() {
        vec![70, 90, 100]
    } else {
        args.thresholds.clone()
    };
    let report = evaluate_write_budget(parsed.usage, now, args.allowance, &thresholds, args.hourly)
        .map_err(|_| "ValueError")?;

    let mut state_warning: Option<&str> = None;
    let previous_raw: Option<Value> = if state_path.exists() {
        let bytes = fs::read(&state_path).map_err(|_| "OSError")?;
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => Some(v),
            Err(_) => {
                state_warning = Some("unreadable suppression state, alerts rearmed");
                None
            }
        }
    } else {
        None
    };
    let previous_state = previous_raw.as_ref().and_then(|v| {
        let bytes = serde_json::to_vec(v).ok()?;
        match parse_suppression_state_compat(&bytes) {
            Ok(st) => Some(st),
            Err(_) => {
                state_warning = Some("unreadable suppression state, alerts rearmed");
                None
            }
        }
    });

    let (new_alerts, next_state) = select_new_alerts(&report, previous_state.as_ref());
    let next_value =
        serialize_python_suppression_state(&report.usage, report.allowance, &next_state);

    let mut out = BTreeMap::new();
    out.insert("account", json!(report.usage.account));
    out.insert("alerts", json!(report.alerts));
    out.insert("allowance", json!(report.allowance));
    out.insert("asof", json!(report.usage.asof));
    out.insert("billing", json!(BILLING_UNAVAILABLE_MSG));
    out.insert("collection_ms", json!(collection_ms));
    out.insert("end", json!(report.usage.end));
    out.insert("environment", json!(report.usage.environment));
    out.insert("estimated_overage_usd", json!(report.estimated_overage_usd));
    out.insert("last_bucket", json!(parsed.last_bucket));
    out.insert("name", json!(report.usage.name));
    out.insert("namespace", json!(report.usage.namespace));
    out.insert("near_publication", json!(report.usage.near_publication));
    out.insert("new_alerts", json!(new_alerts));
    out.insert("project", json!(report.usage.project));
    out.insert("project_today", json!(report.usage.project_today));
    out.insert("projected_overage_usd", json!(report.projected_overage_usd));
    if report.alerts != vec!["stale".to_owned()] {
        out.insert("projected_rows", json!(report.projected_rows));
    }
    out.insert("rate", json!(report.usage.rate));
    out.insert("response_bytes", json!(payload.len()));
    out.insert("start", json!(report.usage.start));
    out.insert("today", json!(report.usage.today));
    if let Some(warn) = state_warning {
        out.insert("state_warning", json!(warn));
    }

    let line = serde_json::to_string(&out).map_err(|_| "ValueError")?;
    println!("{line}");
    let _ = io::stdout().flush();

    if previous_raw.as_ref() != Some(&next_value) {
        let mut staged = tempfile::NamedTempFile::new_in(state_dir).map_err(|_| "OSError")?;
        let encoded = serde_json::to_vec(&next_value).map_err(|_| "ValueError")?;
        staged.write_all(&encoded).map_err(|_| "OSError")?;
        staged.as_file().sync_all().map_err(|_| "OSError")?;
        staged.persist(&state_path).map_err(|_| "OSError")?;
    }
    Ok(())
}
