use std::{
    env,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use clap::Args;
use serde_json::{Value, json};
use ureq::http::Method;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    CliError, Credentials, Request, canonical_origin, failure, input_error, keystore, send,
};

pub(crate) mod config;
use config::{Config, checkout, lock};

type Result<T> = std::result::Result<T, CliError>;

pub(crate) const AUTHORITY: &str = "/v1/deployment";

#[derive(Args, Clone)]
pub(crate) struct SetupArgs {
    /// Site name. Defaults to dev
    site: Option<String>,
    /// Canonical HTTPS URL for the site's Cloudflare custom domain
    #[arg(long)]
    url: Option<String>,
    /// Cloudflare account ID
    #[arg(long)]
    account_id: Option<String>,
    /// Cloudflare DNS zone ID
    #[arg(long)]
    zone_id: Option<String>,
    /// Worker name (defaults to tixology-SITE)
    #[arg(long)]
    worker_name: Option<String>,
    /// Existing macOS keychain file for the cold key
    #[arg(long)]
    cold_keychain: Option<PathBuf>,
}

pub(crate) struct Site(String);

impl Site {
    pub(crate) fn parse(name: &str) -> Result<Self> {
        if name.is_empty()
            || name.len() > 26
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || !name.as_bytes()[0].is_ascii_lowercase()
            || name.ends_with('-')
        {
            return Err(input_error(
                "use a site name of 1 to 26 lowercase letters, digits, or hyphens, starting with a letter and ending with a letter or digit",
            ));
        }
        Ok(Self(name.to_owned()))
    }

    fn setting(&self, suffix: &str) -> String {
        format!("{}_{suffix}", self.0.to_ascii_uppercase().replace('-', "_"))
    }

    fn profile(&self, role: &str) -> String {
        format!("{}-{role}", self.0)
    }
}

pub(crate) struct SiteConfig {
    site: Site,
    config: Config,
    path: PathBuf,
    pub(crate) origin: String,
}

impl SiteConfig {
    pub(crate) fn load(name: &str) -> Result<Self> {
        let site = Site::parse(name)?;
        let path = checkout()?.join(".env");
        let config = Config::open(&path)?;
        let host = config.get(&site.setting("HOSTNAME")).ok_or_else(|| {
            input_error(format!(
                "site {name} is unconfigured. Run tixology setup {name}"
            ))
        })?;
        let origin = format!("https://{}", setup_hostname(&format!("https://{host}"))?);
        Ok(Self {
            site,
            config,
            path,
            origin,
        })
    }

    pub(crate) fn validate_working_binding(&self) -> Result<()> {
        if let Some(root) = self.config.get(&self.site.setting("COLD_ROOT")) {
            check_epoch_binding(&self.config, &self.site, root)?;
        }
        Ok(())
    }

    pub(crate) fn credentials(&self, cold: bool) -> Result<Credentials> {
        let profile = self.profile(cold);
        if !cold {
            self.validate_working_binding()?;
        }
        let keychain = cold.then(|| self.cold_keychain()).flatten();
        let credentials = if crate::session::active() {
            Credentials::from_env(Some(&profile))?
        } else {
            Credentials::Nostr(keystore::load_in(&profile, keychain)?)
        };
        let expected = self.config.get(&self.site.setting(if cold {
            "COLD_ROOT"
        } else {
            "EPOCH_PUBLIC_KEY"
        }));
        if expected != Some(credentials.public_key().map_err(input_error)?.as_str()) {
            return Err(input_error(format!(
                "signing profile {profile} does not match this site's pinned public key"
            )));
        }
        Ok(credentials)
    }

    pub(crate) fn profile(&self, cold: bool) -> String {
        if cold {
            return self
                .config
                .get(&self.site.setting("COLD_PROFILE"))
                .map(str::to_owned)
                .unwrap_or_else(|| self.site.profile("cold"));
        }
        self.config
            .get(&self.site.setting("EPOCH_PROFILE"))
            .map(str::to_owned)
            .unwrap_or_else(|| self.site.profile("epoch"))
    }

    pub(crate) fn cold_root(&self) -> Result<&str> {
        self.config
            .get(&self.site.setting("COLD_ROOT"))
            .ok_or_else(|| input_error("the site is missing its pinned cold root"))
    }

    pub(crate) fn cold_keychain(&self) -> Option<&Path> {
        self.config
            .get(&self.site.setting("COLD_KEYCHAIN"))
            .map(Path::new)
    }

    pub(crate) fn rotate(&self, id: &str, profile: &str, expires_at: Option<i64>) -> Result<()> {
        if profile.ends_with("-cold") || profile == self.profile(true) {
            return Err(input_error(
                "choose a working profile that is separate from cold signing profiles",
            ));
        }
        let _lock = lock(&self.path)?;
        let updated = Self::load(&self.site.0)?;
        distinct_setting(
            &updated.config,
            &updated.site,
            "EPOCH_PROFILE",
            &["COLD_PROFILE", "EPOCH_PROFILE"],
            profile,
        )?;
        let credentials = updated.credentials(true)?;
        let cold_root = credentials.public_key().map_err(input_error)?;
        let status = read_status(&updated.origin)?;
        check_status(&status, &cold_root)?;
        let recipient = get_profile(
            profile,
            None,
            updated
                .config
                .get(&updated.site.setting("EPOCH_PUBLIC_KEY"))
                .filter(|_| updated.profile(false) == profile),
        )?;
        check_recovery_recipient(&updated.config, &updated.site, &cold_root, &recipient)?;
        distinct_setting(
            &updated.config,
            &updated.site,
            "EPOCH_PUBLIC_KEY",
            &["COLD_ROOT", "EPOCH_PUBLIC_KEY"],
            &recipient,
        )?;
        if recipient == cold_root {
            return Err(input_error(
                "choose a working key distinct from this site's cold key",
            ));
        }

        if !is_current_epoch(&status, id, &recipient, expires_at)
            && let Err(error) =
                send_epoch(&updated.origin, &credentials, id, &recipient, expires_at)
        {
            // A failed response can follow a committed write. Verify the exact live epoch.
            let Ok(status) = read_status(&updated.origin) else {
                return Err(error);
            };
            check_status(&status, &cold_root)?;
            if !is_current_epoch(&status, id, &recipient, expires_at) {
                return Err(error);
            }
        }
        let mut config = updated.config;
        config.set(&updated.site.setting("EPOCH_PROFILE"), profile)?;
        config.set(&updated.site.setting("EPOCH_PUBLIC_KEY"), &recipient)?;
        config.set(&updated.site.setting("AUTHORIZING_ROOT"), &cold_root)?;
        config.save(&updated.path)?;
        println!(
            "Site {} now uses working profile {profile}.",
            updated.site.0
        );
        Ok(())
    }
}

fn is_current_epoch(status: &Value, id: &str, recipient: &str, expires_at: Option<i64>) -> bool {
    status["epoch"]["id"].as_str() == Some(id)
        && status["epoch"]["recipient"].as_str() == Some(recipient)
        && status["epoch"].get("expires_at") == Some(&json!(expires_at))
}

fn prompt(label: &str) -> Result<String> {
    eprint!("{label}: ");
    io::stderr().flush().map_err(failure)?;
    let mut value = String::new();
    if io::stdin().read_line(&mut value).map_err(failure)? == 0 || value.trim().is_empty() {
        return Err(input_error(format!("{label} is required")));
    }
    Ok(value.trim().to_owned())
}

fn token() -> Result<Zeroizing<String>> {
    if let Ok(value) = env::var("CLOUDFLARE_API_TOKEN")
        && !value.is_empty()
    {
        return Ok(Zeroizing::new(value));
    }
    if !io::stdin().is_terminal() {
        return Err(input_error(
            "set CLOUDFLARE_API_TOKEN or run setup in a terminal",
        ));
    }
    eprint!("Cloudflare API token (hidden): ");
    io::stderr().flush().map_err(failure)?;
    let output = Command::new("sh")
        .args([
            "-c",
            r#"saved=$(stty -g) || exit 1
trap 'stty "$saved" >&2' EXIT
trap 'exit 1' HUP INT TERM
stty -echo || exit 1
IFS= read -r token || exit 1
printf '%s' "$token""#,
        ])
        .stdin(Stdio::inherit())
        .output()
        .map_err(failure)?;
    eprintln!();
    if !output.status.success() {
        return Err(input_error(
            "could not read the Cloudflare API token with echo disabled",
        ));
    }
    String::from_utf8(output.stdout)
        .map(Zeroizing::new)
        .map_err(|_| input_error("expected a UTF-8 Cloudflare API token"))
}

fn fill(
    config: &mut Config,
    name: &str,
    supplied: Option<String>,
    fallback: impl FnOnce() -> Result<String>,
    validate: impl FnOnce(&str) -> Result<()>,
) -> Result<String> {
    if let Some(existing) = config.get(name) {
        if supplied.as_deref().is_some_and(|value| value != existing) {
            return Err(input_error(format!(
                "{name} is already configured. Review .env before reconfiguring this site"
            )));
        }
        validate(existing)?;
        return Ok(existing.to_owned());
    }
    let value = match supplied {
        Some(value) => value,
        None => fallback()?,
    };
    validate(&value)?;
    config.set(name, &value)?;
    Ok(value)
}

fn cloudflare_id(value: &str) -> Result<()> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(input_error(
            "use a 32-character lowercase hex Cloudflare ID",
        ));
    }
    Ok(())
}

fn setup_hostname(origin: &str) -> Result<String> {
    let (origin, url) = canonical_origin(origin).map_err(input_error)?;
    let hostname = url.host_str().unwrap_or_default();
    if url.scheme() != "https"
        || url.port().is_some()
        || hostname.len() > 253
        || !hostname.contains('.')
        || !hostname.split('.').all(dns_label)
        || !hostname
            .rsplit('.')
            .next()
            .is_some_and(|part| part.starts_with(|c: char| c.is_ascii_lowercase()))
        || url.domain().is_none()
    {
        return Err(input_error(
            "use a canonical HTTPS URL with a public DNS hostname and no port or path",
        ));
    }
    Ok(origin.trim_start_matches("https://").to_owned())
}

fn dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn resolve_cold_root<'a>(
    configured: Option<&'a str>,
    deployed: Option<&'a str>,
) -> Result<Option<&'a str>> {
    match (configured, deployed) {
        (Some(configured), Some(deployed)) if configured != deployed => Err(input_error(
            "the live site's cold root differs from .env. Use the existing signing key or explicitly deploy cold-root replacement",
        )),
        (configured, deployed) => Ok(configured.or(deployed)),
    }
}

fn distinct_setting(
    config: &Config,
    site: &Site,
    field: &str,
    related_fields: &[&str],
    value: &str,
) -> Result<()> {
    if related_fields
        .iter()
        .any(|suffix| config.used_elsewhere(&site.setting(field), &format!("_{suffix}"), value))
    {
        return Err(input_error(format!(
            "choose a distinct signing identity for {}",
            site.setting(field)
        )));
    }
    Ok(())
}

fn ensure_profile(
    pinned: Option<&str>,
    load: impl FnOnce() -> Result<Option<String>>,
    create: impl FnOnce() -> Result<String>,
) -> Result<String> {
    match (load()?, pinned) {
        (Some(key), None) => Ok(key),
        (Some(key), Some(expected)) if key == expected => Ok(key),
        (_, Some(_)) => Err(input_error(
            "stored signing profile is missing or does not match the site's pinned public key",
        )),
        (None, None) => create(),
    }
}

pub(crate) fn get_profile(
    profile: &str,
    keychain: Option<&Path>,
    pinned: Option<&str>,
) -> Result<String> {
    ensure_profile(
        pinned,
        || {
            keystore::find(profile, keychain)?
                .map(|secret| tixology_identity::public_key(&secret).map_err(input_error))
                .transpose()
        },
        || keystore::generate_in(profile, keychain),
    )
}

pub(crate) fn run(args: SetupArgs, site: Option<String>) -> Result<()> {
    let site = Site::parse(&args.site.clone().or(site).unwrap_or_else(|| "dev".into()))?;
    run_at(args, site, checkout()?)
}

pub(crate) fn run_from(args: SetupArgs, site: Option<String>, repo: Option<&Path>) -> Result<()> {
    let site = Site::parse(&args.site.clone().or(site).unwrap_or_else(|| "dev".into()))?;
    let root = match repo {
        Some(repo) => {
            let path = repo.canonicalize().map_err(|error| {
                input_error(format!("invalid --repo path {}: {error}", repo.display()))
            })?;
            config::checkout_from(path)
                .map_err(|_| input_error(format!("no Tixology checkout at {}", repo.display())))?
        }
        None => checkout().map_err(|(code, error)| {
            (
                code,
                format!("{error}, or pass tix init deploy --repo PATH").into(),
            )
        })?,
    };
    run_at(args, site, root)
}

fn run_at(args: SetupArgs, site: Site, root: PathBuf) -> Result<()> {
    let path = root.join(".env");
    let _lock = lock(&path)?;
    let mut config = Config::open(&path)?;

    let hostname = fill(
        &mut config,
        &site.setting("HOSTNAME"),
        args.url.as_deref().map(setup_hostname).transpose()?,
        || setup_hostname(&prompt("Site HTTPS URL")?),
        |host| setup_hostname(&format!("https://{host}")).map(|_| ()),
    )?;
    fill(
        &mut config,
        "CLOUDFLARE_ACCOUNT_ID",
        args.account_id,
        || prompt("Cloudflare account ID"),
        cloudflare_id,
    )?;
    fill(
        &mut config,
        &site.setting("ZONE_ID"),
        args.zone_id,
        || prompt("Cloudflare DNS zone ID"),
        cloudflare_id,
    )?;
    let worker = fill(
        &mut config,
        &site.setting("WORKER_NAME"),
        args.worker_name,
        || Ok(format!("tixology-{}", site.0)),
        |worker| {
            if !dns_label(worker) {
                return Err(input_error(
                    "use a Worker name containing up to 63 lowercase letters, digits, or internal hyphens",
                ));
            }
            Ok(())
        },
    )?;
    for (suffix, selected) in [
        ("HOSTNAME", hostname.as_str()),
        ("WORKER_NAME", worker.as_str()),
    ] {
        if config.used_elsewhere(&site.setting(suffix), &format!("_{suffix}"), selected) {
            return Err(input_error(format!(
                "each site requires a distinct {suffix}"
            )));
        }
    }
    if config.get("STATE_DIR").is_none() {
        config.set("STATE_DIR", "$HOME/.local/state/tixology/cloudflare")?;
    }
    if config.get("CLOUDFLARE_API_TOKEN").is_none() {
        let token = token()?;
        if token.is_empty()
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(input_error("invalid Cloudflare API token"));
        }
        config.set("CLOUDFLARE_API_TOKEN", &token)?;
    }

    let keychain_setting = site.setting("COLD_KEYCHAIN");
    if let Some(keychain) = args.cold_keychain {
        let keychain = keychain.canonicalize().map_err(failure)?;
        let keychain = keychain
            .to_str()
            .ok_or_else(|| input_error("use a UTF-8 keychain path"))?;
        if (config.get(&site.setting("COLD_ROOT")).is_some()
            || config.get(&site.setting("COLD_PROFILE")).is_some())
            && config.get(&keychain_setting) != Some(keychain)
        {
            return Err(input_error(
                "the site's cold keychain selection is already pinned",
            ));
        }
        fill(
            &mut config,
            &keychain_setting,
            Some(keychain.to_owned()),
            || unreachable!(),
            |_| Ok(()),
        )?;
    }
    let keychain = config.get(&keychain_setting).map(PathBuf::from);
    eprintln!(
        "We recommend password-protecting the keychain or Secret Service collection that holds the cold root. Setup uses its existing protection settings."
    );
    if keychain.is_none() && cfg!(target_os = "macos") {
        eprintln!(
            "The cold root uses your default keychain. To select a separate keychain, pass --cold-keychain on first setup."
        );
    }
    let cold_setting = site.setting("COLD_ROOT");
    let cold_profile_setting = site.setting("COLD_PROFILE");
    let epoch_setting = site.setting("EPOCH_PUBLIC_KEY");
    let epoch_profile_setting = site.setting("EPOCH_PROFILE");
    let cold_name = config
        .get(&cold_profile_setting)
        .map(str::to_owned)
        .unwrap_or_else(|| site.profile("cold"));
    let epoch_name = config
        .get(&epoch_profile_setting)
        .map(str::to_owned)
        .unwrap_or_else(|| site.profile("epoch"));
    keystore::profile_name(&cold_name)?;
    keystore::profile_name(&epoch_name)?;
    if cold_name == epoch_name {
        return Err(input_error("cold and working profiles must differ"));
    }
    for (field, name) in [
        ("COLD_PROFILE", cold_name.as_str()),
        ("EPOCH_PROFILE", epoch_name.as_str()),
    ] {
        distinct_setting(
            &config,
            &site,
            field,
            &["COLD_PROFILE", "EPOCH_PROFILE"],
            name,
        )?;
    }
    if keychain.is_some() && !cfg!(target_os = "macos") {
        return Err(input_error("--cold-keychain requires macOS"));
    }
    let origin = format!("https://{hostname}");
    let live = read_status(&origin).ok().filter(|response| {
        response["cold_root"]
            .as_str()
            .is_some_and(|key| crate::nostr_public_key(key).is_ok())
    });
    let expected_cold = resolve_cold_root(
        config.get(&cold_setting),
        live.as_ref()
            .and_then(|status| status["cold_root"].as_str()),
    )?
    .map(str::to_owned);
    let existing_cold = if let Some(expected) = expected_cold.as_deref() {
        Some(get_profile(&cold_name, keychain.as_deref(), Some(expected)).map_err(|error|
            (error.0, format!("cold profile {cold_name}: {}. Restore the original signing profile and keychain before rerunning setup", error.1).into())
        )?)
    } else {
        None
    };
    if config.get(&cold_profile_setting).is_none() {
        config.set(&cold_profile_setting, &cold_name)?;
    }
    if config.get(&epoch_profile_setting).is_none() {
        config.set(&epoch_profile_setting, &epoch_name)?;
    }
    // Persist the selected stores before creating either key so a partial setup
    // always resumes with the same profiles, including a separate cold keychain.
    config.save(&path)?;
    let cold = match existing_cold {
        Some(cold) => cold,
        None => get_profile(&cold_name, keychain.as_deref(), None)?,
    };
    check_epoch_binding(&config, &site, &cold)?;
    distinct_setting(
        &config,
        &site,
        "COLD_ROOT",
        &["COLD_ROOT", "EPOCH_PUBLIC_KEY"],
        &cold,
    )?;
    if config.get(&cold_setting).is_none() {
        config.set(&cold_setting, &cold)?;
        config.save(&path)?;
    }
    let live_epoch = live
        .as_ref()
        .and_then(|status| status["epoch"]["recipient"].as_str());
    let expected_epoch = config.get(&epoch_setting).or(live_epoch);
    if expected_epoch.is_none()
        && live
            .as_ref()
            .is_some_and(|status| status["epoch_initialized"] == true)
    {
        return Err(input_error(
            "this deployment already issued an epoch. Select a fresh working key with authority epoch --working-profile",
        ));
    }
    let epoch = get_profile(&epoch_name, None, expected_epoch).map_err(|error| {
        if live_epoch.is_some() && config.get(&epoch_setting).is_none() {
            return (error.0, format!("{}; restore the working profile or authorize a fresh key with authority epoch --working-profile", error.1).into());
        }
        error
    })?;
    if cold == epoch {
        return Err(input_error("cold and working signing keys must differ"));
    }
    distinct_setting(
        &config,
        &site,
        "EPOCH_PUBLIC_KEY",
        &["COLD_ROOT", "EPOCH_PUBLIC_KEY"],
        &epoch,
    )?;
    if config.get(&epoch_setting).is_none() {
        config.set(&epoch_setting, &epoch)?;
    }
    let authorization_setting = site.setting("AUTHORIZING_ROOT");
    let working_was_authorized = config.get(&authorization_setting) == Some(cold.as_str());
    config.save(&path)?;

    let status = deploy_then_authorize(
        &cold,
        || deploy(&root, &site),
        || wait_for_deployment(&origin, &cold),
        || {
            let credentials =
                Credentials::Nostr(keystore::load_in(&cold_name, keychain.as_deref())?);
            if credentials.public_key().map_err(input_error)? != cold {
                return Err(input_error("cold signing profile changed after deployment"));
            }
            match send_epoch(&origin, &credentials, "initial", &epoch, None) {
                Ok(()) => Ok(()),
                Err(error) => {
                    if let Ok(status) = read_status(&origin)
                        && check_status(&status, &cold).is_ok()
                        && is_current_epoch(&status, "initial", &epoch, None)
                    {
                        return Ok(());
                    }
                    Err(error)
                }
            }
        },
    )?;
    if check_working_epoch(&status, &epoch, working_was_authorized)? {
        if !working_was_authorized {
            config.set(&authorization_setting, &cold)?;
            config.save(&path)?;
        }
    } else {
        eprintln!(
            "The configured working key is not the latest live epoch. Run tixology --site {} authority status to inspect it.",
            site.0
        );
    }
    println!("Site {} is live at {origin}.", site.0);
    Ok(())
}

fn check_working_epoch(
    status: &Value,
    expected: &str,
    previously_authorized: bool,
) -> Result<bool> {
    // Called after a successful initial issuance or when issuance was skipped.
    let confirmed = status["epoch_initialized"] == false
        || status["epoch"]["recipient"].as_str() == Some(expected);
    if !confirmed && !previously_authorized {
        return Err(input_error(
            "the live deployment has no current epoch matching this working key. Restore its working profile or authorize a fresh key with authority epoch --working-profile",
        ));
    }
    Ok(confirmed)
}

fn deploy(root: &Path, site: &Site) -> Result<()> {
    let result = Command::new(root.join("deploy/cloudflare/deploy.sh"))
        .arg(&site.0)
        .arg("setup")
        .env_remove("TIXOLOGY_SECRET_KEY")
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
        .status()
        .map_err(failure)?;
    if result.success() {
        Ok(())
    } else {
        Err(failure(
            "Cloudflare deployment did not complete. Rerun setup to resume using the saved settings and keys",
        ))
    }
}

fn wait_for_deployment(origin: &str, cold: &str) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match authority_status(origin, true)? {
            status if status["cold_root"].as_str() == Some(cold) => return Ok(status),
            _ if Instant::now() < deadline => thread::sleep(Duration::from_secs(2)),
            _ => {
                return Err(failure(
                    "deployed site has not reported its pinned cold root over HTTPS. Rerun setup after the Worker and certificate are ready",
                ));
            }
        }
    }
}

fn deploy_then_authorize(
    cold: &str,
    deploy: impl FnOnce() -> Result<()>,
    readiness: impl FnOnce() -> Result<Value>,
    issue: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    deploy()?;
    let status = readiness()?;
    authorize_initial(&status, cold, issue)?;
    Ok(status)
}

pub(crate) fn verify_live_cold(origin: &str, credentials: &Credentials) -> Result<()> {
    check_status(
        &read_status(origin)?,
        &credentials.public_key().map_err(input_error)?,
    )
}

fn check_epoch_binding(config: &Config, site: &Site, cold: &str) -> Result<()> {
    if config
        .get(&site.setting("AUTHORIZING_ROOT"))
        .is_some_and(|previous| previous != cold)
    {
        return Err(input_error(
            "the site's cold root changed. Deploy it explicitly and authorize a fresh working epoch before running setup again",
        ));
    }
    Ok(())
}

fn check_recovery_recipient(
    config: &Config,
    site: &Site,
    cold: &str,
    recipient: &str,
) -> Result<()> {
    if check_epoch_binding(config, site, cold).is_err()
        && config.get(&site.setting("EPOCH_PUBLIC_KEY")) == Some(recipient)
    {
        return Err(input_error(
            "cold-root replacement requires a fresh working key",
        ));
    }
    Ok(())
}

fn check_status(status: &Value, cold: &str) -> Result<()> {
    if status["cold_root"].as_str() != Some(cold) {
        return Err(failure("site did not report its pinned cold root"));
    }
    if status["cold_revoked"] == true {
        return Err(failure("the site's cold root has been revoked"));
    }
    Ok(())
}

fn authorize_initial(status: &Value, cold: &str, issue: impl FnOnce() -> Result<()>) -> Result<()> {
    check_status(status, cold)?;
    match status["epoch_initialized"].as_bool() {
        Some(true) => Ok(()),
        Some(false) if status.get("epoch").is_some_and(Value::is_null) => issue(),
        _ => Err(failure(
            "site did not report its epoch initialization state",
        )),
    }
}

pub(crate) fn read_status(origin: &str) -> Result<Value> {
    authority_status(origin, false)
}

fn pending_deployment() -> crate::AttemptFailure {
    crate::AttemptFailure::Transient(crate::retry::Transient {
        reason: "deployment_pending",
        retry_after: Duration::ZERO,
        not_sent: false,
        error: failure(
            "deployed HTTPS route is not ready; rerun setup after routing and certificate provisioning finish",
        ),
    })
}

fn authority_status(origin: &str, provisioning: bool) -> Result<Value> {
    let (origin, _) = canonical_origin(origin).map_err(input_error)?;
    let url = Url::parse(&format!("{origin}{AUTHORITY}")).map_err(input_error)?;
    let mut outage: Option<crate::retry::Recovery> = None;
    let mut reason = "transport";
    loop {
        let attempt = || -> std::result::Result<Value, crate::AttemptFailure> {
            let max = Duration::from_secs(5);
            let timeout = crate::recovery_budget::with_attempt(
                outage.as_ref().map(|window| window.deadline()),
                |limit| {
                    limit.map_or(max, |end| {
                        max.min(end.saturating_duration_since(Instant::now()))
                    })
                },
            );
            if timeout.is_zero() {
                return Err(crate::AttemptFailure::Transient(
                    crate::retry::Transient::expired(),
                ));
            }
            let mut response = crate::http_agent(&url, timeout)
                .get(url.as_str())
                .call()
                .map_err(|err| {
                    if provisioning
                        && matches!(
                            err,
                            ureq::Error::HostNotFound
                                | ureq::Error::Tls(_)
                                | ureq::Error::Rustls(_)
                        )
                    {
                        return pending_deployment();
                    }
                    crate::http_transport_error(err, false)
                })?;
            let status = response.status();
            if provisioning && status == ureq::http::StatusCode::NOT_FOUND {
                return Err(pending_deployment());
            }
            if let Some(error) = crate::retry::Transient::status(status, response.headers()) {
                return Err(crate::AttemptFailure::Transient(error));
            }
            if status == ureq::http::StatusCode::NOT_FOUND {
                return Err(failure(
                    "HTTP 404. Use tix authority status --origin URL with the deployment's public origin. Check that the deployment exposes cold-root authority status.",
                ).into());
            }
            if !status.is_success() {
                return Err(failure(format!("HTTP {status}")).into());
            }
            let body = response
                .body_mut()
                .with_config()
                .limit(crate::MAX_BODY as u64)
                .read_to_vec()
                .map_err(|err| crate::http_transport_error(err, true))?;
            Ok(serde_json::from_slice(&body).map_err(failure)?)
        };
        match attempt() {
            Ok(status) => {
                if let Some(window) = outage {
                    window.event(reason, "recovered");
                }
                return Ok(status);
            }
            Err(crate::AttemptFailure::Transient(error)) => {
                reason = error.reason;
                if !outage
                    .get_or_insert_with(crate::retry::Recovery::start)
                    .pause(&error)
                {
                    return Err(error.error);
                }
            }
            Err(crate::AttemptFailure::Terminal { error, .. }) => {
                if let Some(window) = outage {
                    window.event(reason, "unresolved");
                }
                return Err(error);
            }
        }
    }
}

pub(crate) fn epoch_request(id: &str, recipient: &str, expires_at: Option<i64>) -> Request {
    let mut payload = json!({"id": id, "recipient": recipient});
    if let Some(expires_at) = expires_at {
        payload["expires_at"] = expires_at.into();
    }
    Request::post(format!("{AUTHORITY}/epochs"), payload)
}

fn send_epoch(
    origin: &str,
    credentials: &Credentials,
    id: &str,
    recipient: &str,
    expires_at: Option<i64>,
) -> Result<()> {
    send_authority(
        origin,
        credentials,
        epoch_request(id, recipient, expires_at),
    )
}

pub(crate) fn send_authority(
    origin: &str,
    credentials: &Credentials,
    request: Request,
) -> Result<()> {
    if !matches!(credentials, Credentials::Nostr(_)) {
        return Err(input_error(
            "deployment authority requires a Nostr signing key",
        ));
    }
    debug_assert_eq!(request.method, Method::POST);
    let (origin, _) = canonical_origin(origin).map_err(input_error)?;
    let url = Url::parse(&format!("{origin}{}", request.route)).map_err(input_error)?;
    send(request, url, credentials)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_status_recovers_from_a_short_service_outage() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let host = thread::spawn(move || {
            for (status, body) in [("503 Service Unavailable", ""), ("200 OK", "{}")] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        assert_eq!(read_status(&origin).unwrap(), json!({}));
        host.join().unwrap();
    }

    #[test]
    fn freshly_deployed_route_can_be_temporarily_absent() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            for (code, body) in [
                ("404 Not Found", ""),
                ("200 OK", r#"{"cold_root":"expected"}"#),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0; 4096];
                assert!(stream.read(&mut buf).unwrap() > 0);
                write!(
                    stream,
                    "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        assert_eq!(
            wait_for_deployment(&origin, "expected").unwrap()["cold_root"],
            "expected"
        );
    }

    #[test]
    fn named_site_profiles_cannot_alias_other_names() {
        let site = Site::parse("client-27").unwrap();
        assert_eq!(site.setting("HOSTNAME"), "CLIENT_27_HOSTNAME");
        assert_eq!(site.profile("cold"), "client-27-cold");
        assert_eq!(site.profile("epoch"), "client-27-epoch");
        let longest = Site::parse(&"a".repeat(26)).unwrap();
        assert!(keystore::profile_name(&longest.profile("epoch")).is_ok());
        for invalid in ["../dev", "2stage", "client_27", "stage-", "Prod", ""] {
            assert!(Site::parse(invalid).is_err());
        }
    }

    #[test]
    fn reruns_read_original_profiles_and_fail_if_a_bound_key_is_missing() {
        let existing = "existing-public";
        assert_eq!(
            ensure_profile(
                Some(existing),
                || Ok(Some(existing.to_owned())),
                || panic!("never generate on retry")
            )
            .unwrap(),
            existing
        );
        assert!(
            ensure_profile(Some(existing), || Ok(None), || panic!("missing bound key")).is_err()
        );
        assert!(
            ensure_profile(
                Some(existing),
                || Ok(Some("wrong".into())),
                || panic!("wrong bound key")
            )
            .is_err()
        );
        assert_eq!(
            ensure_profile(None, || Ok(None), || Ok(existing.into())).unwrap(),
            existing
        );
    }

    #[test]
    fn initial_epoch_requires_ready_matching_root_and_has_no_retry_after_initialization() {
        let mut count = 0;
        let mut issue = || {
            count += 1;
            Ok(())
        };
        assert!(authorize_initial(&status("wrong", false, false), "cold", &mut issue).is_err());
        assert!(authorize_initial(&status("cold", false, true), "cold", &mut issue).is_err());
        authorize_initial(&status("cold", true, false), "cold", &mut issue).unwrap();
        authorize_initial(&status("cold", false, false), "cold", &mut issue).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn initial_authorization_follows_successful_deployment_and_readiness() {
        use std::cell::RefCell;
        let calls = RefCell::new(Vec::new());
        let result = deploy_then_authorize(
            "cold",
            || Err(failure("deployment cancelled")),
            || panic!("must not probe a cancelled deployment"),
            || panic!("must not authorize a cancelled deployment"),
        );
        assert!(result.is_err());
        let result = deploy_then_authorize(
            "cold",
            || {
                calls.borrow_mut().push("deploy");
                Ok(())
            },
            || {
                calls.borrow_mut().push("ready");
                Ok(status("cold", false, false))
            },
            || {
                calls.borrow_mut().push("authorize");
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(calls.into_inner(), ["deploy", "ready", "authorize"]);
    }

    #[test]
    fn replacing_cold_root_requires_an_explicit_fresh_working_key() {
        let site = Site::parse("dev").unwrap();
        let config = Config::parse("DEV_COLD_ROOT=new-cold\nDEV_EPOCH_PUBLIC_KEY=old-working\nDEV_AUTHORIZING_ROOT=old-cold\n".to_owned()).unwrap();
        assert!(check_epoch_binding(&config, &site, "new-cold").is_err());
        assert!(check_epoch_binding(&config, &site, "old-cold").is_ok());
        assert!(check_recovery_recipient(&config, &site, "new-cold", "old-working").is_err());
        assert!(check_recovery_recipient(&config, &site, "new-cold", "fresh-working").is_ok());
    }

    #[test]
    fn setup_with_missing_configuration_pins_an_existing_live_root() {
        assert_eq!(
            resolve_cold_root(None, Some("deployed")).unwrap(),
            Some("deployed")
        );
        assert_eq!(
            resolve_cold_root(Some("deployed"), Some("deployed")).unwrap(),
            Some("deployed")
        );
        assert!(resolve_cold_root(Some("configured"), Some("deployed")).is_err());
        assert_eq!(
            resolve_cold_root(Some("configured"), None).unwrap(),
            Some("configured")
        );
    }

    #[test]
    fn configured_signing_profiles_and_keys_are_isolated_between_sites() {
        let config = Config::parse(
            concat!(
                "DEV_COLD_PROFILE=dev-cold\n",
                "DEV_COLD_ROOT=dev-root\n",
                "PROD_EPOCH_PROFILE=prod-epoch\n",
                "PROD_EPOCH_PUBLIC_KEY=prod-working\n",
            )
            .to_owned(),
        )
        .unwrap();
        let dev = Site::parse("dev").unwrap();
        assert!(
            distinct_setting(
                &config,
                &dev,
                "EPOCH_PROFILE",
                &["COLD_PROFILE", "EPOCH_PROFILE"],
                "prod-epoch"
            )
            .is_err()
        );
        assert!(
            distinct_setting(
                &config,
                &dev,
                "EPOCH_PUBLIC_KEY",
                &["COLD_ROOT", "EPOCH_PUBLIC_KEY"],
                "prod-working"
            )
            .is_err()
        );
        assert!(
            distinct_setting(
                &config,
                &dev,
                "EPOCH_PUBLIC_KEY",
                &["COLD_ROOT", "EPOCH_PUBLIC_KEY"],
                "dev-root"
            )
            .is_err()
        );
        assert!(
            distinct_setting(
                &config,
                &dev,
                "COLD_ROOT",
                &["COLD_ROOT", "EPOCH_PUBLIC_KEY"],
                "dev-root"
            )
            .is_ok()
        );
    }

    #[test]
    fn setup_cannot_confirm_a_provisional_profile_when_another_key_already_holds_the_epoch() {
        let mut ready = status("cold", true, false);
        ready["epoch"] = json!({"id":"existing","recipient":"other","expires_at":null});
        assert!(check_working_epoch(&ready, "provisional", false).is_err());
        assert!(check_working_epoch(&ready, "other", false).unwrap());
        assert!(!check_working_epoch(&ready, "known-working", true).unwrap());
        assert!(check_working_epoch(&status("cold", false, false), "initial", false).unwrap());
    }

    fn status(cold_root: &str, epoch_initialized: bool, cold_revoked: bool) -> Value {
        json!({"cold_root": cold_root, "epoch": null, "epoch_initialized": epoch_initialized, "cold_revoked": cold_revoked})
    }
}
