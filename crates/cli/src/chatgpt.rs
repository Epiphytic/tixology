//! Local Sign in with ChatGPT for an explicitly selected account.
use std::{
    collections::BTreeMap,
    ffi::{CStr, OsStr, OsString},
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{CliError, failure, input_error, keystore, oidc};

const ISSUER: &str = "https://auth.openai.com";
const AUTHORIZE: &str = "https://auth.openai.com/api/accounts/authorize";
const TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
const DISCOVERY: &str = "https://auth.openai.com/.well-known/openid-configuration";
const RESOURCE: &str = "https://api.openai.com/v1";
const APP: &str = "tix";
const REGISTRATION: &str = "dynamic_agent_client";
const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";

type Output<T> = Result<T, CliError>;

fn rejected() -> CliError {
    failure("ChatGPT authorization is unavailable")
}

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    /// Authorize this local client to use a ChatGPT plan
    Login {
        account: String,
        /// Explicitly allow a browser consent request for ChatGPT plan usage
        #[arg(long, required = true)]
        consent: bool,
    },
    /// Sign out of one local ChatGPT registration
    Logout { account: String },
    /// Run one local Codex turn using this ChatGPT registration
    Run {
        account: String,
        /// Canonical path to the trusted local Codex executable
        #[arg(long)]
        executable: PathBuf,
        /// Owned private directory dedicated to this conversation
        #[arg(long)]
        home: PathBuf,
        /// Explicit model ID
        #[arg(long)]
        model: String,
    },
    /// Show the selected registration's local sign-in state
    Status { account: String },
}

impl Action {
    pub(crate) fn run(&self) -> Output<()> {
        if crate::session::active() {
            return Err(input_error(
                "ChatGPT authorization is unavailable in a signing session",
            ));
        }
        match self {
            Self::Login {
                account,
                consent: true,
            } => login(account),
            Self::Login { .. } => Err(input_error("explicit ChatGPT plan consent is required")),
            Self::Logout { account } => logout(account),
            Self::Run {
                account,
                executable,
                home,
                model,
            } => run_turn(account, executable, home, model),
            Self::Status { account } => {
                let (_, record) = open_account(account)?;
                let record = record.ok_or_else(rejected)?;
                println!(
                    "{}",
                    serde_json::json!({"account":account,"ready":!record.pending && record.tokens.as_ref().is_some_and(plan_granted)})
                );
                Ok(())
            }
        }
    }
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
    revocation_endpoint: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Tokens {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    token_type: String,
    scope: Option<String>,
    expires_in: i64,
    earliest_refresh_at: Option<i64>,
}

impl Drop for Tokens {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.id_token.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
struct Account {
    host: String,
    subject: String,
    client: String,
    expires_at: i64,
    pending: bool,
    tokens: Option<Tokens>,
}

fn callback(input: &str, state: &str, returning: Option<&str>) -> Output<(String, String)> {
    let mut fields = BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(input.as_bytes()) {
        if fields.insert(key, value).is_some() {
            return Err(rejected());
        }
    }
    if fields.get("state").map(|state| state.as_ref()) != Some(state)
        || fields.contains_key("error")
    {
        return Err(rejected());
    }
    let supplied = fields.get("client_id").map(|client| client.as_ref());
    let client = match (returning, supplied) {
        (Some(prior), Some(client)) if prior != client => return Err(rejected()),
        (Some(prior), _) => prior,
        (None, Some(client)) => client,
        _ => return Err(rejected()),
    };
    if client == REGISTRATION
        || client.is_empty()
        || client.len() > 128
        || !client
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(rejected());
    }
    let client = client.to_owned();
    let code = fields
        .remove("code")
        .filter(|code| !code.is_empty())
        .ok_or_else(rejected)?;
    Ok((code.into_owned(), client))
}

fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn body<T: DeserializeOwned>(mut response: ureq::http::Response<ureq::Body>) -> Output<T> {
    if response.status() != 200 {
        return Err(rejected());
    }
    let bytes = Zeroizing::new(
        response
            .body_mut()
            .with_config()
            .limit(65536)
            .read_to_vec()
            .map_err(|_| rejected())?,
    );
    serde_json::from_slice(&bytes).map_err(|_| rejected())
}

fn discovery() -> Output<Discovery> {
    let doc: Discovery = body(http().get(DISCOVERY).call().map_err(|_| rejected())?)?;
    if doc.issuer != ISSUER {
        return Err(rejected());
    }
    Ok(doc)
}

fn issuer_endpoint(endpoint: &str) -> Output<Url> {
    let url = Url::parse(endpoint).map_err(|_| rejected())?;
    if url.origin() != Url::parse(ISSUER).expect("fixed issuer").origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(rejected());
    }
    Ok(url)
}

fn jwks() -> Output<jsonwebtoken::jwk::JwkSet> {
    let keys = issuer_endpoint(&discovery()?.jwks_uri)?;
    body(http().get(keys.as_str()).call().map_err(|_| rejected())?)
}

fn exchange(fields: &[(&str, &str)]) -> Output<Tokens> {
    body(
        http()
            .post(TOKEN)
            .send_form(fields.iter().copied())
            .map_err(|_| rejected())?,
    )
}

fn scopes_cover(scope: &str, required: &str) -> bool {
    required.split_ascii_whitespace().all(|value| {
        scope
            .split_ascii_whitespace()
            .any(|granted| granted == value)
    })
}

fn plan_granted(tokens: &Tokens) -> bool {
    tokens
        .refresh_token
        .as_deref()
        .is_some_and(|token| !token.is_empty())
        && tokens
            .scope
            .as_deref()
            .is_some_and(|scope| scopes_cover(scope, SCOPES))
}

fn accept(
    keys: &jsonwebtoken::jwk::JwkSet,
    mut tokens: Tokens,
    host: String,
    client: String,
    nonce: Option<&str>,
    previous: Option<&Account>,
) -> Output<Account> {
    if !tokens.token_type.eq_ignore_ascii_case("bearer")
        || tokens.access_token.is_empty()
        || tokens.access_token.contains(char::from(0))
        || !(1..=3600).contains(&tokens.expires_in)
        || (nonce.is_some()
            && !tokens
                .scope
                .as_deref()
                .is_some_and(|scope| scopes_cover(scope, "openid")))
    {
        return Err(rejected());
    }
    let subject = if let Some(identity) = &tokens.id_token {
        let verified =
            oidc::verify_token(ISSUER, keys, identity, &client, false).map_err(|_| rejected())?;
        let multiple = verified["aud"]
            .as_array()
            .is_some_and(|audiences| audiences.len() > 1);
        if (multiple || verified.get("azp").is_some()) && verified["azp"].as_str() != Some(&client)
        {
            return Err(rejected());
        }
        if nonce.is_some_and(|expected| verified["nonce"].as_str() != Some(expected)) {
            return Err(rejected());
        }
        verified["sub"]
            .as_str()
            .filter(|subject| !subject.is_empty())
            .ok_or_else(rejected)?
            .to_owned()
    } else if nonce.is_none() {
        previous.ok_or_else(rejected)?.subject.clone()
    } else {
        return Err(rejected());
    };
    if previous.is_some_and(|prior| {
        prior.subject != subject || prior.host != host || prior.client != client
    }) {
        return Err(rejected());
    }
    let expires_at = oidc::now()?.saturating_add(tokens.expires_in);
    if nonce.is_none() {
        let prior = previous
            .and_then(|account| account.tokens.as_ref())
            .ok_or_else(rejected)?;
        if tokens.refresh_token.is_none() {
            tokens.refresh_token = prior.refresh_token.clone();
        }
        if tokens.scope.is_none() {
            tokens.scope = prior.scope.clone();
        }
        if tokens.id_token.is_none() {
            tokens.id_token = prior.id_token.clone();
        }
    }
    Ok(Account {
        host,
        subject,
        client,
        expires_at,
        pending: false,
        tokens: Some(tokens),
    })
}

fn account_lock(key: &str) -> Output<fs::File> {
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: The passwd output and storage are valid until the contained path is copied.
    let uid = unsafe { libc::geteuid() };
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(rejected());
    }
    // SAFETY: Successful getpwuid_r initialized the returned C string in buffer.
    let home = unsafe { CStr::from_ptr((*result).pw_dir) };
    let home = Path::new(OsStr::from_bytes(home.to_bytes()));
    if !home.is_absolute() {
        return Err(rejected());
    }
    let directory = home
        .canonicalize()
        .map_err(|_| rejected())?
        .join(".tix-chatgpt");
    match DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(rejected()),
    }
    let metadata = directory.symlink_metadata().map_err(|_| rejected())?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(rejected());
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join(key))
        .map_err(|_| rejected())?;
    let metadata = file.metadata().map_err(|_| rejected())?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(rejected());
    }
    crate::recovery_budget::lock_file(
        &file,
        Duration::from_secs(3),
        "chatgpt_account_lock",
        "ChatGPT account is in use; retry after the other operation completes",
    )?;
    Ok(file)
}

fn stable_host() -> Output<String> {
    let _lock = account_lock("host-identity")?;
    if let Some(value) = keystore::chatgpt_session("host-identity")? {
        let host = std::str::from_utf8(&value).map_err(|_| rejected())?;
        if host.starts_with("urn:uuid:") && host.len() == 45 {
            return Ok(host.to_owned());
        }
        return Err(rejected());
    }
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| rejected())?;
    bytes[6] = (bytes[6] & 0xf) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id = hex::encode(bytes);
    let host = format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    );
    keystore::store_chatgpt_session("host-identity", host.as_bytes())?;
    Ok(host)
}

fn open_account(label: &str) -> Output<(std::fs::File, Option<Account>)> {
    keystore::profile_name(label)?;
    let lock = account_lock(&format!("account-{label}"))?;
    let record = keystore::chatgpt_session(&format!("account-{label}"))?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| rejected()))
        .transpose()?;
    Ok((lock, record))
}

fn save_account(label: &str, account: &Account) -> Output<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(account).map_err(|_| rejected())?);
    keystore::store_chatgpt_session(&format!("account-{label}"), &bytes)
}

fn browser_command(url: &Url, read_env: impl Fn(&str) -> Option<OsString>) -> Command {
    let mut launcher = Command::new(if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "/usr/bin/xdg-open"
    });
    launcher
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in [
        "HOME",
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "LANG",
    ] {
        if let Some(value) = read_env(name) {
            launcher.env(name, value);
        }
    }
    launcher
}

fn login(label: &str) -> Output<()> {
    let host = stable_host()?;
    let (_lock, previous) = open_account(label)?;
    if previous
        .as_ref()
        .is_some_and(|account| account.host != host)
    {
        return Err(rejected());
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| rejected())?;
    let redirect = format!(
        "http://{}/auth/callback",
        listener.local_addr().map_err(|_| rejected())?
    );
    let verifier = Zeroizing::new(oidc::random()?);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = oidc::random()?;
    let nonce = oidc::random()?;
    let mut url = Url::parse(AUTHORIZE).expect("fixed authorization endpoint");
    {
        let mut query = url.query_pairs_mut();
        query.extend_pairs([
            ("response_type", "code"),
            (
                "client_id",
                previous
                    .as_ref()
                    .map_or(REGISTRATION, |account| &account.client),
            ),
            ("ext_agent_host_id", &host),
            ("redirect_uri", &redirect),
            ("scope", SCOPES),
            ("resource", RESOURCE),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        if previous.is_none() {
            query.append_pair("agent_name_hint", APP);
        }
    }
    let mut launcher = browser_command(&url, |name| std::env::var_os(name));
    let mut browser = launcher
        .spawn()
        .map_err(|_| failure("could not open system browser"))?;
    std::thread::spawn(move || {
        let _ = browser.wait();
    });
    let returning = previous.as_ref().map(|account| account.client.as_str());
    let (code, client) = oidc::wait_callback_with(listener, |request, actual, expected| {
        if actual != expected {
            return Err(rejected());
        }
        let query = request
            .strip_prefix("GET /auth/callback?")
            .and_then(|target| target.strip_suffix(" HTTP/1.1"))
            .ok_or_else(rejected)?;
        callback(query, &state, returning)
    })?;
    let code = Zeroizing::new(code);
    let keys = jwks()?;
    let tokens = exchange(&[
        ("grant_type", "authorization_code"),
        ("client_id", &client),
        ("code", &code),
        ("code_verifier", &verifier),
        ("redirect_uri", &redirect),
        ("resource", RESOURCE),
    ])?;
    let account = accept(&keys, tokens, host, client, Some(&nonce), previous.as_ref())?;
    save_account(label, &account)?;
    if account.tokens.as_ref().is_some_and(plan_granted) {
        println!("ChatGPT plan authorized for {label}.");
    } else {
        println!("ChatGPT account saved. Plan usage permission was not granted.");
    }
    Ok(())
}

fn logout(label: &str) -> Output<()> {
    let (_lock, prior) = open_account(label)?;
    let mut prior = prior.ok_or_else(rejected)?;
    let Some(tokens) = prior.tokens.as_ref() else {
        return Ok(());
    };
    let refresh_token = tokens.refresh_token.as_deref().unwrap_or_default();
    let confirmed = refresh_token.is_empty()
        || (|| -> Output<bool> {
            let endpoint = discovery()?.revocation_endpoint.ok_or_else(rejected)?;
            let endpoint = issuer_endpoint(&endpoint)?;
            let fields = [
                ("token", refresh_token),
                ("token_type_hint", "refresh_token"),
                ("client_id", prior.client.as_str()),
            ];
            Ok(http()
                .post(endpoint.as_str())
                .send_form(fields)
                .map_err(|_| rejected())?
                .status()
                == 200)
        })()
        .unwrap_or(false);
    prior.tokens = None;
    prior.expires_at = 0;
    prior.pending = false;
    save_account(label, &prior)?;
    if confirmed {
        Ok(())
    } else {
        Err(failure(
            "local ChatGPT credentials cleared; remote revocation could not be confirmed",
        ))
    }
}

fn refresh(
    label: &str,
    mut current: Account,
    transition: impl FnOnce(&Account) -> Output<Account>,
    save: impl Fn(&str, &Account) -> Output<()>,
) -> Output<Account> {
    if current.pending {
        return Err(input_error(
            "ChatGPT refresh outcome is uncertain; sign in again",
        ));
    }
    current.pending = true;
    save(label, &current)?;
    let updated = transition(&current)?;
    save(label, &updated)?;
    Ok(updated)
}

fn access(label: &str) -> Output<(String, Zeroizing<String>)> {
    let host = stable_host()?;
    let (_lock, current) = open_account(label)?;
    let mut current = current.ok_or_else(rejected)?;
    if current.host != host || current.pending {
        return Err(rejected());
    }
    let now = oidc::now()?;
    let tokens = current.tokens.as_ref().ok_or_else(rejected)?;
    if !plan_granted(tokens) {
        return Err(input_error(
            "this account has not authorized ChatGPT plan usage",
        ));
    }
    if now.saturating_add(60) >= current.expires_at
        && tokens.earliest_refresh_at.is_none_or(|first| first <= now)
    {
        let keys = jwks()?;
        current = refresh(
            label,
            current,
            |prior| {
                let tokens = prior.tokens.as_ref().ok_or_else(rejected)?;
                let replacement = exchange(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", &prior.client),
                    (
                        "refresh_token",
                        tokens.refresh_token.as_deref().ok_or_else(rejected)?,
                    ),
                    ("resource", RESOURCE),
                ])?;
                accept(
                    &keys,
                    replacement,
                    prior.host.clone(),
                    prior.client.clone(),
                    None,
                    Some(prior),
                )
            },
            save_account,
        )?;
    }
    let tokens = current.tokens.as_ref().ok_or_else(rejected)?;
    if !plan_granted(tokens) || current.expires_at <= oidc::now()? {
        return Err(rejected());
    }
    let identity = serde_json::to_vec(&(&current.host, &current.client, &current.subject))
        .map_err(|_| rejected())?;
    Ok((
        hex::encode(Sha256::digest(identity)),
        Zeroizing::new(tokens.access_token.clone()),
    ))
}

fn run_turn(label: &str, executable: &Path, home: &Path, model: &str) -> Output<()> {
    use tixology_agent_transport::{Engine, Launch, Session, TurnOutcome};
    const MAX_PROMPT: u64 = 64 * 1024;
    let mut prompt = String::new();
    io::stdin()
        .lock()
        .take(MAX_PROMPT + 1)
        .read_to_string(&mut prompt)
        .map_err(|_| input_error("expected a UTF-8 prompt on standard input"))?;
    if prompt.trim().is_empty() || prompt.len() as u64 > MAX_PROMPT {
        return Err(input_error("expected a nonempty prompt of at most 64 KiB"));
    }
    let worktree = std::env::current_dir()
        .and_then(|cwd| cwd.canonicalize())
        .map_err(failure)?;
    let launch = Launch {
        engine: Engine::Codex,
        executable: executable.into(),
        worktree,
        home: home.into(),
        model: model.to_owned(),
        plugins: Vec::new(),
        loopback: None,
        startup_timeout: Duration::from_secs(30),
        turn_timeout: Duration::from_secs(300),
    };
    let (account, token) = access(label)?;
    let mut session = Session::start_chatgpt(&launch, &account, &token).map_err(failure)?;
    drop(token);
    let turn = session.submit(&prompt).map_err(failure)?;
    let completed = session.wait(&turn).map_err(failure)?;
    if completed.outcome != TurnOutcome::Succeeded {
        return Err(failure("ChatGPT plan turn did not complete"));
    }
    let output = session
        .chatgpt_output()
        .ok_or_else(|| failure("ChatGPT plan returned no verified turn output"))?
        .to_owned();
    finish_turn(&output, io::stdout().lock(), || {
        session.drain().map_err(failure)
    })
}

fn finish_turn(
    output: &str,
    mut stdout: impl Write,
    drain: impl FnOnce() -> Output<()>,
) -> Output<()> {
    writeln!(stdout, "{output}").map_err(failure)?;
    stdout.flush().map_err(failure)?;
    drop(stdout);
    drain()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chatgpt_browser_inherits_xauthority_and_excludes_access_tokens() {
        let command = browser_command(&Url::parse(AUTHORIZE).unwrap(), |name| match name {
            "XAUTHORITY" => Some("/fixture/xauth".into()),
            "ACCESS_TOKEN" => Some("fixture-secret".into()),
            _ => None,
        });
        let env: BTreeMap<_, _> = command.get_envs().collect();
        assert_eq!(
            env.get(OsStr::new("XAUTHORITY")),
            Some(&Some(OsStr::new("/fixture/xauth")))
        );
        assert!(!env.contains_key(OsStr::new("ACCESS_TOKEN")));
    }

    #[test]
    fn chatgpt_verified_answer_survives_teardown_failure() {
        let mut stdout = Vec::new();
        let result = finish_turn("verified answer", &mut stdout, || {
            Err(failure("teardown failed"))
        });
        assert!(result.is_err());
        assert_eq!(stdout, b"verified answer\n");
    }

    #[test]
    fn chatgpt_verified_subject_is_separate_from_opaque_access_and_plan_scope() {
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let keys = serde_json::from_value(serde_json::json!({"keys":[{
            "kty":"EC","crv":"P-256","alg":"ES256","kid":"fixture","use":"sig",
            "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y":URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]}))
        .unwrap();
        let mint = |subject: &str, scopes: &str| {
            let now = oidc::now().unwrap();
            let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"fixture","typ":"JWT"}"#);
            let claims = URL_SAFE_NO_PAD.encode(
                serde_json::json!({
                    "iss":ISSUER,"aud":"oaiapp_fixture","sub":subject,"nonce":"fixture",
                    "iat":now,"exp":now+3600,
                })
                .to_string(),
            );
            let message = format!("{header}.{claims}");
            let signature: Signature = key.sign(message.as_bytes());
            Tokens {
                access_token: "synthetic-opaque".into(),
                refresh_token: Some("fixture".into()),
                id_token: Some(format!(
                    "{message}.{}",
                    URL_SAFE_NO_PAD.encode(signature.to_bytes())
                )),
                token_type: "Bearer".into(),
                scope: Some(scopes.into()),
                expires_in: 3600,
                earliest_refresh_at: None,
            }
        };
        let accept_for = |tokens, nonce, prior| {
            accept(
                &keys,
                tokens,
                "host".into(),
                "oaiapp_fixture".into(),
                nonce,
                prior,
            )
        };
        let granted = accept_for(mint("subject", SCOPES), Some("fixture"), None).unwrap();
        assert!(plan_granted(granted.tokens.as_ref().unwrap()));
        let minimal = r#"{"access_token":"replacement","token_type":"Bearer","expires_in":3600}"#;
        let refreshed =
            accept_for(serde_json::from_str(minimal).unwrap(), None, Some(&granted)).unwrap();
        assert!(plan_granted(refreshed.tokens.as_ref().unwrap()));
        assert_eq!(
            serde_json::to_value(refreshed.tokens.as_ref().unwrap()).unwrap()["refresh_token"],
            "fixture"
        );
        let limited = r#"{"access_token":"replacement","token_type":"Bearer","expires_in":3600,"scope":"openid profile email"}"#;
        let denied =
            accept_for(serde_json::from_str(limited).unwrap(), None, Some(&granted)).unwrap();
        assert!(!plan_granted(denied.tokens.as_ref().unwrap()));
        assert_eq!(
            serde_json::to_value(denied.tokens.as_ref().unwrap()).unwrap()["refresh_token"],
            "fixture"
        );

        let identity_only = accept_for(
            mint("subject", "openid profile email"),
            Some("fixture"),
            None,
        )
        .unwrap();
        assert!(!plan_granted(identity_only.tokens.as_ref().unwrap()));
        assert!(accept_for(mint("different", SCOPES), Some("fixture"), Some(&granted)).is_err());
        assert!(accept_for(mint("subject", SCOPES), Some("wrong"), None).is_err());
    }

    #[test]
    fn chatgpt_refresh_records_uncertainty_before_grant_and_refuses_replay() {
        use std::cell::RefCell;
        let old = Account {
            host: "host".into(),
            subject: "subject".into(),
            client: "oaiapp_fixture".into(),
            expires_at: 0,
            pending: false,
            tokens: None,
        };
        let persisted = RefCell::new(None);
        let save = |_: &str, value: &Account| {
            *persisted.borrow_mut() = Some(serde_json::to_vec(value).unwrap());
            Ok(())
        };
        assert!(
            refresh(
                "fixture",
                old,
                |temporary| {
                    assert!(temporary.pending);
                    let written: Account =
                        serde_json::from_slice(persisted.borrow().as_ref().unwrap()).unwrap();
                    assert!(written.pending);
                    Err(rejected())
                },
                save
            )
            .is_err()
        );
        let written: Account =
            serde_json::from_slice(persisted.borrow().as_ref().unwrap()).unwrap();
        assert!(
            refresh(
                "fixture",
                written,
                |_| panic!("replayed rotating grant"),
                save
            )
            .is_err()
        );
    }

    #[test]
    fn chatgpt_callback_binds_state_and_issued_client() {
        assert_eq!(
            callback("code=test&state=one&client_id=oaiapp_fixture", "one", None).unwrap(),
            ("test".into(), "oaiapp_fixture".into())
        );
        assert_eq!(
            callback("code=test&state=one", "one", Some("oaiapp_fixture")).unwrap(),
            ("test".into(), "oaiapp_fixture".into())
        );
        for query in [
            "code=test&state=wrong&client_id=oaiapp_fixture",
            "code=test&state=one&client_id=dynamic_agent_client",
            "code=test&state=one&client_id=oaiapp_other",
            "code=test&state=one&state=one",
            "error=access_denied&code=test&state=one",
        ] {
            assert!(callback(query, "one", Some("oaiapp_fixture")).is_err());
        }
    }
}
