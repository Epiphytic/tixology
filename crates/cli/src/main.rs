mod agent;
mod auth;
mod claim_commands;
mod execution_trace;
mod federation;
mod init;
mod keystore;
mod lifecycle;
mod oidc;
mod scope_config;
mod secrets_runtime;
mod session;
mod setup;
mod trace_report;
mod trace_store;
mod workload_tls;

use std::{
    env,
    error::Error,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    net::TcpStream,
    path::Path,
    process::ExitCode,
    time::Duration,
};

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, parser::ValueSource};
use k256::schnorr::VerifyingKey;
use serde::Serialize;
use serde_json::{Value, json};
use socket2::{SockRef, TcpKeepalive};
use tixology::{validate_id, validate_path};
use tixology_identity::jwt_principal;
use tungstenite::{
    Message,
    client::{IntoClientRequest, connect_with_config},
    protocol::{WebSocketConfig, frame::coding::CloseCode},
    stream::MaybeTlsStream,
};
use ureq::{
    Agent,
    http::{self, Method, header::CONTENT_TYPE},
};
use url::{Host, Url};
use zeroize::Zeroizing;

use auth::Credentials;
use execution_trace::Clock;
use trace_store::TraceKind;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type CliError = (u8, Box<dyn Error>);

use tixology::{MAX_BODY_BYTES as MAX_BODY, MAX_RDF_BODY_BYTES, RdfEnvelope, RdfRequest};

fn input_error(error: impl Into<Box<dyn Error>>) -> CliError {
    (2, error.into())
}

fn failure(error: impl Into<Box<dyn Error>>) -> CliError {
    (1, error.into())
}

fn unknown_outcome(error: impl std::fmt::Display) -> CliError {
    (3, format!("request outcome unknown: {error}").into())
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => matches!(host, "localhost" | "localhost."),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip
            .to_ipv4_mapped()
            .map_or_else(|| ip.is_loopback(), |ip| ip.is_loopback()),
        None => false,
    }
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

#[derive(Parser)]
#[command(
    name = env!("CARGO_BIN_NAME"),
    version = CLI_VERSION,
    about = "Send authenticated requests to a Tixology project"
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
enum Command {
    /// Start a temporary signing session for a local command
    #[command(subcommand)]
    Session(session::Control),
    /// Collect, inspect or delete checkout-scoped execution traces
    #[command(subcommand)]
    Trace(execution_trace::Control),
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
    /// Create a Nostr signing identity in native credential storage
    #[command(subcommand)]
    Key(KeyCommand),
    /// Sign into a named OIDC profile using the system browser
    Login,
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
    /// Import a source file (- for standard input) at a hierarchy path
    Import {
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
    },
    /// Export the readable graph using a JSON selection file (- for stdin)
    Export {
        #[arg(value_parser = ["jsonld", "yaml", "turtle"])]
        format: String,
        file: std::path::PathBuf,
    },
    /// Read a node by ID
    Read { id: String },
    /// Delegate a capability using JSON from a file or standard input (-)
    Delegate { file: std::path::PathBuf },
    /// Atomically create, assign, and delegate access to a child task
    Handoff {
        /// JSON file or standard input (-)
        file: std::path::PathBuf,
    },
    /// List available tasks
    Ready {
        /// Resume after this task path
        #[arg(long)]
        after: Option<String>,
    },
    /// Read a task's current status
    Status { id: String },
    /// Stream committed task status changes as newline-delimited JSON
    Watch {
        /// Watch one task by ID
        #[arg(long, required_unless_present = "branch", conflicts_with = "branch")]
        task: Option<String>,
        /// Watch tasks at or below a canonical task path
        #[arg(long, required_unless_present = "task")]
        branch: Option<String>,
        /// Stream only events with this status
        #[arg(long, value_parser = ["open", "claimed", "completed"])]
        status: Option<String>,
    },
    /// Claim the next available task
    #[command(visible_alias = "next-task")]
    ClaimNext {
        #[arg(long)]
        wait: bool,
        /// Write public hook binding and save lease in the native keystore
        #[arg(long)]
        turn_binding: Option<std::path::PathBuf>,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        lease_seconds: u64,
    },
    #[command(flatten)]
    Ticket(claim_commands::TicketCommand),
    /// Manage scoped secret providers and retrieve the worker catalog
    #[command(subcommand)]
    Secrets(claim_commands::SecretsCommand),
    /// Claim a particular task
    Claim {
        id: String,
        /// Take over a live claim
        #[arg(long)]
        force: bool,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        lease_seconds: u64,
    },
    /// Extend a task lease
    Heartbeat {
        id: String,
        /// Read the token from a file or standard input (-), overriding TIXOLOGY_LEASE_TOKEN
        #[arg(long, value_name = "FILE")]
        token_file: Option<std::path::PathBuf>,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        lease_seconds: u64,
    },
    /// Complete a task using its lease
    Complete {
        id: String,
        /// Effective work revision the worker completed
        #[arg(long)]
        revision: Option<u64>,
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
    #[command(subcommand, visible_alias = "subagents")]
    Subagent(agent::SubagentCommand),
    /// Apply an authenticated hook update from standard input
    TurnUpdate {
        #[arg(long, required = true)]
        stdin: bool,
    },
    /// Assign a task to a new principal
    Reassign { id: String, assignee: String },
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
    /// Print the live deployment's cold root and current epoch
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
    /// Revoke a key and its delegation lineage
    Revoke {
        key: String,
        /// Sign this revocation with the site's cold root
        #[arg(long)]
        cold: bool,
    },
}

fn canonical_origin(origin: &str) -> Result<(&str, Url)> {
    let origin = origin.strip_suffix('/').unwrap_or(origin);
    let parsed = Url::parse(origin).map_err(|_| "expected an HTTP(S) origin")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.origin().ascii_serialization() != origin
    {
        return Err("expected a canonical HTTP(S) origin with no credentials or path".into());
    }
    if parsed.scheme() == "http" && !is_loopback(&parsed) {
        return Err("HTTPS is required for non-loopback origins".into());
    }
    Ok((origin, parsed))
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
}

impl Request {
    fn new(method: Method, route: impl Into<String>, body: Option<Vec<u8>>) -> Self {
        Self {
            method,
            route: route.into(),
            body: body.map(Zeroizing::new),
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
        validate_id(project)?;
        let (origin, _) = canonical_origin(origin)?;
        if !self.route.starts_with('/') || self.route.starts_with("//") {
            return Err("expected a project-relative route beginning with /".into());
        }
        let requested = format!("{origin}/projects/{project}{}", self.route);
        let url = Url::parse(&requested).map_err(|_| "invalid project route")?;
        if url.fragment().is_some() || url.as_str() != requested {
            return Err("route contains a fragment or requires URL normalization".into());
        }
        Ok(url)
    }
}

impl Command {
    fn request(self, credentials: &Credentials) -> Result<Request> {
        Ok(match self {
            Self::Approve { id } | Self::Reject { id } => {
                unreachable!("review command {id} handled separately")
            }
            Self::Suggest { file } => Request::new(
                Method::POST,
                "/proposals",
                Some(read_request_json(&file, &Method::POST, "/proposals")?),
            ),
            Self::Secrets(cmd) => cmd.request()?,
            Self::Trace(_)
            | Self::Session(_)
            | Self::Ticket(_)
            | Self::Credentials(_)
            | Self::Subagent(_)
            | Self::Approvals { .. }
            | Self::TurnUpdate { .. }
            | Self::Pubkey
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
            } => {
                let method = method
                    .to_ascii_uppercase()
                    .parse()
                    .map_err(|_| "invalid HTTP method")?;
                let body = json
                    .as_deref()
                    .map(|file| read_request_json(file, &method, &route))
                    .transpose()?;
                Request::new(method, route, body)
            }
            Self::Import {
                format,
                destination,
                source,
                file,
                policy,
                sync,
                updated_at,
            } => {
                validate_path(&destination)?;
                if sync && format != "beads" {
                    return Err("--sync requires beads input".into());
                }
                if updated_at.is_some() && format != "turtle" {
                    return Err("--updated-at requires turtle input".into());
                }
                let limit = if format == "turtle" {
                    MAX_RDF_BODY_BYTES
                } else {
                    MAX_BODY
                };
                let content = String::from_utf8(read_input_limited(&file, limit)?)?;
                let mut envelope = json!({ "format":format, "destination":destination, "source":source, "content":content });
                if sync {
                    envelope["sync"] = true.into();
                }
                if let Some(value) = policy {
                    envelope["policy"] = value.into();
                }
                if let Some(value) = updated_at {
                    envelope["updated_at"] = value.into();
                }
                let body = serde_json::to_vec(&envelope)?;
                if body.len() > limit {
                    return Err(format!("import envelope exceeds {} KiB", limit / 1024).into());
                }
                Request::new(Method::POST, "/imports", Some(body))
            }
            Self::Export { format, file } => Request::new(
                Method::POST,
                format!("/exports/{format}"),
                Some(read_json(&file)?),
            ),
            Self::Read { id } => {
                validate_id(&id)?;
                Request::new(Method::GET, format!("/nodes/{id}"), None)
            }
            Self::Delegate { file } => {
                Request::new(Method::POST, "/grants", Some(read_json(&file)?))
            }
            Self::Handoff { file } => {
                Request::new(Method::POST, "/tasks/handoff", Some(read_json(&file)?))
            }
            Self::Ready { after } => {
                let route = match after {
                    Some(path) => {
                        if !path.starts_with("/task/") || validate_path(&path).is_err() {
                            return Err("--after requires a canonical /task/ path".into());
                        }
                        format!("/tasks/ready?after={path}")
                    }
                    None => "/tasks/ready".into(),
                };
                Request::new(Method::GET, route, None)
            }
            Self::Status { id } => {
                validate_id(&id)?;
                Request::new(Method::GET, format!("/tasks/{id}/status"), None)
            }
            Self::Watch {
                task,
                branch,
                status,
            } => {
                let mut route = if let Some(id) = task {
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
            Self::ClaimNext { lease_seconds, .. } => {
                Request::lease("/tasks/claim-next", None, Some(lease_seconds))?
            }
            Self::Claim {
                id,
                lease_seconds,
                force,
            } => {
                validate_id(&id)?;
                let action = if force { "force" } else { "claim" };
                Request::lease(format!("/tasks/{id}/{action}"), None, Some(lease_seconds))?
            }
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
            Self::Complete { .. } => unreachable!("completion handled by lease lifecycle"),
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

fn read_input(file: &Path) -> Result<Vec<u8>> {
    read_input_limited(file, MAX_BODY)
}

fn read_input_limited(file: &Path, limit: usize) -> Result<Vec<u8>> {
    let source: Box<dyn Read> = if file == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(file)?)
    };
    let mut data = Vec::new();
    source.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(format!("input exceeds {} KiB", limit / 1024).into());
    }
    Ok(data)
}

fn read_json(file: &Path) -> Result<Vec<u8>> {
    let body = read_input(file)?;
    validate_json(&body)?;
    Ok(body)
}

fn read_request_json(file: &Path, method: &Method, route: &str) -> Result<Vec<u8>> {
    let body = read_input_limited(file, RdfRequest::body_limit(method.as_str(), route))?;
    if body.len() <= MAX_BODY {
        validate_json(&body)?;
    } else if !request_body_allowed(method.as_str(), route, &body) {
        return Err("input exceeds 64 KiB".into());
    }
    Ok(body)
}

fn validate_json(body: &[u8]) -> Result<()> {
    serde_json::from_slice::<serde::de::IgnoredAny>(body).map_err(|error| {
        format!(
            "invalid JSON input at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    Ok(())
}

fn request_body_allowed(method: &str, route: &str, body: &[u8]) -> bool {
    body.len() <= MAX_BODY
        || RdfRequest::for_large_body(method, route, body).is_some_and(|request| {
            serde_json::from_slice::<RdfEnvelope>(body)
                .is_ok_and(|envelope| envelope.matches(request))
        })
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

fn configure_watch_keepalive(stream: &MaybeTlsStream<TcpStream>) -> io::Result<()> {
    let tcp = match stream {
        MaybeTlsStream::Plain(tcp) => tcp,
        MaybeTlsStream::Rustls(tls) => &tls.sock,
        _ => return Err(io::Error::other("unsupported watch socket transport")),
    };
    let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(30));
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    SockRef::from(tcp).set_tcp_keepalive(&keepalive)
}

type WatchSocket = tungstenite::WebSocket<MaybeTlsStream<TcpStream>>;

fn connect_watch(
    request: Request,
    mut url: Url,
    credentials: &Credentials,
) -> std::result::Result<WatchSocket, CliError> {
    // Authenticate the HTTP upgrade target, including its query.
    let http_url = url.clone();
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme)
        .map_err(|_| input_error("invalid WebSocket URL"))?;
    let handshake = |nonce: Option<&str>| {
        let mut outgoing = url.as_str().into_client_request().map_err(input_error)?;
        if let Some(nonce) = nonce {
            credentials.headers_with_nonce(
                &request,
                &http_url,
                outgoing.headers_mut(),
                Some(nonce),
            )?;
        } else {
            credentials.headers(&request, &http_url, outgoing.headers_mut())?;
        }
        Ok::<_, CliError>(outgoing)
    };
    let outgoing = handshake(None)?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_BODY))
        .max_frame_size(Some(MAX_BODY));
    let (socket, _) = if let Credentials::X509(tls) = credentials {
        let clock = Clock::start();
        let address = (
            url.host_str()
                .ok_or_else(|| input_error("missing watch host"))?,
            url.port_or_known_default()
                .ok_or_else(|| input_error("missing watch port"))?,
        );
        let stream = TcpStream::connect(address).map_err(failure);
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                execution_trace::request(&request, clock, None, error.0, false);
                return Err(error);
            }
        };
        let result = tungstenite::client_tls_with_config(
            outgoing,
            stream,
            Some(config),
            Some(tungstenite::Connector::Rustls(tls.socket.clone())),
        );
        let status = match &result {
            Ok((_, response)) => Some(response.status().as_u16()),
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(response))) => {
                Some(response.status().as_u16())
            }
            Err(_) => None,
        };
        execution_trace::request(&request, clock, status, u8::from(result.is_err()), false);
        result.map_err(|_| failure("X.509 watch handshake failed"))?
    } else {
        let attempt = |outgoing, retry| {
            let clock = Clock::start();
            let result = connect_with_config(outgoing, Some(config), 0);
            let (status, code) = match &result {
                Ok((_, response)) => (Some(response.status().as_u16()), 0),
                Err(tungstenite::Error::Http(response)) => {
                    let status = response.status();
                    (
                        Some(status.as_u16()),
                        if status.is_server_error() || status.as_u16() == 429 {
                            3
                        } else {
                            1
                        },
                    )
                }
                Err(tungstenite::Error::Io(_)) => (None, 3),
                Err(_) => (None, 1),
            };
            execution_trace::request(&request, clock, status, code, retry);
            result
        };
        let result = attempt(outgoing, false);
        let result = if let Err(tungstenite::Error::Http(response)) = &result
            && let Some(nonce) =
                resource_challenge(credentials, response.status(), response.headers())
        {
            attempt(handshake(Some(nonce))?, true)
        } else {
            result
        };
        result.map_err(|error| match error {
            tungstenite::Error::Http(response)
                if response.status().is_server_error() || response.status().as_u16() == 429 =>
            {
                unknown_outcome(format!("watch HTTP {}", response.status()))
            }
            tungstenite::Error::Http(response) => failure(format!("HTTP {}", response.status())),
            tungstenite::Error::Io(_) => unknown_outcome(error),
            _ => failure(error),
        })?
    };
    configure_watch_keepalive(socket.get_ref()).map_err(failure)?;

    Ok(socket)
}

fn watch(
    request: Request,
    url: Url,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let mut socket = connect_watch(request, url, credentials)?;
    let mut output = io::stdout().lock();
    let mut clock = Clock::start();
    loop {
        let message = socket.read();
        execution_trace::wait_message(clock, &message);
        match message.map_err(failure)? {
            Message::Text(text) => {
                let event: Value = serde_json::from_str(text.as_str()).map_err(failure)?;
                writeln!(output, "{event}").map_err(failure)?;
                output.flush().map_err(failure)?;
                clock = Clock::start();
            }
            Message::Ping(_) => {
                if let Err(error) = socket.flush() {
                    execution_trace::socket_wait_outcome(clock, "disconnected");
                    return Err(failure(error));
                }
            }
            Message::Close(frame) => {
                let _ = socket.flush();
                if let Some(frame) = frame
                    && frame.code != CloseCode::Normal
                {
                    return Err(failure(format!(
                        "watch closed with code {}",
                        u16::from(frame.code)
                    )));
                }
                return Ok(());
            }
            Message::Binary(_) => return Err(failure("expected a JSON text event")),
            Message::Pong(_) | Message::Frame(_) => {}
        }
    }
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

fn response(
    request: Request,
    url: Url,
    credentials: &Credentials,
) -> std::result::Result<http::Response<ureq::Body>, CliError> {
    let tls = if let Credentials::X509(tls) = credentials {
        Some(&tls.http)
    } else {
        None
    };
    let agent = http_agent_tls(&url, Duration::from_secs(30), tls);
    let body = request.body.as_ref().map(|bytes| bytes.as_slice());

    let attempt = |nonce: Option<&str>| {
        let mut outgoing = http::Request::builder()
            .method(request.method.clone())
            .uri(url.as_str());
        credentials.headers_with_nonce(
            &request,
            &url,
            outgoing
                .headers_mut()
                .ok_or_else(|| input_error("invalid HTTP request"))?,
            nonce,
        )?;
        match body {
            Some(body) => agent.run(
                outgoing
                    .header(CONTENT_TYPE, "application/json")
                    .body(body)
                    .map_err(input_error)?,
            ),
            None => agent.run(outgoing.body(()).map_err(input_error)?),
        }
        .map_err(unknown_outcome)
    };
    let attempt = |nonce: Option<&str>| {
        let clock = Clock::start();
        let result = attempt(nonce);
        execution_trace::request(
            &request,
            clock,
            result
                .as_ref()
                .ok()
                .map(|response| response.status().as_u16()),
            result.as_ref().map_or_else(
                |(code, _)| *code,
                |response| {
                    let status = response.status();
                    if status.is_success() {
                        0
                    } else if status.is_server_error() || status.as_u16() == 429 {
                        3
                    } else {
                        1
                    }
                },
            ),
            nonce.is_some(),
        );
        result
    };
    let mut response = attempt(None)?;
    if let Some(nonce) = resource_challenge(credentials, response.status(), response.headers()) {
        response = attempt(Some(nonce))?;
    }
    let status = response.status();
    if !status.is_success() {
        let body = response.body_mut().read_to_vec().map(Zeroizing::new);
        let details = match body {
            Ok(body) if !body.is_empty() => format!(
                "\n{}",
                credentials.redact_error(&String::from_utf8_lossy(&body))
            ),
            Ok(_) => String::new(),
            Err(error) => format!(" (could not read error response: {error})"),
        };
        let message = format!("HTTP {status}{details}");
        return Err(if status.is_server_error() || status.as_u16() == 429 {
            unknown_outcome(message)
        } else {
            failure(message)
        });
    }
    Ok(response)
}

fn send(
    request: Request,
    url: Url,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let stream_export = request.route.starts_with("/exports/");
    let outcome = execution_trace::task_response_kind(&request);
    let mut response = response(request, url, credentials)?;
    let mut output = io::stdout().lock();
    if !stream_export {
        let body = Zeroizing::new(response.body_mut().read_to_vec().map_err(unknown_outcome)?);
        if let Some(kind) = outcome
            && let Ok(value) = serde_json::from_slice::<Value>(&body)
        {
            execution_trace::task_response(kind, &value);
        }
        output.write_all(&body).map_err(unknown_outcome)?;
        if !body.is_empty() && !body.ends_with(b"\n") {
            output.write_all(b"\n").map_err(unknown_outcome)?;
        }
        return output.flush().map_err(unknown_outcome);
    }
    let mut input = response.body_mut().as_reader();
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let mut last = None;
    loop {
        let count = input.read(chunk.as_mut()).map_err(unknown_outcome)?;
        if count == 0 {
            break;
        }
        output.write_all(&chunk[..count]).map_err(unknown_outcome)?;
        last = Some(chunk[count - 1]);
    }
    if last.is_some_and(|b| b != b'\n') {
        output.write_all(b"\n").map_err(unknown_outcome)?;
    }
    output.flush().map_err(unknown_outcome)?;
    Ok(())
}

fn main() -> ExitCode {
    let clock = Clock::start();
    let mut matches = Options::command()
        .try_get_matches()
        .unwrap_or_else(|error| {
            if trace_store::TraceStore::might_be_enabled() {
                execution_trace::parse_exit(clock, &error);
            }
            error.exit()
        });
    let given = |name| matches.value_source(name) == Some(ValueSource::CommandLine);
    let explicit_signer = given("profile") || given("identity_file");
    let explicit_site = given("site");
    let mut command = Vec::new();
    let mut level = &matches;
    while let Some((name, child)) = level.subcommand() {
        command.push(name.to_owned());
        level = child;
    }
    let options = Options::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| error.exit());
    let is_trace_control = matches!(options.command, Command::Trace(_));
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
    let code = result.as_ref().err().map_or(0, |(code, _)| *code);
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
        Command::Key(_)
        | Command::Init(_)
        | Command::Setup(_)
        | Command::Authority(_)
        | Command::Login
        | Command::Logout
        | Command::Subagent(agent::SubagentCommand::New(_)) => terminal,
        _ => false,
    }
}

fn run(
    mut options: Options,
    explicit_signer: bool,
    explicit_site: bool,
) -> std::result::Result<(), CliError> {
    #[cfg(not(target_os = "macos"))]
    if let Command::Session(session::Control::Run {
        no_prompt: true, ..
    }) = options.command
    {
        return Err(input_error(
            "session run --no-prompt is supported on macOS only",
        ));
    }
    if matches!(options.command, Command::Session(session::Control::Check)) {
        session::require_active()?;
    }
    let starting_session = matches!(
        options.command,
        Command::Session(session::Control::Run { .. })
    );
    if session::active()
        && matches!(
            options.command,
            Command::Session(session::Control::Run { .. })
                | Command::Key(_)
                | Command::Init(_)
                | Command::Setup(_)
                | Command::Authority(_)
                | Command::Login
                | Command::Logout
                | Command::Subagent(agent::SubagentCommand::New(_))
                | Command::Secrets(claim_commands::SecretsCommand::Runtime(_))
        )
    {
        return Err(input_error(
            "this command cannot run inside a signing session",
        ));
    }
    if matches!(
        options.command,
        Command::Credentials(lifecycle::Command::Gc)
    ) {
        println!(
            "{}",
            serde_json::json!({"removed": if session::active() { 0 } else { lifecycle::collect(true)? }})
        );
        return Ok(());
    }
    if matches!(
        options.command,
        Command::Credentials(lifecycle::Command::Workspace)
    ) {
        return scope_config::print_workspace(&options);
    }
    if starting_session && init::has_env_credentials() {
        return Err(input_error(
            "signing session requires a native Nostr profile",
        ));
    }
    let supplied_profile = options.profile.clone();
    let mut pointer_credentials = None;
    let pointer = if let Some(path) = options.identity_file.as_deref() {
        if starting_session && path == Path::new("-") {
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
    if let Command::Credentials(lifecycle::Command::Attach { pid }) = options.command {
        lifecycle::attach(options.profile.as_deref(), pid)?;
        return Ok(());
    }
    if matches!(
        options.command,
        Command::ClaimNext { wait: true, .. } | Command::Approvals { wait: true, .. }
    ) {
        lifecycle::attach(options.profile.as_deref(), std::process::id())?;
    }
    if !starting_session
        && !session::active()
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
        if (options.origin.is_none() || options.project.is_none())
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
    let session_target = if matches!(options.command, Command::Session(_)) {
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
            origin.get_or_insert_with(|| profile.origin().to_owned());
            profile.credentials(name, origin.as_deref())
        }
        (_, profile) => Credentials::from_env(profile),
    })();
    execution_trace::identity(identity_clock, &selected, options.project.as_deref());
    let credentials = selected?;
    if let Some(target) = session_target {
        match &options.command {
            Command::Session(session::Control::Check) => {
                return session::check(&target, &credentials);
            }
            Command::Session(session::Control::Run { command, .. }) => {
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
                return session::run(
                    command,
                    session::Launch {
                        profile,
                        supplied_profile: supplied_profile.as_deref(),
                        explicit_selection: explicit_signer,
                        identity_file: options.identity_file.as_deref(),
                        site: options.site.as_deref(),
                        target,
                    },
                    &credentials,
                );
            }
            _ => {
                unreachable!("validated signing session target requires a signing session command")
            }
        }
    }

    if matches!(options.command, Command::Pubkey) {
        let key = credentials.public_key().map_err(input_error)?;
        return writeln!(io::stdout().lock(), "{key}").map_err(failure);
    }
    let origin = origin.ok_or_else(|| input_error("set TIXOLOGY_ORIGIN or use --origin"))?;
    let project = options
        .project
        .ok_or_else(|| input_error("set TIXOLOGY_PROJECT or use --project"))?;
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
    let command = agent::dispatch(options.command, &origin, &project, &credentials)?;
    let Some(command) = command else {
        return Ok(());
    };
    let is_watch = matches!(command, Command::Watch { .. });
    let request = command.request(&credentials).map_err(input_error)?;
    let url = request.url(&origin, &project).map_err(input_error)?;
    if is_watch {
        watch(request, url, &credentials)
    } else {
        send(request, url, &credentials)
    }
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

    use socket2::SockRef;
    use tungstenite::stream::MaybeTlsStream;

    use super::{Duration, configure_watch_keepalive};

    #[test]
    fn watch_configures_tcp_keepalive_on_a_connected_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        assert!(!SockRef::from(&client).keepalive().unwrap());

        let stream = MaybeTlsStream::Plain(client);
        configure_watch_keepalive(&stream).unwrap();
        let MaybeTlsStream::Plain(client) = stream else {
            unreachable!()
        };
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
