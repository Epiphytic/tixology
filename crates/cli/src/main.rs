use std::{
    env,
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use tixology::validate_id;
use tixology_identity::{public_key, sign};
use ureq::{
    Agent,
    http::{
        self, Method,
        header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    },
};
use url::Url;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "tixology",
    about = "Send signed requests to a Tixology project"
)]
struct Options {
    /// Public HTTP(S) origin of the local server or Worker
    #[arg(long, global = true, env = "TIXOLOGY_ORIGIN")]
    origin: Option<String>,
    /// Project ID
    #[arg(long, global = true, env = "TIXOLOGY_PROJECT")]
    project: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the public key for TIXOLOGY_SECRET_KEY
    Pubkey,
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
    /// Claim the next available task
    ClaimNext {
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        lease_seconds: u64,
    },
    /// Claim a particular task
    Claim {
        id: String,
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
        /// Read the token from a file or standard input (-), overriding TIXOLOGY_LEASE_TOKEN
        #[arg(long, value_name = "FILE")]
        token_file: Option<std::path::PathBuf>,
    },
    /// Assign a task to a new public key
    Reassign { id: String, assignee: String },
}

struct Request {
    method: Method,
    route: String,
    body: Option<Vec<u8>>,
}

impl Request {
    fn new(method: Method, route: impl Into<String>, body: Option<Vec<u8>>) -> Self {
        Self {
            method,
            route: route.into(),
            body,
        }
    }

    fn post(route: impl Into<String>, body: Value) -> Self {
        Self::new(Method::POST, route, Some(body.to_string().into_bytes()))
    }

    fn url(&self, origin: &str, project: &str) -> Result<Url> {
        validate_id(project)?;
        let origin = origin.strip_suffix('/').unwrap_or(origin);
        let parsed = Url::parse(origin).map_err(|_| "expected an HTTP(S) origin")?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.origin().ascii_serialization() != origin
        {
            return Err("expected a canonical HTTP(S) origin with no credentials or path".into());
        }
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
    fn request(self, secret: &str) -> Result<Request> {
        Ok(match self {
            Self::Pubkey => unreachable!("pubkey does not use HTTP"),
            Self::Bootstrap { recipient } => {
                let recipient = match recipient {
                    Some(recipient) => recipient,
                    None => public_key(secret)?,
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
                        if !path.starts_with("/task/")
                            || !path.ends_with('/')
                            || path.len() > 1024
                            || path.contains("//")
                            || !path.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'/' | b'_' | b'-'))
                        {
                            return Err("--after requires a canonical /task/ path".into());
                        }
                        format!("/tasks/ready?after={path}")
                    }
                    None => "/tasks/ready".into(),
                };
                Request::new(Method::GET, route, None)
            }
            Self::ClaimNext { lease_seconds } => {
                Request::post("/tasks/claim-next", lease_body(None, Some(lease_seconds)))
            }
            Self::Claim { id, lease_seconds } => {
                validate_id(&id)?;
                Request::post(
                    format!("/tasks/{id}/claim"),
                    lease_body(None, Some(lease_seconds)),
                )
            }
            Self::Heartbeat {
                id,
                token_file,
                lease_seconds,
            } => {
                validate_id(&id)?;
                let token = read_token(token_file.as_deref())?;
                Request::post(
                    format!("/tasks/{id}/heartbeat"),
                    lease_body(Some(&token), Some(lease_seconds)),
                )
            }
            Self::Complete { id, token_file } => {
                validate_id(&id)?;
                let token = read_token(token_file.as_deref())?;
                Request::post(
                    format!("/tasks/{id}/complete"),
                    lease_body(Some(&token), None),
                )
            }
            Self::Reassign { id, assignee } => {
                validate_id(&id)?;
                Request::post(
                    format!("/tasks/{id}/reassign"),
                    json!({ "assignee": assignee }),
                )
            }
        })
    }
}

fn read_input(file: &Path) -> Result<Vec<u8>> {
    const MAX_BODY: u64 = 64 * 1024;
    let source: Box<dyn Read> = if file == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(file)?)
    };
    let mut data = Vec::new();
    source.take(MAX_BODY + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BODY {
        return Err("input exceeds 64 KiB".into());
    }
    Ok(data)
}

fn read_json(file: &Path) -> Result<Vec<u8>> {
    let body = read_input(file)?;
    serde_json::from_slice::<Value>(&body).map_err(|error| {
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
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("lease token is empty".into());
    }
    Ok(Zeroizing::new(trimmed.into()))
}

fn lease_body(token: Option<&str>, lease_seconds: Option<u64>) -> Value {
    let mut body = json!({});
    if let Some(token) = token {
        body["token"] = json!(token);
    }
    if let Some(seconds) = lease_seconds {
        body["lease_seconds"] = json!(seconds);
    }
    body
}

fn send(request: Request, url: Url, secret: &str) -> Result<()> {
    let agent = Agent::new_with_config(
        Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build(),
    );
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| "could not generate a request nonce")?;
    let authorization = sign(
        secret,
        url.as_str(),
        request.method.as_str(),
        request.body.as_deref().unwrap_or_default(),
        now,
        &hex::encode(nonce),
    )?;
    let mut authorization = HeaderValue::from_str(&authorization)?;
    authorization.set_sensitive(true);

    let outgoing = http::Request::builder()
        .method(request.method)
        .uri(url.as_str())
        .header(AUTHORIZATION, authorization);
    let mut response = match request.body {
        Some(body) => agent.run(
            outgoing
                .header(CONTENT_TYPE, "application/json")
                .body(body)?,
        )?,
        None => agent.run(outgoing.body(())?)?,
    };
    let status = response.status();
    let body = response.body_mut().read_to_vec()?;
    if !status.is_success() {
        return if body.is_empty() {
            Err(format!("HTTP {status}").into())
        } else {
            Err(format!("HTTP {status}\n{}", String::from_utf8_lossy(&body)).into())
        };
    }
    if !body.is_empty() {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&body)?;
        if !body.ends_with(b"\n") {
            stdout.write_all(b"\n")?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let options = Options::parse();
    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, error)) => {
            eprintln!("tixology: {error}");
            ExitCode::from(code)
        }
    }
}

fn run(options: Options) -> std::result::Result<(), (u8, Box<dyn Error>)> {
    let input_error = |error| (2, error);
    let secret = Zeroizing::new(env::var("TIXOLOGY_SECRET_KEY").map_err(|_| {
        input_error("set TIXOLOGY_SECRET_KEY to the 32-byte hex Nostr secret key".into())
    })?);
    if matches!(options.command, Command::Pubkey) {
        let key = public_key(&secret).map_err(|error| input_error(error.into()))?;
        writeln!(io::stdout().lock(), "{key}").map_err(|error| (1, error.into()))?;
        return Ok(());
    }
    let origin = options
        .origin
        .ok_or_else(|| input_error("set TIXOLOGY_ORIGIN or use --origin".into()))?;
    let project = options
        .project
        .ok_or_else(|| input_error("set TIXOLOGY_PROJECT or use --project".into()))?;
    let request = options.command.request(&secret).map_err(input_error)?;
    let url = request.url(&origin, &project).map_err(input_error)?;
    send(request, url, &secret).map_err(|error| (1, error))
}
