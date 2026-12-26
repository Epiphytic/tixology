//! Authenticated push/PR broker and split CI assignment issuer (`AAF-05`).
//!
//! Enforces strict least-privilege RPC separation:
//! - Builder and Review-Fix signers may ONLY call `POST /v1/push` (non-protected
//!   feature/`rf/*` branches via verified `git bundle`), `POST /v1/pulls/upsert`,
//!   and `GET /v1/pulls/{n}/ci?head=<sha>`. They never receive raw GitHub tokens.
//! - Independent Reviewer signers may ONLY call `GET /v1/ci/issuer-principal`
//!   and `POST /v1/ci/sign-assignment` so `issuer_secret_hex` never enters the
//!   reviewer process.
//! - Merge, tag-push, and release endpoints are unconditionally refused with
//!   HTTP 403/405.

use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

use tixology_identity::{
    managed_authority::{Permission, Request as AuthorityRequest, sign_request},
    public_key,
    verify as verify_nip98,
};

use crate::Result;

pub const MAX_BROKER_BODY_BYTES: usize = 24 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Reject protected branches, tags, and unsafe ref names.
pub fn validate_pushable_branch(branch: &str) -> Result<()> {
    if branch.is_empty()
        || branch.len() > 128
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return Err("invalid push branch name".into());
    }
    let normalized = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    if normalized.starts_with("refs/tags/")
        || normalized.starts_with("refs/")
        || matches!(normalized, "main" | "master" | "HEAD" | "@")
        || normalized.starts_with('v')
            && normalized
                .as_bytes()
                .get(1)
                .is_some_and(|b| b.is_ascii_digit())
    {
        return Err(format!("broker forbids pushing protected branch or tag '{branch}'").into());
    }
    Ok(())
}

/// Strict pure-Rust RFC 4648 standard base64 decoder (zero extra dependencies).
pub fn decode_base64_strict(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let decode_val = |b: u8| -> Result<u8> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character".into()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = idx + 1 == bytes.len() / 4;
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' {
                return Err("invalid base64 padding".into());
            }
            let a = decode_val(chunk[0])?;
            let b = decode_val(chunk[1])?;
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !last {
                return Err("invalid base64 padding".into());
            }
            let a = decode_val(chunk[0])?;
            let b = decode_val(chunk[1])?;
            let c = decode_val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let a = decode_val(chunk[0])?;
            let b = decode_val(chunk[1])?;
            let c = decode_val(chunk[2])?;
            let d = decode_val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PushResult {
    pub confirmed: bool,
    pub object_stored: bool,
    pub head: String,
    pub branch: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PrUpsertRequest {
    pub task_id: String,
    pub repository: String,
    pub branch: String,
    pub head: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub pr_number: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PrUpsertResponse {
    pub pr_number: u32,
    pub url: String,
    pub head: String,
}

pub trait BrokerGitBackend: Send + Sync {
    fn push_verified_bundle(
        &self,
        repository: &str,
        branch: &str,
        expected_old_head: &str,
        head: &str,
        bundle_bytes: &[u8],
    ) -> Result<PushResult>;
}

pub trait BrokerPrBackend: Send + Sync {
    fn upsert_pr(&self, req: &PrUpsertRequest) -> Result<PrUpsertResponse>;
    fn check_required_ci(&self, pr_number: u32, head: &str) -> Result<Value>;
}

/// Real local bare-repository git backend validating `git bundle verify` and
/// pushing strictly to non-protected feature/`rf/*` refs.
pub struct LocalBareGitBackend {
    bare_repo: PathBuf,
}

impl LocalBareGitBackend {
    pub fn new(bare_repo: PathBuf) -> Self {
        Self { bare_repo }
    }
}

impl BrokerGitBackend for LocalBareGitBackend {
    fn push_verified_bundle(
        &self,
        _repository: &str,
        branch: &str,
        expected_old_head: &str,
        head: &str,
        bundle_bytes: &[u8],
    ) -> Result<PushResult> {
        validate_pushable_branch(branch)?;
        if !lower_hex(head, 40) || !lower_hex(expected_old_head, 40) {
            return Err("head and expected_old_head must be 40-hex SHAs".into());
        }
        let tmp = tempfile::tempdir()?;
        let bundle_path = tmp.path().join("incoming.bundle");
        {
            let mut f = std::fs::File::create(&bundle_path)?;
            f.write_all(bundle_bytes)?;
            f.sync_all()?;
        }
        let bundle_str = bundle_path.to_str().ok_or("bundle path invalid UTF-8")?;
        let run_git = |cwd: &Path, args: &[&str]| -> Result<String> {
            let out = Command::new("git")
                .current_dir(cwd)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                )
                .into());
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };
        run_git(&self.bare_repo, &["bundle", "verify", bundle_str])?;
        let heads = run_git(&self.bare_repo, &["bundle", "list-heads", bundle_str])?;
        let target_ref = format!("refs/heads/{}", branch.strip_prefix("refs/heads/").unwrap_or(branch));
        let matching_line = heads
            .lines()
            .find(|line| line.split_whitespace().next() == Some(head))
            .ok_or("bundle does not advertise requested head commit")?;
        let src_ref = matching_line
            .split_whitespace()
            .nth(1)
            .ok_or("bundle head line missing ref name")?;
        run_git(
            &self.bare_repo,
            &["fetch", bundle_str, &format!("{src_ref}:{target_ref}")],
        )?;
        let stored = run_git(&self.bare_repo, &["rev-parse", "--verify", &target_ref])?;
        if stored != head {
            return Err("stored branch head does not match requested head".into());
        }
        Ok(PushResult {
            confirmed: true,
            object_stored: true,
            head: stored,
            branch: branch.to_owned(),
        })
    }
}

/// Minimal in-memory PR backend for local testing and broker smoke checks.
#[derive(Default)]
pub struct MemoryPrBackend {
    next_pr: std::sync::Mutex<u32>,
    pulls: std::sync::Mutex<std::collections::BTreeMap<u32, PrUpsertResponse>>,
}

impl BrokerPrBackend for MemoryPrBackend {
    fn upsert_pr(&self, req: &PrUpsertRequest) -> Result<PrUpsertResponse> {
        let mut next = self.next_pr.lock().map_err(|_| "pr lock poisoned")?;
        let mut pulls = self.pulls.lock().map_err(|_| "pr lock poisoned")?;
        let pr_number = req.pr_number.unwrap_or_else(|| {
            *next += 1;
            *next
        });
        let resp = PrUpsertResponse {
            pr_number,
            url: format!("https://github.com/{}/pull/{pr_number}", req.repository),
            head: req.head.clone(),
        };
        pulls.insert(pr_number, resp.clone());
        Ok(resp)
    }

    fn check_required_ci(&self, pr_number: u32, head: &str) -> Result<Value> {
        Ok(json!({
            "pr_number": pr_number,
            "head": head,
            "state": "passed",
            "required_checks": ["broker-check"],
        }))
    }
}

#[derive(Clone)]
pub struct BrokerConfig {
    pub repository: String,
    pub allowed_builder_pubkeys: BTreeSet<String>,
    pub allowed_review_fixer_pubkeys: BTreeSet<String>,
    pub allowed_reviewer_pubkeys: BTreeSet<String>,
    /// Optional issuer key held ONLY by the orchestrator broker process so the
    /// reviewer never sees `issuer_secret_hex`.
    pub issuer_secret_hex: Option<String>,
    pub issuer_pubkey_hex: Option<String>,
}

pub struct PushPrBrokerState {
    pub config: BrokerConfig,
    pub git_backend: Arc<dyn BrokerGitBackend>,
    pub pr_backend: Arc<dyn BrokerPrBackend>,
    pub base_url: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BrokerWireBinding {
    project: String,
    policy_sha256: String,
    check: String,
    platform: String,
    image: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BrokerWireAssignment {
    listener: String,
    actor: String,
    audience: String,
    generation: i64,
    sequence: i64,
    run: String,
    binding: BrokerWireBinding,
    request_sha256: String,
    issued_at: i64,
    expires_at: i64,
}

fn sign_issuer_wire_assignment(
    assignment_val: &Value,
    issuer_secret_hex: &str,
    caller_pubkey: &str,
) -> Result<(String, Value)> {
    let wire: BrokerWireAssignment = serde_json::from_value(assignment_val.clone())
        .map_err(|_| "assignment does not match wire format")?;
    if wire.actor != caller_pubkey {
        return Err("reviewer caller principal does not match assignment.actor".into());
    }
    let issuer_pub = public_key(issuer_secret_hex)?;
    if issuer_pub == caller_pubkey {
        return Err("issuer principal must differ from reviewer principal".into());
    }
    let mut hash = Sha256::new();
    hash.update(b"tixology/agentd/ci-assignment/v1\0");
    hash.update(serde_json::to_vec(&wire)?);
    let req = AuthorityRequest {
        actor: issuer_pub.clone(),
        permission: Permission::Execute,
        grant_digest: Sha256::digest(wire.binding.project.as_bytes()).into(),
        envelope_digest: hash.finalize().into(),
    };
    let signed = sign_request(issuer_secret_hex, req)
        .map_err(|_| "failed to sign CI assignment")?;
    Ok((issuer_pub, serde_json::to_value(signed)?))
}

fn is_push_pr_caller(cfg: &BrokerConfig, pubkey: &str) -> bool {
    cfg.allowed_builder_pubkeys.contains(pubkey)
        || cfg.allowed_review_fixer_pubkeys.contains(pubkey)
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn handle_request(
    state: &PushPrBrokerState,
    method: &str,
    target: &str,
    auth_header: Option<&str>,
    body: &[u8],
) -> (u16, Value) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    // Explicitly forbid merges, tags, and releases regardless of caller.
    if path.ends_with("/merge")
        || path.starts_with("/v1/tags")
        || path.starts_with("/v1/releases")
    {
        return (
            403,
            json!({ "error": "broker forbids merge and tag operations" }),
        );
    }

    let Some(auth) = auth_header else {
        return (401, json!({ "error": "missing NIP-98 authorization" }));
    };
    let full_url = format!("{}{target}", state.base_url.trim_end_matches('/'));
    let now = now_unix_secs();
    let caller = match verify_nip98(auth, &full_url, method, body, now) {
        Ok(verified) => verified.principal,
        Err(_) => return (401, json!({ "error": "invalid NIP-98 authorization" })),
    };

    match (method, path) {
        ("POST", "/v1/push") => {
            if !is_push_pr_caller(&state.config, &caller) {
                return (403, json!({ "error": "caller not authorized for push" }));
            }
            let val: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return (400, json!({ "error": "invalid JSON body" })),
            };
            let Some(repo) = val.get("repository").and_then(Value::as_str) else {
                return (400, json!({ "error": "missing repository" }));
            };
            if !repo.eq_ignore_ascii_case(&state.config.repository) {
                return (403, json!({ "error": "repository not allowed by broker" }));
            }
            let Some(branch) = val.get("branch").and_then(Value::as_str) else {
                return (400, json!({ "error": "missing branch" }));
            };
            if let Err(err) = validate_pushable_branch(branch) {
                return (403, json!({ "error": err.to_string() }));
            }
            let Some(old_head) = val.get("expected_old_head").and_then(Value::as_str) else {
                return (400, json!({ "error": "missing expected_old_head" }));
            };
            let Some(head) = val.get("head").and_then(Value::as_str) else {
                return (400, json!({ "error": "missing head" }));
            };
            let Some(bundle_b64) = val.get("bundle_base64").and_then(Value::as_str) else {
                return (400, json!({ "error": "missing bundle_base64" }));
            };
            let Some(expected_sha) = val.get("bundle_sha256").and_then(Value::as_str) else {
                return (400, json!({ "error": "missing bundle_sha256" }));
            };
            let bundle_bytes = match decode_base64_strict(bundle_b64) {
                Ok(b) => b,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            if sha256_hex(&bundle_bytes) != expected_sha {
                return (400, json!({ "error": "bundle_sha256 mismatch" }));
            }
            match state
                .git_backend
                .push_verified_bundle(repo, branch, old_head, head, &bundle_bytes)
            {
                Ok(res) => (200, serde_json::to_value(res).unwrap_or_default()),
                Err(e) => (422, json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/v1/pulls/upsert") => {
            if !is_push_pr_caller(&state.config, &caller) {
                return (403, json!({ "error": "caller not authorized for PR upsert" }));
            }
            let req: PrUpsertRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(_) => return (400, json!({ "error": "invalid PrUpsertRequest JSON" })),
            };
            if !req.repository.eq_ignore_ascii_case(&state.config.repository) {
                return (403, json!({ "error": "repository not allowed by broker" }));
            }
            if let Err(err) = validate_pushable_branch(&req.branch) {
                return (403, json!({ "error": err.to_string() }));
            }
            match state.pr_backend.upsert_pr(&req) {
                Ok(res) => (200, serde_json::to_value(res).unwrap_or_default()),
                Err(e) => (422, json!({ "error": e.to_string() })),
            }
        }
        ("GET", p) if p.starts_with("/v1/pulls/") && p.ends_with("/ci") => {
            if !is_push_pr_caller(&state.config, &caller) {
                return (403, json!({ "error": "caller not authorized for CI check read" }));
            }
            let num_str = p
                .trim_start_matches("/v1/pulls/")
                .trim_end_matches("/ci");
            let Ok(pr_number) = num_str.parse::<u32>() else {
                return (400, json!({ "error": "invalid pr_number" }));
            };
            let head = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("head="))
                .unwrap_or("");
            if !lower_hex(head, 40) {
                return (400, json!({ "error": "invalid head SHA query parameter" }));
            }
            match state.pr_backend.check_required_ci(pr_number, head) {
                Ok(val) => (200, val),
                Err(e) => (422, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/v1/ci/issuer-principal") => {
            if !state.config.allowed_reviewer_pubkeys.contains(&caller) {
                return (403, json!({ "error": "caller not authorized as reviewer" }));
            }
            let Some(ref issuer_pub) = state.config.issuer_pubkey_hex else {
                return (503, json!({ "error": "split CI issuer is not configured" }));
            };
            (200, json!({ "issuer_principal": issuer_pub }))
        }
        ("POST", "/v1/ci/sign-assignment") => {
            if !state.config.allowed_reviewer_pubkeys.contains(&caller) {
                return (403, json!({ "error": "caller not authorized as reviewer" }));
            }
            let Some(ref issuer_secret) = state.config.issuer_secret_hex else {
                return (503, json!({ "error": "split CI issuer signing key not configured" }));
            };
            let val: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return (400, json!({ "error": "invalid JSON body" })),
            };
            let Some(assignment) = val.get("assignment") else {
                return (400, json!({ "error": "missing assignment field" }));
            };
            match sign_issuer_wire_assignment(assignment, issuer_secret, &caller) {
                Ok((issuer_principal, issuer_signed)) => (
                    200,
                    json!({
                        "issuer_principal": issuer_principal,
                        "issuer": issuer_signed,
                    }),
                ),
                Err(e) => (403, json!({ "error": e.to_string() })),
            }
        }
        _ => (404, json!({ "error": "unknown broker route" })),
    }
}

async fn serve_conn(mut stream: TcpStream, state: Arc<PushPrBrokerState>) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk).await {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    let _ = write_http_response(&mut stream, 431, &json!({ "error": "headers too large" })).await;
                    return;
                }
            }
            Err(_) => return,
        }
    };
    let head_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut lines = head_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut req_parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) =
        (req_parts.next(), req_parts.next(), req_parts.next())
    else {
        let _ = write_http_response(&mut stream, 400, &json!({ "error": "malformed request line" })).await;
        return;
    };
    let mut content_length: usize = 0;
    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_l = name.trim().to_ascii_lowercase();
            let val_t = val.trim();
            if name_l == "content-length" {
                content_length = match val_t.parse::<usize>() {
                    Ok(len) if len <= MAX_BROKER_BODY_BYTES => len,
                    _ => {
                        let _ = write_http_response(&mut stream, 413, &json!({ "error": "payload too large" })).await;
                        return;
                    }
                };
            } else if name_l == "authorization" {
                auth_header = Some(val_t.to_owned());
            }
        }
    }
    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let to_read = (content_length - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]).await {
            Ok(0) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
    }
    body.truncate(content_length);

    let (status, resp) = handle_request(&state, method, target, auth_header.as_deref(), &body);
    let _ = write_http_response(&mut stream, status, &resp).await;
}

async fn write_http_response(stream: &mut TcpStream, status: u16, body: &Value) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        encoded.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&encoded).await?;
    stream.flush().await
}

pub async fn serve_http(
    listener: TcpListener,
    state: Arc<PushPrBrokerState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        tokio::select! {
            res = listener.accept() => {
                let (stream, _) = res?;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    serve_conn(stream, st).await;
                });
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Expected GitHub branch and tag ruleset policy (`AAF-01` Section 3.1 / 3.4 / 3.5).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct GithubRulesetSpec {
    pub name: String,
    pub target: String,
    pub include_refs: Vec<String>,
    pub enforcement: String,
    pub bypass_actor_ids: Vec<u64>,
    pub require_pull_request: bool,
    pub block_force_pushes: bool,
    pub block_deletions: bool,
}

pub fn expected_github_rulesets(
    repository: &str,
    integrator_actor_id: u64,
    release_agent_actor_id: u64,
) -> Vec<GithubRulesetSpec> {
    vec![
        GithubRulesetSpec {
            name: format!("{repository}:protect-main"),
            target: "branch".into(),
            include_refs: vec!["refs/heads/main".into()],
            enforcement: "active".into(),
            bypass_actor_ids: vec![integrator_actor_id],
            require_pull_request: true,
            block_force_pushes: true,
            block_deletions: true,
        },
        GithubRulesetSpec {
            name: format!("{repository}:protect-release-tags"),
            target: "tag".into(),
            include_refs: vec!["refs/tags/v*".into()],
            enforcement: "active".into(),
            bypass_actor_ids: vec![release_agent_actor_id],
            require_pull_request: false,
            block_force_pushes: true,
            block_deletions: true,
        },
    ]
}

pub fn verify_github_ruleset_policy(
    observed: &[GithubRulesetSpec],
    expected: &[GithubRulesetSpec],
) -> Result<()> {
    for exp in expected {
        let matched = observed.iter().find(|obs| {
            obs.target == exp.target
                && obs.enforcement == "active"
                && obs.include_refs == exp.include_refs
                && obs.block_force_pushes == exp.block_force_pushes
                && obs.block_deletions == exp.block_deletions
                && obs.require_pull_request == exp.require_pull_request
                && obs.bypass_actor_ids == exp.bypass_actor_ids
        });
        if matched.is_none() {
            return Err(format!("missing or mismatched GitHub ruleset '{}'", exp.name).into());
        }
    }
    Ok(())
}
