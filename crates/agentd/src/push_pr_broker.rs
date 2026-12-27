//! Authenticated push/PR broker and split CI assignment issuer (`AAF-05`).
//!
//! Enforces strict least-privilege RPC separation:
//! - Builder and Review-Fix signers may ONLY call `POST /v1/push` (strictly
//!   `work/<ticket>` or `rf/<ticket>` branches via verified single-ref
//!   `git bundle` without tags, symlinks, submodules, or force-pushes),
//!   `POST /v1/pulls/upsert`, and `GET /v1/pulls/{n}/ci?head=<sha>`.
//!   They never receive raw GitHub tokens.
//! - Independent Reviewer signers may ONLY call `GET /v1/ci/issuer-principal`
//!   and `POST /v1/ci/sign-assignment` so `issuer_secret_hex` never enters the
//!   reviewer process. Before signing, the broker fetches the pending
//!   assignment from Tix and verifies exact field equality and bounds.
//! - Merge, tag-push, and release endpoints are unconditionally refused with
//!   HTTP 403.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::timeout,
};

use tixology_identity::{
    managed_authority::{Permission, Request as AuthorityRequest, sign_request},
    public_key, verify as verify_nip98,
};

use crate::Result;

pub const MAX_BROKER_BODY_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_UNAUTH_OR_NON_PUSH_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;
pub const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(15);
pub const GIT_CMD_TIMEOUT: Duration = Duration::from_secs(30);
/// Strictly shorter than the 35s request timeout so hanging upstream pushes
/// are killed, askpass dirs cleaned up, and local refs rolled back before 504 (**V2-6**).
pub const UPSTREAM_PUSH_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_ASSIGNMENT_TTL_MS: i64 = 3_600_000;
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;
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

fn zero_sha() -> String {
    "0".repeat(40)
}

/// Extract the ticket identifier from a permitted branch name
/// (`work/<ticket>[/...]` or `rf/<ticket>[/...]`), rejecting protected branches,
/// tags, case variants (e.g. `Main` on macOS), and unsafe ref names.
pub fn extract_branch_ticket(branch: &str) -> Result<String> {
    if branch.is_empty()
        || branch.len() > 128
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        return Err("invalid push branch name".into());
    }
    let normalized = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    let lower = normalized.to_ascii_lowercase();
    if lower.starts_with("refs/")
        || matches!(lower.as_str(), "main" | "master" | "head" | "@")
        || lower.starts_with("release/")
        || (lower.starts_with('v') && lower.as_bytes().get(1).is_some_and(|b| b.is_ascii_digit()))
    {
        return Err(format!("broker forbids pushing protected branch or tag '{branch}'").into());
    }
    let rest = if let Some(r) = normalized.strip_prefix("work/") {
        r
    } else if let Some(r) = normalized.strip_prefix("rf/") {
        r
    } else {
        return Err(format!(
            "broker only permits branches under 'work/<ticket>' or 'rf/<ticket>', got '{branch}'"
        )
        .into());
    };
    let ticket = rest.split('/').next().unwrap_or("");
    if ticket.is_empty()
        || ticket.len() > 128
        || !ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || ticket.contains("..")
    {
        return Err(format!("invalid ticket segment in branch '{branch}'").into());
    }
    Ok(ticket.to_owned())
}

/// Reject protected branches, tags, case variants, and anything outside
/// `work/<ticket>` or `rf/<ticket>`.
pub fn validate_pushable_branch(branch: &str) -> Result<()> {
    extract_branch_ticket(branch).map(|_| ())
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
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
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
    pub upstream_pushed: bool,
    pub head: String,
    pub branch: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PullMetadata {
    pub pr_number: u32,
    pub state: String,
    pub head_repo_full_name: Option<String>,
    pub head_ref: String,
    pub head_sha: String,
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

/// Optional hook forwarding a verified local commit to an upstream bare repo
/// or GitHub HTTPS remote with `--no-tags` (**V2-6**).
pub trait UpstreamGitPusher: Send + Sync {
    fn push_upstream(&self, local_bare_repo: &Path, target_ref: &str, head: &str) -> Result<()>;
}

pub trait BrokerPrBackend: Send + Sync {
    fn get_pull(&self, pr_number: u32) -> Result<PullMetadata>;
    fn upsert_pr(&self, req: &PrUpsertRequest) -> Result<PrUpsertResponse>;
    fn check_required_ci(&self, pr_number: u32, head: &str) -> Result<Value>;
}

/// Fail-closed default PR backend used when no GitHub token is configured.
pub struct UnconfiguredPrBackend;

impl BrokerPrBackend for UnconfiguredPrBackend {
    fn get_pull(&self, _pr_number: u32) -> Result<PullMetadata> {
        Err("broker_github_backend_unconfigured: configure --github-token-file".into())
    }

    fn upsert_pr(&self, _req: &PrUpsertRequest) -> Result<PrUpsertResponse> {
        Err("broker_github_backend_unconfigured: configure --github-token-file".into())
    }

    fn check_required_ci(&self, _pr_number: u32, _head: &str) -> Result<Value> {
        Err("broker_github_backend_unconfigured: configure --github-token-file".into())
    }
}

/// Source used by the split CI issuer to fetch the authoritative pending
/// assignment from Tix before applying the issuer signature (**B5**).
pub trait PendingAssignmentSource: Send + Sync {
    fn fetch_pending_assignment(
        &self,
        project: &str,
        listener_pubkey: &str,
        run: &str,
    ) -> Result<Value>;
}

/// Authorizes that a caller pubkey owns the active slot/task corresponding to a
/// branch (**B2**).
pub trait BranchOwnershipAuthorizer: Send + Sync {
    fn authorize_branch(&self, caller_pubkey: &str, ticket: &str, branch: &str) -> Result<()>;
}

/// Default authorizer backed by `FleetOrchestratorLedger`:
/// - For builder callers, requires an active (non-revoked, non-quarantined) slot
///   assigned to `ticket` whose `signer_pubkey == caller_pubkey`.
/// - For review-fixer callers, allows `rf/<ticket>` or `work/<ticket>` as long
///   as no other active builder slot currently holds `ticket`.
pub struct LedgerBranchAuthorizer {
    ledger_dir: PathBuf,
    review_fixer_pubkeys: BTreeSet<String>,
}

impl LedgerBranchAuthorizer {
    pub fn new(ledger_dir: PathBuf, review_fixer_pubkeys: BTreeSet<String>) -> Self {
        Self {
            ledger_dir,
            review_fixer_pubkeys,
        }
    }
}

impl BranchOwnershipAuthorizer for LedgerBranchAuthorizer {
    fn authorize_branch(&self, caller_pubkey: &str, ticket: &str, _branch: &str) -> Result<()> {
        let ledger = crate::fleet_orchestrator::FleetOrchestratorLedger::open(&self.ledger_dir)?;
        let owner_match = ledger.slots().values().any(|s| {
            s.signer_pubkey == caller_pubkey
                && s.state == crate::fleet_orchestrator::SlotState::Active
                && s.task_id.as_deref() == Some(ticket)
        });
        if owner_match {
            return Ok(());
        }
        if self.review_fixer_pubkeys.contains(caller_pubkey) {
            let held_by_other_builder = ledger.slots().values().any(|s| {
                s.state == crate::fleet_orchestrator::SlotState::Active
                    && s.role == "builder"
                    && s.task_id.as_deref() == Some(ticket)
                    && s.signer_pubkey != caller_pubkey
            });
            if !held_by_other_builder {
                return Ok(());
            }
        }
        Err(format!("caller is not authorized as active owner of ticket '{ticket}'").into())
    }
}

fn run_git_with_timeout(cwd: &Path, args: &[&str], limit: Duration) -> Result<String> {
    use std::io::Read;
    let mut child = Command::new("git")
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // V2-1: Drain stdout and stderr concurrently on reader threads so large
    // outputs (e.g. >64 KiB `ls-tree -r -z`) never deadlock on pipe buffers.
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(format!(
                "git {} timed out after {}s",
                args.join(" "),
                limit.as_secs()
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

struct QuarantineRefGuard<'a> {
    bare_repo: &'a Path,
    ref_name: String,
}

impl Drop for QuarantineRefGuard<'_> {
    fn drop(&mut self) {
        let _ = run_git_with_timeout(
            self.bare_repo,
            &["update-ref", "-d", &self.ref_name],
            Duration::from_secs(5),
        );
    }
}

/// Real local bare-repository git backend enforcing:
/// - **B1**: `--no-tags`, strict single-head non-tag non-`+` bundle header.
/// - **B2**: fetch into temporary quarantine ref, verify SHA, fast-forward check,
///   atomic `git update-ref <target> <new> <expected_old>`.
/// - **B3**: case-insensitive protected check + `work/<ticket>` / `rf/<ticket>` allowlist.
/// - **S9**: reject empty/no-op pushes, symlinks (`120000`), and submodules (`160000`).
/// - **V2-6**: optional upstream mirroring via `UpstreamGitPusher` with rollback on failure.
pub struct LocalBareGitBackend {
    bare_repo: PathBuf,
    upstream_pusher: Option<Arc<dyn UpstreamGitPusher>>,
}

impl LocalBareGitBackend {
    pub fn new(bare_repo: PathBuf) -> Self {
        Self {
            bare_repo,
            upstream_pusher: None,
        }
    }

    pub fn with_upstream_pusher(mut self, pusher: Arc<dyn UpstreamGitPusher>) -> Self {
        self.upstream_pusher = Some(pusher);
        self
    }
}

/// Pushes a verified branch ref from the broker bare repo to a local bare
/// remote or HTTPS URL with `--no-tags`. Token custody (if any) uses an
/// ephemeral `0700` `GIT_ASKPASS` script so the secret never enters argv, URLs,
/// or logs (**V2-6**).
/// Zeroizing wrapper for secret strings inside `tixology-agentd` (**S7**).
/// Scrubs heap bytes on drop without adding a crate dependency to `agentd`.
pub struct ZeroizingSecret(String);

impl ZeroizingSecret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Clone for ZeroizingSecret {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        // SAFETY: self.0 is uniquely owned on Drop; volatile writes prevent DCE.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

pub struct GitUpstreamPusher {
    remote_url: String,
    token: Option<ZeroizingSecret>,
    timeout: Duration,
}

impl GitUpstreamPusher {
    pub fn new(remote_url: String, token: Option<ZeroizingSecret>) -> Self {
        Self {
            remote_url,
            token,
            timeout: UPSTREAM_PUSH_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl UpstreamGitPusher for GitUpstreamPusher {
    fn push_upstream(&self, local_bare_repo: &Path, target_ref: &str, head: &str) -> Result<()> {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;

        let tmp_guard = tempfile::Builder::new().prefix("tix-askpass-").tempdir()?;
        std::fs::set_permissions(tmp_guard.path(), std::fs::Permissions::from_mode(0o700))?;
        let mut cmd = Command::new("git");
        cmd.current_dir(local_bare_repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        if let Some(ref tok) = self.token {
            let askpass = tmp_guard.path().join("askpass.sh");
            std::fs::write(
                &askpass,
                "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' 'x-access-token' ;;\n  *) printf '%s\\n' \"$TIX_BROKER_GH_TOKEN\" ;;\nesac\n",
            )?;
            std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700))?;
            cmd.env("GIT_ASKPASS", &askpass)
                .env("TIX_BROKER_GH_TOKEN", tok.as_str());
        }
        let refspec = format!("{head}:{target_ref}");
        let mut child = cmd
            .args([
                "push",
                "--no-tags",
                "--porcelain",
                &self.remote_url,
                &refspec,
            ])
            .spawn()?;
        let pgid = child.id() as i32;
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let stdout_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut out) = stdout_pipe {
                let _ = out.read_to_end(&mut buf);
            }
            buf
        });
        let stderr_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut err) = stderr_pipe {
                let _ = err.read_to_end(&mut buf);
            }
            buf
        });
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                // Kill the entire process group (git + receive-pack/hooks/askpass).
                // SAFETY: pgid is a positive PID of a child process spawned with process_group(0).
                if pgid > 0 {
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                drop(tmp_guard);
                return Err(format!(
                    "upstream git push timed out after {}s",
                    self.timeout.as_secs()
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();
        if !status.success() {
            return Err(format!(
                "upstream git push failed: {}",
                String::from_utf8_lossy(&stderr).trim()
            )
            .into());
        }
        Ok(())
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
        // S9: Reject empty/no-op pushes.
        if head == expected_old_head {
            return Err("empty/no-op push rejected (head == expected_old_head)".into());
        }
        let tmp = tempfile::tempdir()?;
        let bundle_path = tmp.path().join("incoming.bundle");
        {
            let mut f = std::fs::File::create(&bundle_path)?;
            f.write_all(bundle_bytes)?;
            f.sync_all()?;
        }
        let bundle_str = bundle_path.to_str().ok_or("bundle path invalid UTF-8")?;

        run_git_with_timeout(
            &self.bare_repo,
            &["bundle", "verify", bundle_str],
            GIT_CMD_TIMEOUT,
        )?;

        // B1: Bundle must advertise EXACTLY ONE non-tag, non-force head matching `head`.
        let heads_raw = run_git_with_timeout(
            &self.bare_repo,
            &["bundle", "list-heads", bundle_str],
            GIT_CMD_TIMEOUT,
        )?;
        let head_lines: Vec<&str> = heads_raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if head_lines.len() != 1 {
            return Err(format!(
                "bundle must advertise exactly one ref, found {}",
                head_lines.len()
            )
            .into());
        }
        let parts: Vec<&str> = head_lines[0].split_whitespace().collect();
        if parts.len() != 2 {
            return Err("malformed bundle list-heads line".into());
        }
        let (advertised_sha, src_ref) = (parts[0], parts[1]);
        if advertised_sha != head {
            return Err("bundle advertised commit does not match requested head".into());
        }
        if src_ref.starts_with('+') {
            return Err("bundle ref must not carry '+' force-push prefix".into());
        }
        let src_lower = src_ref.to_ascii_lowercase();
        if src_lower.starts_with("refs/tags/")
            || matches!(
                src_lower.as_str(),
                "refs/heads/main" | "refs/heads/master" | "main" | "master"
            )
            || src_lower.starts_with("refs/heads/release/")
        {
            return Err(format!("bundle advertises forbidden ref '{src_ref}'").into());
        }

        // B2: Fetch with --no-tags into a unique quarantine ref, never directly into target.
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let quarantine_ref = format!("refs/tix-quarantine/{nonce}");
        let _guard = QuarantineRefGuard {
            bare_repo: &self.bare_repo,
            ref_name: quarantine_ref.clone(),
        };
        let refspec = format!("{src_ref}:{quarantine_ref}");
        run_git_with_timeout(
            &self.bare_repo,
            &["fetch", "--no-tags", bundle_str, &refspec],
            GIT_CMD_TIMEOUT,
        )?;
        let fetched = run_git_with_timeout(
            &self.bare_repo,
            &["rev-parse", "--verify", &quarantine_ref],
            GIT_CMD_TIMEOUT,
        )?
        .trim()
        .to_owned();
        if fetched != head {
            return Err("fetched quarantine commit does not match requested head".into());
        }

        // S9: Inspect tree contents for forbidden symlinks (120000) or submodules (160000).
        let tree_listing = run_git_with_timeout(
            &self.bare_repo,
            &["ls-tree", "-r", "-z", head],
            GIT_CMD_TIMEOUT,
        )?;
        for entry in tree_listing.split('\0').filter(|e| !e.is_empty()) {
            let mode = entry.split_whitespace().next().unwrap_or("");
            if mode == "120000" {
                return Err("bundle rejected: contains forbidden symlink (mode 120000)".into());
            }
            if mode == "160000" {
                return Err(
                    "bundle rejected: contains forbidden submodule/gitlink (mode 160000)".into(),
                );
            }
        }

        // B2: Enforce fast-forward when updating an existing ref.
        if expected_old_head != zero_sha() {
            let is_anc = Command::new("git")
                .current_dir(&self.bare_repo)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["merge-base", "--is-ancestor", expected_old_head, head])
                .status()?;
            if !is_anc.success() {
                return Err("non-fast-forward push rejected".into());
            }
        }

        // B2: Atomic compare-and-swap ref update using expected_old_head.
        let target_ref = format!(
            "refs/heads/{}",
            branch.strip_prefix("refs/heads/").unwrap_or(branch)
        );
        run_git_with_timeout(
            &self.bare_repo,
            &["update-ref", &target_ref, head, expected_old_head],
            GIT_CMD_TIMEOUT,
        )?;
        let stored = run_git_with_timeout(
            &self.bare_repo,
            &["rev-parse", "--verify", &target_ref],
            GIT_CMD_TIMEOUT,
        )?
        .trim()
        .to_owned();
        if stored != head {
            return Err("stored branch head does not match requested head".into());
        }
        let mut upstream_pushed = false;
        if let Some(ref pusher) = self.upstream_pusher {
            if let Err(err) = pusher.push_upstream(&self.bare_repo, &target_ref, head) {
                let rollback_args: Vec<&str> = if expected_old_head == zero_sha() {
                    vec!["update-ref", "-d", &target_ref, head]
                } else {
                    vec!["update-ref", &target_ref, expected_old_head, head]
                };
                let _ =
                    run_git_with_timeout(&self.bare_repo, &rollback_args, Duration::from_secs(5));
                return Err(err);
            }
            upstream_pushed = true;
        }
        Ok(PushResult {
            confirmed: true,
            object_stored: true,
            upstream_pushed,
            head: stored,
            branch: branch.to_owned(),
        })
    }
}

/// Test-only in-memory PR backend (never compiled into production CLI binary).
#[cfg(test)]
#[derive(Default)]
pub struct MemoryPrBackend {
    next_pr: Mutex<u32>,
    pulls: Mutex<BTreeMap<u32, PullMetadata>>,
}

#[cfg(test)]
impl BrokerPrBackend for MemoryPrBackend {
    fn get_pull(&self, pr_number: u32) -> Result<PullMetadata> {
        let pulls = self.pulls.lock().map_err(|_| "pr lock poisoned")?;
        pulls
            .get(&pr_number)
            .cloned()
            .ok_or_else(|| "PR not found".into())
    }

    fn upsert_pr(&self, req: &PrUpsertRequest) -> Result<PrUpsertResponse> {
        let mut next = self.next_pr.lock().map_err(|_| "pr lock poisoned")?;
        let mut pulls = self.pulls.lock().map_err(|_| "pr lock poisoned")?;
        let pr_number = req.pr_number.unwrap_or_else(|| {
            *next += 1;
            *next
        });
        pulls.insert(
            pr_number,
            PullMetadata {
                pr_number,
                state: "open".into(),
                head_repo_full_name: Some(req.repository.clone()),
                head_ref: req.branch.clone(),
                head_sha: req.head.clone(),
            },
        );
        Ok(PrUpsertResponse {
            pr_number,
            url: format!("https://github.com/{}/pull/{pr_number}", req.repository),
            head: req.head.clone(),
        })
    }

    fn check_required_ci(&self, pr_number: u32, head: &str) -> Result<Value> {
        Ok(json!({
            "pr_number": pr_number,
            "head": head,
            "state": "pending",
            "required_checks": [],
        }))
    }
}

/// Bounded NIP-98 event-ID replay cache (**S5**).
#[derive(Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<String, i64>>,
}

impl ReplayCache {
    pub fn check_and_record(&self, event_id: &str, valid_until: i64, now: i64) -> Result<()> {
        let mut map = self.seen.lock().map_err(|_| "replay cache lock poisoned")?;
        if map.len() >= MAX_REPLAY_CACHE_ENTRIES {
            map.retain(|_, exp| *exp >= now);
            if map.len() >= MAX_REPLAY_CACHE_ENTRIES {
                return Err("replay cache full".into());
            }
        } else if map.len() > MAX_REPLAY_CACHE_ENTRIES / 2 {
            map.retain(|_, exp| *exp >= now);
        }
        if map.contains_key(event_id) {
            return Err("replayed NIP-98 event_id".into());
        }
        map.insert(event_id.to_owned(), valid_until);
        Ok(())
    }
}

#[derive(Clone)]
pub struct BrokerConfig {
    pub repository: String,
    pub expected_project: Option<String>,
    pub expected_audience: Option<String>,
    pub allowed_builder_pubkeys: BTreeSet<String>,
    pub allowed_review_fixer_pubkeys: BTreeSet<String>,
    pub allowed_reviewer_pubkeys: BTreeSet<String>,
    /// All enrolled peer role pubkeys that must never match `issuer_pubkey_hex` (**S7**).
    pub forbidden_issuer_pubkeys: BTreeSet<String>,
    /// Optional issuer key held ONLY by the orchestrator broker process so the
    /// reviewer never sees `issuer_secret_hex`.
    pub issuer_secret_hex: Option<ZeroizingSecret>,
    pub issuer_pubkey_hex: Option<String>,
}

pub struct PushPrBrokerState {
    pub config: BrokerConfig,
    pub git_backend: Arc<dyn BrokerGitBackend>,
    pub pr_backend: Arc<dyn BrokerPrBackend>,
    pub branch_authorizer: Arc<dyn BranchOwnershipAuthorizer>,
    pub pending_assignment_source: Option<Arc<dyn PendingAssignmentSource>>,
    pub replay_cache: ReplayCache,
    pub pr_owners: Mutex<BTreeMap<u32, (String, String)>>,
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

fn principal_matches(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    let decode = |s: &str| -> Option<[u8; 32]> {
        if s.starts_with("npub1") {
            let checked =
                bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(s).ok()?;
            let v: Vec<u8> = checked.byte_iter().collect();
            v.try_into().ok()
        } else if lower_hex(&s.to_ascii_lowercase(), 64) {
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
            }
            Some(out)
        } else {
            None
        }
    };
    matches!((decode(a), decode(b)), (Some(x), Some(y)) if x == y)
}

fn validate_and_sign_issuer_wire_assignment(
    state: &PushPrBrokerState,
    assignment_val: &Value,
    issuer_secret_hex: &str,
    caller_pubkey: &str,
    now_secs: i64,
) -> Result<(String, Value)> {
    let wire: BrokerWireAssignment = serde_json::from_value(assignment_val.clone())
        .map_err(|_| "assignment does not match wire format")?;
    if !principal_matches(&wire.actor, caller_pubkey) {
        return Err("reviewer caller principal does not match assignment.actor".into());
    }
    if let Some(ref proj) = state.config.expected_project
        && wire.binding.project != *proj
    {
        return Err("assignment project does not match broker expected_project".into());
    }
    if let Some(ref aud) = state.config.expected_audience
        && wire.audience != *aud
    {
        return Err("assignment audience does not match broker expected_audience".into());
    }
    // V2-2: Tix CI assignment timestamps (`issued_at`, `expires_at`) are in MILLISECONDS.
    let now_ms = now_secs.saturating_mul(1000);
    if wire.issued_at > now_ms + 60_000
        || wire.expires_at <= now_ms
        || wire.expires_at > now_ms + MAX_ASSIGNMENT_TTL_MS
        || wire.expires_at <= wire.issued_at
        || wire.expires_at - wire.issued_at > MAX_ASSIGNMENT_TTL_MS
    {
        return Err("assignment expiry is out of bounds (expected milliseconds)".into());
    }
    let issuer_pub = public_key(issuer_secret_hex)?;
    if issuer_pub == caller_pubkey
        || state.config.allowed_builder_pubkeys.contains(&issuer_pub)
        || state
            .config
            .allowed_review_fixer_pubkeys
            .contains(&issuer_pub)
        || state.config.allowed_reviewer_pubkeys.contains(&issuer_pub)
        || state.config.forbidden_issuer_pubkeys.contains(&issuer_pub)
    {
        return Err(
            "issuer principal must be disjoint from caller and all enrolled peer roles".into(),
        );
    }

    // B5 / V2-2: Fetch authoritative pending assignment from Tix and verify
    // `check_kind == "pr_review"` (since `binding.check` holds the check ID
    // such as `release-notes-review`) plus exact field equality.
    let Some(ref source) = state.pending_assignment_source else {
        return Err("pending assignment source is not configured".into());
    };
    let fetched =
        source.fetch_pending_assignment(&wire.binding.project, caller_pubkey, &wire.run)?;
    if fetched.get("check_kind").and_then(Value::as_str) != Some("pr_review") {
        return Err("split issuer only signs authoritative 'pr_review' assignments".into());
    }
    let expected_val = fetched
        .get("assignment")
        .filter(|v| !v.is_null())
        .ok_or("pending assignment from Tix is null or missing")?;
    let expected: BrokerWireAssignment = serde_json::from_value(expected_val.clone())
        .map_err(|_| "pending assignment from Tix does not match wire format")?;
    if expected.listener != wire.listener
        || expected.actor != wire.actor
        || expected.audience != wire.audience
        || expected.generation != wire.generation
        || expected.sequence != wire.sequence
        || expected.run != wire.run
        || expected.binding.project != wire.binding.project
        || expected.binding.policy_sha256 != wire.binding.policy_sha256
        || expected.binding.check != wire.binding.check
        || expected.binding.platform != wire.binding.platform
        || expected.binding.image != wire.binding.image
        || expected.request_sha256 != wire.request_sha256
        || wire.expires_at > expected.expires_at
    {
        return Err("assignment does not match authoritative pending assignment in Tix".into());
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
    let signed =
        sign_request(issuer_secret_hex, req).map_err(|_| "failed to sign CI assignment")?;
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

fn is_enrolled_caller(cfg: &BrokerConfig, pubkey: &str) -> bool {
    is_push_pr_caller(cfg, pubkey) || cfg.allowed_reviewer_pubkeys.contains(pubkey)
}

async fn handle_request_async(
    state: Arc<PushPrBrokerState>,
    method: String,
    target: String,
    auth_header: Option<String>,
    body: Vec<u8>,
) -> (u16, Value) {
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let path_owned = path.to_owned();
    let query_owned = query.to_owned();

    // Explicitly forbid merges, tags, and releases regardless of caller.
    if path_owned.ends_with("/merge")
        || path_owned.starts_with("/v1/tags")
        || path_owned.starts_with("/v1/releases")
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
    let verified = match verify_nip98(&auth, &full_url, &method, &body, now) {
        Ok(v) => v,
        Err(_) => return (401, json!({ "error": "invalid NIP-98 authorization" })),
    };
    // S5 / V2-7: Check enrollment BEFORE inserting into replay cache so
    // unenrolled keys can never fill the bounded replay cache.
    if !is_enrolled_caller(&state.config, &verified.principal) {
        return (403, json!({ "error": "caller principal is not enrolled" }));
    }
    if let Err(err) =
        state
            .replay_cache
            .check_and_record(&verified.event_id, verified.valid_until, now)
    {
        return (409, json!({ "error": err.to_string() }));
    }
    let caller = verified.principal;

    match (method.as_str(), path_owned.as_str()) {
        ("POST", "/v1/push") => {
            if !is_push_pr_caller(&state.config, &caller) {
                return (403, json!({ "error": "caller not authorized for push" }));
            }
            let val: Value = match serde_json::from_slice(&body) {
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
            let ticket = match extract_branch_ticket(branch) {
                Ok(t) => t,
                Err(err) => return (403, json!({ "error": err.to_string() })),
            };
            if let Some(req_task_id) = val.get("task_id").and_then(Value::as_str)
                && req_task_id != ticket
            {
                return (
                    403,
                    json!({ "error": "task_id does not match branch ticket segment" }),
                );
            }
            let st_auth = Arc::clone(&state);
            let caller_auth = caller.clone();
            let ticket_auth = ticket.clone();
            let branch_auth = branch.to_owned();
            let auth_res = timeout(
                Duration::from_secs(10),
                tokio::task::spawn_blocking(move || {
                    st_auth.branch_authorizer.authorize_branch(
                        &caller_auth,
                        &ticket_auth,
                        &branch_auth,
                    )
                }),
            )
            .await;
            match auth_res {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(err))) => return (403, json!({ "error": err.to_string() })),
                Ok(Err(_)) => return (500, json!({ "error": "branch auth worker panicked" })),
                Err(_) => return (503, json!({ "error": "branch auth timed out" })),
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
            let repo_s = repo.to_owned();
            let branch_s = branch.to_owned();
            let old_s = old_head.to_owned();
            let head_s = head.to_owned();
            let st = Arc::clone(&state);
            // S6: Run git subprocesses off the async runtime with bounded timeout.
            match timeout(
                GIT_CMD_TIMEOUT + Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    st.git_backend.push_verified_bundle(
                        &repo_s,
                        &branch_s,
                        &old_s,
                        &head_s,
                        &bundle_bytes,
                    )
                }),
            )
            .await
            {
                Ok(Ok(Ok(res))) => (200, serde_json::to_value(res).unwrap_or_default()),
                Ok(Ok(Err(e))) => (422, json!({ "error": e.to_string() })),
                Ok(Err(_)) => (500, json!({ "error": "push worker panicked" })),
                Err(_) => (504, json!({ "error": "push timed out" })),
            }
        }
        ("POST", "/v1/pulls/upsert") => {
            if !is_push_pr_caller(&state.config, &caller) {
                return (
                    403,
                    json!({ "error": "caller not authorized for PR upsert" }),
                );
            }
            let req: PrUpsertRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(_) => return (400, json!({ "error": "invalid PrUpsertRequest JSON" })),
            };
            if !req
                .repository
                .eq_ignore_ascii_case(&state.config.repository)
            {
                return (403, json!({ "error": "repository not allowed by broker" }));
            }
            let ticket = match extract_branch_ticket(&req.branch) {
                Ok(t) => t,
                Err(err) => return (403, json!({ "error": err.to_string() })),
            };
            if req.task_id != ticket {
                return (
                    403,
                    json!({ "error": "PR task_id does not match branch ticket segment" }),
                );
            }
            let st_auth = Arc::clone(&state);
            let caller_auth = caller.clone();
            let ticket_auth = ticket.clone();
            let branch_auth = req.branch.clone();
            let auth_res = timeout(
                Duration::from_secs(10),
                tokio::task::spawn_blocking(move || {
                    st_auth.branch_authorizer.authorize_branch(
                        &caller_auth,
                        &ticket_auth,
                        &branch_auth,
                    )
                }),
            )
            .await;
            match auth_res {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(err))) => return (403, json!({ "error": err.to_string() })),
                Ok(Err(_)) => return (500, json!({ "error": "branch auth worker panicked" })),
                Err(_) => return (503, json!({ "error": "branch auth timed out" })),
            }
            // B2 / V2-3: Check existing PR ownership both in local cache AND by
            // fetching authoritative PR metadata from the backend before PATCHing!
            if let Some(num) = req.pr_number {
                let mismatch = {
                    let owners = state.pr_owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners.get(&num).is_some_and(|(owner_pk, owner_task)| {
                        owner_pk != &caller || owner_task != &req.task_id
                    })
                };
                if mismatch {
                    return (
                        403,
                        json!({ "error": "caller does not own requested pr_number" }),
                    );
                }
                let st_get = Arc::clone(&state);
                let meta_res = timeout(
                    GIT_CMD_TIMEOUT,
                    tokio::task::spawn_blocking(move || st_get.pr_backend.get_pull(num)),
                )
                .await;
                match meta_res {
                    Ok(Ok(Ok(meta))) => {
                        let repo_ok = meta
                            .head_repo_full_name
                            .as_deref()
                            .is_some_and(|r| r.eq_ignore_ascii_case(&state.config.repository));
                        let ref_norm = req
                            .branch
                            .strip_prefix("refs/heads/")
                            .unwrap_or(&req.branch);
                        let meta_ref_norm = meta
                            .head_ref
                            .strip_prefix("refs/heads/")
                            .unwrap_or(&meta.head_ref);
                        if !repo_ok || meta_ref_norm != ref_norm || meta.state != "open" {
                            return (
                                403,
                                json!({ "error": "PR head repository/branch does not match authorized ticket branch or PR is closed" }),
                            );
                        }
                    }
                    Ok(Ok(Err(e))) => {
                        return (
                            403,
                            json!({ "error": format!("PR ownership lookup failed: {e}") }),
                        );
                    }
                    Ok(Err(_)) => return (500, json!({ "error": "PR lookup worker panicked" })),
                    Err(_) => return (504, json!({ "error": "PR ownership lookup timed out" })),
                }
            }
            let st = Arc::clone(&state);
            let task_id = req.task_id.clone();
            match timeout(
                GIT_CMD_TIMEOUT + Duration::from_secs(5),
                tokio::task::spawn_blocking(move || st.pr_backend.upsert_pr(&req)),
            )
            .await
            {
                Ok(Ok(Ok(res))) => {
                    let mut owners = state.pr_owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners
                        .entry(res.pr_number)
                        .or_insert_with(|| (caller, task_id));
                    (200, serde_json::to_value(res).unwrap_or_default())
                }
                Ok(Ok(Err(e))) => (422, json!({ "error": e.to_string() })),
                Ok(Err(_)) => (500, json!({ "error": "PR upsert worker panicked" })),
                Err(_) => (504, json!({ "error": "PR upsert timed out" })),
            }
        }
        ("GET", p) if p.starts_with("/v1/pulls/") && p.ends_with("/ci") => {
            if !is_push_pr_caller(&state.config, &caller) {
                return (
                    403,
                    json!({ "error": "caller not authorized for CI check read" }),
                );
            }
            let num_str = p.trim_start_matches("/v1/pulls/").trim_end_matches("/ci");
            let Ok(pr_number) = num_str.parse::<u32>() else {
                return (400, json!({ "error": "invalid pr_number" }));
            };
            let head = query_owned
                .split('&')
                .find_map(|kv| kv.strip_prefix("head="))
                .unwrap_or("")
                .to_owned();
            if !lower_hex(&head, 40) {
                return (400, json!({ "error": "invalid head SHA query parameter" }));
            }
            let st = Arc::clone(&state);
            match timeout(
                GIT_CMD_TIMEOUT + Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    st.pr_backend.check_required_ci(pr_number, &head)
                }),
            )
            .await
            {
                Ok(Ok(Ok(val))) => (200, val),
                Ok(Ok(Err(e))) => (422, json!({ "error": e.to_string() })),
                Ok(Err(_)) => (500, json!({ "error": "CI status worker panicked" })),
                Err(_) => (504, json!({ "error": "CI status lookup timed out" })),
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
            let Some(issuer_secret) = state.config.issuer_secret_hex.clone() else {
                return (
                    503,
                    json!({ "error": "split CI issuer signing key not configured" }),
                );
            };
            let val: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => return (400, json!({ "error": "invalid JSON body" })),
            };
            let Some(assignment) = val.get("assignment").cloned() else {
                return (400, json!({ "error": "missing assignment field" }));
            };
            let st = Arc::clone(&state);
            match timeout(
                GIT_CMD_TIMEOUT + Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    validate_and_sign_issuer_wire_assignment(
                        &st,
                        &assignment,
                        issuer_secret.as_str(),
                        &caller,
                        now,
                    )
                }),
            )
            .await
            {
                Ok(Ok(Ok((issuer_principal, issuer_signed)))) => (
                    200,
                    json!({
                        "issuer_principal": issuer_principal,
                        "issuer": issuer_signed,
                    }),
                ),
                Ok(Ok(Err(e))) => {
                    let msg = e.to_string();
                    let status = if msg.contains("not configured") {
                        503
                    } else {
                        403
                    };
                    (status, json!({ "error": msg }))
                }
                Ok(Err(_)) => (500, json!({ "error": "issuer worker panicked" })),
                Err(_) => (504, json!({ "error": "issuer verification timed out" })),
            }
        }
        _ => (404, json!({ "error": "unknown broker route" })),
    }
}

async fn serve_conn(mut stream: TcpStream, state: Arc<PushPrBrokerState>) {
    // V2-7: Total request deadline (headers + body) defeats slowloris trickle attacks.
    let deadline = tokio::time::Instant::now() + TOTAL_REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let now_i = tokio::time::Instant::now();
        if now_i >= deadline {
            return;
        }
        let step = (deadline - now_i).min(SOCKET_IO_TIMEOUT);
        let read_res = timeout(step, stream.read(&mut chunk)).await;
        match read_res {
            Ok(Ok(0)) => return,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    let _ = write_http_response(
                        &mut stream,
                        431,
                        &json!({ "error": "headers too large" }),
                    )
                    .await;
                    return;
                }
            }
            Ok(Err(_)) | Err(_) => return,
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
        let _ = write_http_response(
            &mut stream,
            400,
            &json!({ "error": "malformed request line" }),
        )
        .await;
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
                        let _ = write_http_response(
                            &mut stream,
                            413,
                            &json!({ "error": "payload too large" }),
                        )
                        .await;
                        return;
                    }
                };
            } else if name_l == "authorization" {
                auth_header = Some(val_t.to_owned());
            }
        }
    }

    let path_only = target.split_once('?').map_or(target, |(p, _)| p);
    let Some(ref auth_val) = auth_header else {
        let _ = write_http_response(
            &mut stream,
            401,
            &json!({ "error": "missing or invalid NIP-98 authorization scheme" }),
        )
        .await;
        return;
    };
    if !auth_val.starts_with("Nostr ") {
        let _ = write_http_response(
            &mut stream,
            401,
            &json!({ "error": "missing or invalid NIP-98 authorization scheme" }),
        )
        .await;
        return;
    }
    if path_only != "/v1/push" && content_length > MAX_UNAUTH_OR_NON_PUSH_BODY_BYTES {
        let _ = write_http_response(
            &mut stream,
            413,
            &json!({ "error": "payload exceeds 64 KiB limit for non-push route" }),
        )
        .await;
        return;
    }
    if content_length > MAX_UNAUTH_OR_NON_PUSH_BODY_BYTES {
        let b64 = auth_val.trim_start_matches("Nostr ").trim();
        let expected_url = format!("{}{target}", state.base_url.trim_end_matches('/'));
        let now = now_unix_secs();
        let precheck_ok = decode_base64_strict(b64)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|ev| {
                let kind_ok = ev.get("kind").and_then(Value::as_u64) == Some(27235);
                let content_ok = ev.get("content").and_then(Value::as_str) == Some("");
                let ts_ok = ev
                    .get("created_at")
                    .and_then(Value::as_i64)
                    .is_some_and(|ts| now >= 0 && ts.abs_diff(now) <= 60);
                let single_tag = |name: &str| -> Option<&str> {
                    let tags = ev.get("tags")?.as_array()?;
                    let mut found = None;
                    for t in tags {
                        let arr = t.as_array()?;
                        if arr.first().and_then(Value::as_str) == Some(name) {
                            if found.is_some() {
                                return None;
                            }
                            found = arr.get(1).and_then(Value::as_str);
                        }
                    }
                    found
                };
                let url_ok = single_tag("u") == Some(expected_url.as_str());
                let method_ok = single_tag("method") == Some(method);
                let pk_opt = ev.get("pubkey").and_then(Value::as_str);
                let id_opt = ev.get("id").and_then(Value::as_str);
                let sig_opt = ev.get("sig").and_then(Value::as_str);
                let pk_ok = pk_opt.is_some_and(|pk| is_enrolled_caller(&state.config, pk));
                let sig_ok = match (pk_opt, id_opt, sig_opt) {
                    (Some(pk), Some(id_hex), Some(sig_hex)) if lower_hex(id_hex, 64) => {
                        let mut d = [0u8; 32];
                        hex_decode_32(id_hex, &mut d)
                            && tixology_identity::verify_bip340_prehash(pk, &d, sig_hex).is_ok()
                    }
                    _ => false,
                };
                kind_ok && content_ok && ts_ok && url_ok && method_ok && pk_ok && sig_ok
            });
        if !precheck_ok {
            let _ = write_http_response(
                &mut stream,
                401,
                &json!({ "error": "invalid or unenrolled NIP-98 authorization for large body" }),
            )
            .await;
            return;
        }
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let now_i = tokio::time::Instant::now();
        if now_i >= deadline {
            return;
        }
        let step = (deadline - now_i).min(SOCKET_IO_TIMEOUT);
        let to_read = (content_length - body.len()).min(chunk.len());
        match timeout(step, stream.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) => return,
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => return,
        }
    }
    body.truncate(content_length);

    let (status, resp) = handle_request_async(
        state,
        method.to_owned(),
        target.to_owned(),
        auth_header,
        body,
    )
    .await;
    let _ = write_http_response(&mut stream, status, &resp).await;
}

fn hex_decode_32(s: &str, out: &mut [u8; 32]) -> bool {
    if s.len() != 64 {
        return false;
    }
    for i in 0..32 {
        let Ok(b) = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16) else {
            return false;
        };
        out[i] = b;
    }
    true
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        encoded.len()
    );
    let write_fut = async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&encoded).await?;
        stream.flush().await
    };
    match timeout(SOCKET_IO_TIMEOUT, write_fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "response write timed out",
        )),
    }
}

pub async fn serve_http(
    listener: TcpListener,
    state: Arc<PushPrBrokerState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        tokio::select! {
            res = listener.accept() => {
                let (stream, _) = res?;
                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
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

/// Bypass actor entry verified strictly on `actor_id`, `actor_type`, and `bypass_mode` (**V2-5**).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
pub struct GithubBypassActorSpec {
    pub actor_id: Option<u64>,
    pub actor_type: String,
    pub bypass_mode: String,
}

/// Expected GitHub branch and tag ruleset policy (`AAF-01` Section 3.1 / 3.4 / 3.5).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct GithubRulesetSpec {
    pub name: String,
    pub target: String,
    pub include_refs: Vec<String>,
    #[serde(default)]
    pub exclude_refs: Vec<String>,
    pub enforcement: String,
    #[serde(default)]
    pub bypass_actors: Vec<GithubBypassActorSpec>,
    pub bypass_actor_ids: Vec<u64>,
    pub require_pull_request: bool,
    pub block_force_pushes: bool,
    pub block_deletions: bool,
    #[serde(default)]
    pub block_creations: bool,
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
            exclude_refs: vec![],
            enforcement: "active".into(),
            bypass_actors: vec![GithubBypassActorSpec {
                actor_id: Some(integrator_actor_id),
                actor_type: "Integration".into(),
                bypass_mode: "always".into(),
            }],
            bypass_actor_ids: vec![integrator_actor_id],
            require_pull_request: true,
            block_force_pushes: true,
            block_deletions: true,
            block_creations: false,
        },
        GithubRulesetSpec {
            name: format!("{repository}:protect-release-tags"),
            target: "tag".into(),
            include_refs: vec!["refs/tags/v*".into()],
            exclude_refs: vec![],
            enforcement: "active".into(),
            bypass_actors: vec![GithubBypassActorSpec {
                actor_id: Some(release_agent_actor_id),
                actor_type: "Integration".into(),
                bypass_mode: "always".into(),
            }],
            bypass_actor_ids: vec![release_agent_actor_id],
            require_pull_request: false,
            block_force_pushes: true,
            block_deletions: true,
            block_creations: true,
        },
    ]
}

/// Parse a real GitHub REST API ruleset detail JSON object
/// (`GET /repos/{owner}/{repo}/rulesets/{ruleset_id}`) into `GithubRulesetSpec` (**B11 / V2-5**).
pub fn parse_github_api_ruleset(raw: &Value, default_branch: &str) -> Result<GithubRulesetSpec> {
    let name = raw
        .get("name")
        .and_then(Value::as_str)
        .ok_or("GitHub ruleset missing name")?
        .to_owned();
    let target = raw
        .get("target")
        .and_then(Value::as_str)
        .ok_or("GitHub ruleset missing target")?
        .to_owned();
    let enforcement = raw
        .get("enforcement")
        .and_then(Value::as_str)
        .ok_or("GitHub ruleset missing enforcement")?
        .to_owned();
    let normalize_ref = |s: &str| {
        if s == "~DEFAULT_BRANCH" {
            format!("refs/heads/{default_branch}")
        } else {
            s.to_owned()
        }
    };
    let mut include_refs = Vec::new();
    if let Some(arr) = raw
        .pointer("/conditions/ref_name/include")
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                include_refs.push(normalize_ref(s));
            }
        }
    }
    let mut exclude_refs = Vec::new();
    if let Some(arr) = raw
        .pointer("/conditions/ref_name/exclude")
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                exclude_refs.push(normalize_ref(s));
            }
        }
    }
    let mut bypass_actors = Vec::new();
    let mut bypass_actor_ids = Vec::new();
    if let Some(arr) = raw.get("bypass_actors").and_then(Value::as_array) {
        for actor in arr {
            let actor_id = actor.get("actor_id").and_then(Value::as_u64);
            let actor_type = actor
                .get("actor_type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let bypass_mode = actor
                .get("bypass_mode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(id) = actor_id {
                bypass_actor_ids.push(id);
            }
            bypass_actors.push(GithubBypassActorSpec {
                actor_id,
                actor_type,
                bypass_mode,
            });
        }
    }
    bypass_actors.sort();
    bypass_actor_ids.sort_unstable();
    let mut require_pull_request = false;
    let mut block_force_pushes = false;
    let mut block_deletions = false;
    let mut block_creations = false;
    if let Some(rules) = raw.get("rules").and_then(Value::as_array) {
        for rule in rules {
            match rule.get("type").and_then(Value::as_str) {
                Some("pull_request") => require_pull_request = true,
                Some("non_fast_forward") => block_force_pushes = true,
                Some("deletion") => block_deletions = true,
                Some("creation") => block_creations = true,
                _ => {}
            }
        }
    }
    Ok(GithubRulesetSpec {
        name,
        target,
        include_refs,
        exclude_refs,
        enforcement,
        bypass_actors,
        bypass_actor_ids,
        require_pull_request,
        block_force_pushes,
        block_deletions,
        block_creations,
    })
}

/// Convert a `GithubRulesetSpec` into a GitHub REST API creation payload for
/// operator-gated `apply-rulesets --confirm-apply` (**B11 / V2-5**).
pub fn ruleset_to_github_api_payload(spec: &GithubRulesetSpec) -> Value {
    let mut rules = Vec::new();
    if spec.block_creations {
        rules.push(json!({ "type": "creation" }));
    }
    if spec.block_deletions {
        rules.push(json!({ "type": "deletion" }));
    }
    if spec.block_force_pushes {
        rules.push(json!({ "type": "non_fast_forward" }));
    }
    if spec.require_pull_request {
        rules.push(json!({
            "type": "pull_request",
            "parameters": {
                "required_approving_review_count": 1,
                "dismiss_stale_reviews_on_push": true,
                "require_code_owner_review": false,
                "require_last_push_approval": false,
                "required_review_thread_resolution": false
            }
        }));
    }
    let bypass_actors: Vec<Value> = spec
        .bypass_actors
        .iter()
        .map(|a| {
            json!({
                "actor_id": a.actor_id,
                "actor_type": a.actor_type,
                "bypass_mode": a.bypass_mode,
            })
        })
        .collect();
    json!({
        "name": spec.name,
        "target": spec.target,
        "enforcement": spec.enforcement,
        "conditions": {
            "ref_name": {
                "include": spec.include_refs,
                "exclude": spec.exclude_refs,
            }
        },
        "bypass_actors": bypass_actors,
        "rules": rules,
    })
}

pub fn verify_github_ruleset_policy(
    observed: &[GithubRulesetSpec],
    expected: &[GithubRulesetSpec],
) -> Result<()> {
    for exp in expected {
        let mut exp_actors = exp.bypass_actors.clone();
        exp_actors.sort();
        let matched = observed.iter().find(|obs| {
            let mut obs_actors = obs.bypass_actors.clone();
            obs_actors.sort();
            obs.target == exp.target
                && obs.enforcement == "active"
                && obs.include_refs == exp.include_refs
                && obs.exclude_refs.is_empty()
                && obs.block_force_pushes == exp.block_force_pushes
                && obs.block_deletions == exp.block_deletions
                && obs.block_creations == exp.block_creations
                && obs.require_pull_request == exp.require_pull_request
                && obs_actors == exp_actors
        });
        if matched.is_none() {
            return Err(format!("missing or mismatched GitHub ruleset '{}'", exp.name).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_strict_branch_allowlist_and_case_insensitivity() {
        assert!(validate_pushable_branch("work/t-1").is_ok());
        assert!(validate_pushable_branch("work/t-1/sub").is_ok());
        assert!(validate_pushable_branch("rf/t-1").is_ok());
        assert!(validate_pushable_branch("Main").is_err());
        assert!(validate_pushable_branch("MAIN").is_err());
        assert!(validate_pushable_branch("refs/heads/Main").is_err());
        assert!(validate_pushable_branch("release/1.0").is_err());
        assert!(validate_pushable_branch("Release/1.0").is_err());
        assert!(validate_pushable_branch("feat/random").is_err());
        assert!(validate_pushable_branch("work/").is_err());
        assert!(validate_pushable_branch("rf/").is_err());
        assert!(validate_pushable_branch("v1.2.3").is_err());
        assert!(validate_pushable_branch("V1.2.3").is_err());
        assert!(validate_pushable_branch("refs/tags/v1.0.0").is_err());
    }

    #[test]
    fn parses_real_github_ruleset_schema_and_fails_on_missing_tag_rule() {
        let main_api = json!({
            "name": "main-protect",
            "target": "branch",
            "enforcement": "active",
            "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
            "bypass_actors": [{ "actor_id": 101, "actor_type": "Integration", "bypass_mode": "always" }],
            "rules": [
                { "type": "pull_request" },
                { "type": "non_fast_forward" },
                { "type": "deletion" }
            ]
        });
        let tag_api = json!({
            "name": "v-tags",
            "target": "tag",
            "enforcement": "active",
            "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
            "bypass_actors": [{ "actor_id": 202, "actor_type": "Integration", "bypass_mode": "always" }],
            "rules": [
                { "type": "creation" },
                { "type": "non_fast_forward" },
                { "type": "deletion" }
            ]
        });
        let parsed_main = parse_github_api_ruleset(&main_api, "main").unwrap();
        let parsed_tag = parse_github_api_ruleset(&tag_api, "main").unwrap();
        let expected = expected_github_rulesets("epiphytic/tixology", 101, 202);
        verify_github_ruleset_policy(&[parsed_main.clone(), parsed_tag.clone()], &expected)
            .unwrap();
        // Missing v* tag ruleset must fail closed.
        assert!(
            verify_github_ruleset_policy(std::slice::from_ref(&parsed_main), &expected).is_err()
        );

        // V2-5: Excluding refs/heads/main must fail closed.
        let mut excl_main = main_api.clone();
        excl_main["conditions"]["ref_name"]["exclude"] = json!(["refs/heads/main"]);
        assert!(
            verify_github_ruleset_policy(
                &[
                    parse_github_api_ruleset(&excl_main, "main").unwrap(),
                    parsed_tag.clone()
                ],
                &expected
            )
            .is_err()
        );

        // V2-5: Extra OrganizationAdmin bypass with null actor_id must fail closed.
        let mut extra_org = main_api.clone();
        extra_org["bypass_actors"] = json!([
            { "actor_id": 101, "actor_type": "Integration", "bypass_mode": "always" },
            { "actor_id": null, "actor_type": "OrganizationAdmin", "bypass_mode": "always" }
        ]);
        assert!(
            verify_github_ruleset_policy(
                &[
                    parse_github_api_ruleset(&extra_org, "main").unwrap(),
                    parsed_tag.clone()
                ],
                &expected
            )
            .is_err()
        );

        // V2-5: Wrong actor_type must fail closed.
        let mut wrong_type = main_api;
        wrong_type["bypass_actors"] =
            json!([{ "actor_id": 101, "actor_type": "RepositoryRole", "bypass_mode": "always" }]);
        assert!(
            verify_github_ruleset_policy(
                &[
                    parse_github_api_ruleset(&wrong_type, "main").unwrap(),
                    parsed_tag
                ],
                &expected
            )
            .is_err()
        );

        // V2-5: Missing `creation` rule on v* tag ruleset must fail closed.
        let mut no_create = tag_api;
        no_create["rules"] = json!([{ "type": "non_fast_forward" }, { "type": "deletion" }]);
        assert!(
            verify_github_ruleset_policy(
                &[
                    parsed_main,
                    parse_github_api_ruleset(&no_create, "main").unwrap()
                ],
                &expected
            )
            .is_err()
        );
    }
}
