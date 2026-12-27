//! Mutable `flock`-locked Codex release registry lifecycle and launch selector
//! matching `integrations/agent-turn/scripts/codex_release_registry.py`,
//! `codex_release_launch.py`, and `codex_inventory_lock.py`, backed by immutable
//! policy data in `schemas/plugins/codex-releases.v1.json`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::Builder as TempBuilder;
use tixology_plugin_sdk::{PluginError, PluginErrorKind};
use tixology_turn_policy::execution_brief::{python_json_compact_ascii, python_json_dumps};
use toml_edit::DocumentMut;
use url::{Host, Url};
use uuid::Uuid;

use crate::{
    CODEX_RELEASES_POLICY_JSON,
    process::{ProcessRunner, ProcessSpec, SystemProcessRunner},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReleasesLimits {
    pub max_registry_bytes: usize,
    pub max_bundle_bytes: usize,
    pub max_files: usize,
    pub max_inspections: usize,
    pub inspection_window_ms: u64,
    pub max_probe_bytes: usize,
    pub rpc_timeout_secs: u64,
    pub preflight_timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexPinnedRelease {
    pub tag: String,
    pub commit: String,
    pub plugin_version: String,
    pub bundle_sha256: String,
    pub manifest_sha256: String,
    pub marketplace_sha256: String,
    pub codex_versions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReleasesPolicy {
    pub schema_version: u32,
    pub plugin_name: String,
    pub canonical_plugin_id: String,
    pub marketplace_name: String,
    pub upstream_marketplace_urls: Vec<String>,
    pub compatible_codex_versions: Vec<String>,
    pub required_bundle_files: Vec<String>,
    pub required_worker_hook_scripts: Vec<String>,
    pub builder_allowed_config_keys: Vec<String>,
    pub limits: CodexReleasesLimits,
    pub releases: Vec<CodexPinnedRelease>,
}

impl CodexReleasesPolicy {
    pub fn from_json(raw: &str) -> Result<Self, PluginError> {
        let policy: Self = serde_json::from_str(raw).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_codex_releases_policy",
                "codex-releases.v1.json failed schema decoding",
            )
        })?;
        if policy.schema_version != 1 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "unsupported_schema_version",
                "expected codex-releases.v1.json schema_version 1",
            ));
        }
        if policy.plugin_name.is_empty()
            || policy.marketplace_name.is_empty()
            || policy.compatible_codex_versions.is_empty()
            || policy.limits.max_registry_bytes == 0
            || policy.limits.max_bundle_bytes == 0
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_codex_releases_policy",
                "codex-releases.v1.json is missing required policy fields",
            ));
        }
        for rel in &policy.releases {
            if !is_sha40(&rel.commit)
                || !is_digest64(&rel.bundle_sha256)
                || !is_digest64(&rel.manifest_sha256)
                || !is_digest64(&rel.marketplace_sha256)
                || !is_semver3(&rel.plugin_version)
                || !is_release_tag(&rel.tag, &rel.commit)
            {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_codex_release_entry",
                    "immutable release entry in codex-releases.v1.json is invalid",
                ));
            }
        }
        Ok(policy)
    }
}

pub fn embedded_codex_releases_policy() -> CodexReleasesPolicy {
    CodexReleasesPolicy::from_json(CODEX_RELEASES_POLICY_JSON)
        .expect("embedded codex-releases.v1.json must be valid")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexScope {
    pub origin: String,
    pub project: String,
    pub signer: String,
    pub workspace: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionReceipt {
    pub format: u32,
    pub reference: String,
    pub home: String,
    pub scope: CodexScope,
    pub commit: String,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReleaseRecord {
    pub format: u32,
    pub status: String,
    pub tag: String,
    pub commit: String,
    pub plugin_version: String,
    pub bundle_sha256: String,
    pub candidate: String,
    pub marketplace: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReleaseAnchor {
    pub format: u32,
    pub status: String,
    pub tag: String,
    pub commit: String,
    pub plugin_version: String,
    pub bundle_sha256: String,
    pub candidate: String,
    pub marketplace: String,
    pub manifest_sha256: String,
    pub marketplace_sha256: String,
}

impl CodexReleaseAnchor {
    pub fn matches_pending(&self, pending: &CodexReleaseRecord) -> bool {
        self.format == pending.format
            && self.status == pending.status
            && self.tag == pending.tag
            && self.commit == pending.commit
            && self.plugin_version == pending.plugin_version
            && self.bundle_sha256 == pending.bundle_sha256
            && self.candidate == pending.candidate
            && self.marketplace == pending.marketplace
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryFileEntry {
    mode: u32,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseManifestFile {
    format: u32,
    tag: String,
    commit: String,
    plugin_version: String,
    codex_versions: Vec<String>,
    files: BTreeMap<String, InventoryFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryRefRow {
    receipt: SelectionReceipt,
    launcher: ProcessIdentity,
    host: Option<ProcessIdentity>,
    retained: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryState {
    format: u32,
    active: Option<String>,
    previous: Option<String>,
    rejected: Vec<String>,
    refs: BTreeMap<String, RegistryRefRow>,
    sessions: BTreeMap<String, String>,
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            format: 1,
            active: None,
            previous: None,
            rejected: Vec::new(),
            refs: BTreeMap::new(),
            sessions: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSelection {
    pub receipt: SelectionReceipt,
    pub options: Vec<String>,
    pub plugin_id: String,
    pub hook_path: PathBuf,
    pub reference: String,
    pub pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectReport {
    pub removed: Vec<String>,
    pub retained: BTreeMap<String, Vec<String>>,
}

pub trait ProcessInspector {
    /// Return `Some("<uid> <start>")` for a live process, `Some("")` for a dead
    /// process, or `None` when status is unknown.
    fn process_start(&self, pid: u32) -> Option<String>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessInspector;

impl ProcessInspector for SystemProcessInspector {
    fn process_start(&self, pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let ps = if Path::new("/bin/ps").exists() {
            "/bin/ps"
        } else {
            "/usr/bin/ps"
        };
        let spec = ProcessSpec::new(ps, Duration::from_secs(5))
            .args([
                "-o",
                "stat=",
                "-o",
                "uid=",
                "-o",
                "lstart=",
                "-p",
                &pid.to_string(),
            ])
            .env("LC_ALL", "C")
            .env("TZ", "UTC");
        let out = SystemProcessRunner::default().run(&spec).ok()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let fields: Vec<&str> = stdout.split_whitespace().collect();
        if out.exit_code == 1 && fields.is_empty() && stderr.trim().is_empty() {
            return Some(String::new());
        }
        if out.exit_code != 0 || fields.len() != 7 || !fields[1].bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        if fields[0].starts_with('Z') {
            return Some(String::new());
        }
        Some(fields[1..].join(" "))
    }
}

/// Scriptable process inspector for deterministic lifecycle tests.
#[derive(Debug, Clone, Default)]
pub struct MockProcessInspector {
    pub statuses: BTreeMap<u32, Option<String>>,
}

impl MockProcessInspector {
    pub fn with_live(mut self, pid: u32, start: impl Into<String>) -> Self {
        self.statuses.insert(pid, Some(start.into()));
        self
    }

    pub fn with_exited(mut self, pid: u32) -> Self {
        self.statuses.insert(pid, Some(String::new()));
        self
    }

    pub fn with_unknown(mut self, pid: u32) -> Self {
        self.statuses.insert(pid, None);
        self
    }
}

impl ProcessInspector for MockProcessInspector {
    fn process_start(&self, pid: u32) -> Option<String> {
        self.statuses
            .get(&pid)
            .cloned()
            .unwrap_or(Some(String::new()))
    }
}

fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha40(s: &str) -> bool {
    is_lower_hex(s, 40)
}

fn is_digest64(s: &str) -> bool {
    is_lower_hex(s, 64)
}

fn is_ref32(s: &str) -> bool {
    is_lower_hex(s, 32)
}

fn is_session_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b) {
            return false;
        }
    }
    true
}

fn is_session_uuid_ci(s: &str) -> bool {
    is_session_uuid(&s.to_ascii_lowercase())
}

fn is_semver3(s: &str) -> bool {
    let mut parts = s.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [a, b, c].iter().all(|p| {
        !p.is_empty()
            && p.bytes().all(|ch| ch.is_ascii_digit())
            && (*p == "0" || !p.starts_with('0'))
    })
}

fn is_project_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_release_tag(tag: &str, commit: &str) -> bool {
    if let Some(ver) = tag.strip_prefix('v') {
        return is_semver3(ver);
    }
    if let Some(local_hex) = tag.strip_prefix("local-")
        && is_sha40(local_hex)
    {
        let digest = hex::encode(Sha256::digest(tag.as_bytes()));
        return &digest[..40] == commit;
    }
    false
}

fn alias_for(sha: &str) -> String {
    format!("tixology-release-{}", &sha[..12])
}

fn approved_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.ends_with('/') {
        return false;
    }
    name.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    })
}

fn err_lifecycle(msg: impl Into<String>) -> PluginError {
    PluginError::new(PluginErrorKind::Lifecycle, "codex_release_error", msg)
}

fn check_directory(path: &Path, private: bool) -> Result<(), PluginError> {
    if !path.is_absolute() {
        return Err(err_lifecycle(
            "release path must be a canonical owner-controlled directory",
        ));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| err_lifecycle("release directory does not exist"))?;
    let mode = meta.mode() & 0o7777;
    let canon = fs::canonicalize(path)
        .map_err(|_| err_lifecycle("release directory could not be canonicalized"))?;
    if canon != path
        || !meta.file_type().is_dir()
        || meta.uid() != current_uid()
        || mode & 0o022 != 0
        || (private && mode != 0o700)
    {
        return Err(err_lifecycle(
            "release path must be a canonical owner-controlled directory",
        ));
    }
    Ok(())
}

fn read_file_bytes(
    path: &Path,
    expected_mode: u32,
    limit: usize,
    native_cache: bool,
) -> Result<Vec<u8>, PluginError> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PluginError::new(
                PluginErrorKind::NotFound,
                "file_not_found",
                "release file not found",
            )
        } else {
            err_lifecycle("invalid managed release file")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|_| err_lifecycle("cannot stat managed release file"))?;
    let actual = meta.mode() & 0o7777;
    let masked =
        native_cache && (actual & 0o700 == expected_mode & 0o700) && (actual & !expected_mode == 0);
    if !meta.file_type().is_file()
        || (actual != expected_mode && !masked)
        || meta.uid() != current_uid()
        || meta.len() > limit as u64
    {
        return Err(err_lifecycle("invalid managed release file"));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| err_lifecycle("failed reading managed release file"))?;
    if buf.len() > limit {
        return Err(err_lifecycle("managed release file exceeds its limit"));
    }
    Ok(buf)
}

fn sync_dir(path: &Path) -> Result<(), PluginError> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts
        .open(path)
        .map_err(|_| err_lifecycle("failed to open directory for fsync"))?;
    file.sync_all()
        .map_err(|_| err_lifecycle("failed to fsync directory"))
}

struct StageLock {
    _file: File,
    state: PathBuf,
}

fn lock_state(home: &Path) -> Result<Option<StageLock>, PluginError> {
    check_directory(home, false)?;
    let state = home.join("tixology-releases");
    if fs::symlink_metadata(&state).is_err() {
        return Ok(None);
    }
    check_directory(&state, true)?;
    let lock_path = state.join("stage.lock");
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts
        .open(&lock_path)
        .map_err(|_| err_lifecycle("invalid release state lock"))?;
    let meta = file
        .metadata()
        .map_err(|_| err_lifecycle("invalid release state lock"))?;
    if !meta.file_type().is_file() || (meta.mode() & 0o7777) != 0o600 || meta.uid() != current_uid()
    {
        return Err(err_lifecycle("invalid release state lock"));
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(err_lifecycle("failed to acquire release stage lock"));
    }
    Ok(Some(StageLock { _file: file, state }))
}

fn process_id(inspector: &dyn ProcessInspector, pid: u32) -> Result<ProcessIdentity, PluginError> {
    let Some(started) = inspector.process_start(pid) else {
        return Err(err_lifecycle(
            "cannot verify managed release process identity",
        ));
    };
    let prefix = format!("{} ", current_uid());
    if started.is_empty() || !started.starts_with(&prefix) || started.len() > 128 {
        return Err(err_lifecycle(
            "cannot verify managed release process identity",
        ));
    }
    Ok(ProcessIdentity {
        pid,
        start: started,
    })
}

fn valid_process_row(row: &ProcessIdentity) -> bool {
    let prefix = format!("{} ", current_uid());
    row.pid > 0 && row.start.starts_with(&prefix) && row.start.len() <= 128
}

fn scope_fields_ok(scope: &CodexScope) -> bool {
    is_project_name(&scope.project)
        && is_digest64(&scope.signer)
        && scope.workspace.len() <= 4096
        && Path::new(&scope.workspace).is_absolute()
        && scope.origin.len() <= 1024
}

fn check_scope(scope: &CodexScope) -> Result<(), PluginError> {
    if !scope_fields_ok(scope) {
        return Err(err_lifecycle("invalid managed release launch scope"));
    }
    let url =
        Url::parse(&scope.origin).map_err(|_| err_lifecycle("invalid managed release origin"))?;
    let is_loopback = matches!(
        url.host(),
        Some(Host::Domain("localhost"))
            | Some(Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            | Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    let normalized_url = url.as_str().trim_end_matches('/');
    if normalized_url != scope.origin
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.scheme() != "https" && !(url.scheme() == "http" && is_loopback))
    {
        return Err(err_lifecycle("invalid managed release origin"));
    }
    let ws = Path::new(&scope.workspace);
    let canon = fs::canonicalize(ws)
        .map_err(|_| err_lifecycle("managed release workspace must be canonical"))?;
    if !ws.is_dir() || canon.as_os_str() != ws.as_os_str() {
        return Err(err_lifecycle("managed release workspace must be canonical"));
    }
    Ok(())
}

fn selection_record_ok(row: &SelectionReceipt, home: &Path) -> bool {
    row.format == 1
        && row.home == home.to_string_lossy()
        && is_ref32(&row.reference)
        && is_sha40(&row.commit)
        && is_digest64(&row.manifest_sha256)
        && scope_fields_ok(&row.scope)
}

fn read_registry(state: &Path, policy: &CodexReleasesPolicy) -> Result<RegistryState, PluginError> {
    let path = state.join("registry.json");
    let raw = match read_file_bytes(&path, 0o600, policy.limits.max_registry_bytes, false) {
        Ok(b) => b,
        Err(err) if err.kind == PluginErrorKind::NotFound => return Ok(RegistryState::default()),
        Err(err) => return Err(err),
    };
    let val: RegistryState = serde_json::from_slice(&raw)
        .map_err(|_| err_lifecycle("invalid managed release registry"))?;
    if val.format != 1
        || val.active.as_deref().is_some_and(|s| !is_sha40(s))
        || val.previous.as_deref().is_some_and(|s| !is_sha40(s))
        || val.rejected.iter().any(|s| !is_sha40(s))
    {
        return Err(err_lifecycle("invalid managed release registry"));
    }
    let home = state
        .parent()
        .ok_or_else(|| err_lifecycle("state has no parent"))?;
    for (key, row) in &val.refs {
        if !selection_record_ok(&row.receipt, home)
            || &row.receipt.reference != key
            || !valid_process_row(&row.launcher)
            || row.host.as_ref().is_some_and(|h| !valid_process_row(h))
        {
            return Err(err_lifecycle("invalid managed release reference"));
        }
    }
    for (session, key) in &val.sessions {
        if !is_session_uuid(session) || !is_ref32(key) || !val.refs.contains_key(key) {
            return Err(err_lifecycle("invalid managed release session"));
        }
    }
    Ok(val)
}

fn write_registry(
    state: &Path,
    value: &RegistryState,
    policy: &CodexReleasesPolicy,
) -> Result<(), PluginError> {
    let val = serde_json::to_value(value)
        .map_err(|_| err_lifecycle("failed to serialize managed release registry"))?;
    let mut data = python_json_compact_ascii(&val)
        .map_err(|_| err_lifecycle("failed to serialize managed release registry"))?
        .into_bytes();
    data.push(b'\n');
    if data.len() > policy.limits.max_registry_bytes {
        return Err(err_lifecycle("managed release registry is full"));
    }
    let mut temp = TempBuilder::new()
        .prefix(".registry-")
        .tempfile_in(state)
        .map_err(|_| err_lifecycle("failed creating temp registry file"))?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| err_lifecycle("failed setting registry permissions"))?;
    temp.write_all(&data)
        .and_then(|_| temp.flush())
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|_| err_lifecycle("failed writing temp registry file"))?;
    temp.persist(state.join("registry.json"))
        .map_err(|_| err_lifecycle("failed replacing registry.json"))?;
    sync_dir(state)
}

#[allow(clippy::too_many_arguments)]
fn validate_release_fields(
    format: u32,
    status: &str,
    commit: &str,
    candidate: &str,
    marketplace: &str,
    tag: &str,
    plugin_version: &str,
    bundle_sha256: &str,
) -> bool {
    format == 1
        && status == "pending"
        && is_sha40(commit)
        && candidate == format!("release-{commit}")
        && marketplace == alias_for(commit)
        && is_release_tag(tag, commit)
        && is_semver3(plugin_version)
        && is_digest64(bundle_sha256)
}

fn read_pending(state: &Path, name: &str) -> Result<Option<CodexReleaseRecord>, PluginError> {
    let raw = match read_file_bytes(&state.join(name), 0o600, 4096, false) {
        Ok(b) => b,
        Err(err) if err.kind == PluginErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let row: CodexReleaseRecord =
        serde_json::from_slice(&raw).map_err(|_| err_lifecycle("invalid pending release"))?;
    if !validate_release_fields(
        row.format,
        &row.status,
        &row.commit,
        &row.candidate,
        &row.marketplace,
        &row.tag,
        &row.plugin_version,
        &row.bundle_sha256,
    ) || (name == "local.json") != row.tag.starts_with("local-")
    {
        return Err(err_lifecycle("invalid pending release"));
    }
    Ok(Some(row))
}

fn pick_pending(
    state: &Path,
    rejected: &[String],
) -> Result<Option<CodexReleaseRecord>, PluginError> {
    let local = read_pending(state, "local.json")?;
    if let Some(ref l) = local
        && !rejected.contains(&l.commit)
    {
        return Ok(local);
    }
    let stable = read_pending(state, "pending.json")?;
    Ok(stable.or(local))
}

fn read_anchor(state: &Path, sha: &str) -> Result<CodexReleaseAnchor, PluginError> {
    let raw = read_file_bytes(
        &state.join(format!("release-{sha}.json")),
        0o600,
        4096,
        false,
    )?;
    let row: CodexReleaseAnchor =
        serde_json::from_slice(&raw).map_err(|_| err_lifecycle("invalid staged release anchor"))?;
    if !validate_release_fields(
        row.format,
        &row.status,
        &row.commit,
        &row.candidate,
        &row.marketplace,
        &row.tag,
        &row.plugin_version,
        &row.bundle_sha256,
    ) || !is_digest64(&row.manifest_sha256)
        || !is_digest64(&row.marketplace_sha256)
        || row.commit != sha
    {
        return Err(err_lifecycle("invalid staged release anchor"));
    }
    Ok(row)
}

fn inventory(
    root: &Path,
    files: &BTreeMap<String, InventoryFileEntry>,
    limit: usize,
    native_cache: bool,
) -> Result<(), PluginError> {
    let mut expected_dirs: BTreeSet<String> = BTreeSet::new();
    for name in files.keys() {
        let mut p = Path::new(name);
        while let Some(parent) = p.parent() {
            if parent.as_os_str().is_empty() {
                break;
            }
            expected_dirs.insert(parent.to_string_lossy().replace('\\', "/"));
            p = parent;
        }
    }

    let mut stack = vec![root.to_path_buf()];
    let mut count = 0usize;
    let mut total = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|_| err_lifecycle("failed scanning staged release directory"))?;
        for entry in entries {
            let entry = entry.map_err(|_| err_lifecycle("failed reading staged release entry"))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|_| err_lifecycle("failed stating staged release entry"))?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let rel = path
                .strip_prefix(root)
                .map_err(|_| err_lifecycle("staged path escaped root"))?
                .to_string_lossy()
                .replace('\\', "/");

            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                check_directory(&path, false)?;
                if native_cache && name_str == "__pycache__" {
                    continue;
                }
                if !expected_dirs.remove(&rel) {
                    return Err(err_lifecycle("staged release has an extra directory"));
                }
                stack.push(path);
            } else {
                if native_cache
                    && dir.file_name().and_then(|n| n.to_str()) == Some("__pycache__")
                    && path.extension().and_then(|e| e.to_str()) == Some("pyc")
                    && !meta.file_type().is_symlink()
                {
                    continue;
                }
                let record = files
                    .get(&rel)
                    .ok_or_else(|| err_lifecycle("staged release has an extra file"))?;
                let remaining = limit
                    .checked_sub(total)
                    .ok_or_else(|| err_lifecycle("staged release exceeds bundle size limit"))?;
                let data = read_file_bytes(&path, record.mode, remaining, native_cache)?;
                if hex::encode(Sha256::digest(&data)) != record.sha256 {
                    return Err(err_lifecycle("staged release file differs from its digest"));
                }
                total = total.saturating_add(data.len());
                count += 1;
            }
        }
    }
    if !expected_dirs.is_empty() || count != files.len() {
        return Err(err_lifecycle("staged release inventory is incomplete"));
    }
    Ok(())
}

fn verify_staged_release(
    state: &Path,
    row: &CodexReleaseAnchor,
    codex_version: Option<&str>,
    policy: &CodexReleasesPolicy,
) -> Result<(PathBuf, BTreeMap<String, InventoryFileEntry>), PluginError> {
    let root = state.join(&row.candidate);
    check_directory(&root, true)?;
    let raw = read_file_bytes(
        &root.join("manifest.json"),
        0o600,
        policy.limits.max_bundle_bytes,
        false,
    )?;
    if hex::encode(Sha256::digest(&raw)) != row.manifest_sha256 {
        return Err(err_lifecycle(
            "staged release manifest differs from its digest anchor",
        ));
    }
    let manifest: ReleaseManifestFile = serde_json::from_slice(&raw)
        .map_err(|_| err_lifecycle("staged release manifest is invalid"))?;
    if manifest.format != 1
        || manifest.tag != row.tag
        || manifest.commit != row.commit
        || manifest.plugin_version != row.plugin_version
        || manifest.codex_versions.iter().any(|v| !is_semver3(v))
        || codex_version.is_some_and(|v| !manifest.codex_versions.iter().any(|cv| cv == v))
        || manifest.files.len() > policy.limits.max_files
        || !policy
            .required_bundle_files
            .iter()
            .all(|req| manifest.files.contains_key(req))
    {
        return Err(err_lifecycle(
            "staged release manifest or compatible Codex version is invalid",
        ));
    }
    let mut files = BTreeMap::new();
    files.insert(
        "manifest.json".to_owned(),
        InventoryFileEntry {
            mode: 0o600,
            sha256: row.manifest_sha256.clone(),
        },
    );
    files.insert(
        ".agents/plugins/marketplace.json".to_owned(),
        InventoryFileEntry {
            mode: 0o644,
            sha256: row.marketplace_sha256.clone(),
        },
    );
    for (name, rec) in &manifest.files {
        if !approved_path(name) || !matches!(rec.mode, 0o644 | 0o755) || !is_digest64(&rec.sha256) {
            return Err(err_lifecycle(
                "staged release has an invalid inventory entry",
            ));
        }
        files.insert(format!("integrations/agent-turn/{name}"), rec.clone());
    }
    inventory(&root, &files, policy.limits.max_bundle_bytes, false)?;
    Ok((root, manifest.files))
}

pub fn hook_marketplace_bytes() -> Vec<u8> {
    python_json_dumps(&json!({
        "name": "tixology",
        "plugins": [{
            "name": "agent-turn",
            "source": { "source": "local", "path": "./integrations/agent-turn" },
            "policy": { "installation": "AVAILABLE", "authentication": "ON_INSTALL" }
        }]
    }))
    .expect("hook marketplace JSON is valid")
    .into_bytes()
}

pub fn verify_hook_marketplace(
    home: &Path,
    source_type: &str,
    source_path: &str,
) -> Result<bool, PluginError> {
    if source_type != "local" {
        return Ok(false);
    }
    let state = home.join("tixology-releases");
    let path = Path::new(source_path);
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(false);
    };
    let Some(sha) = name.strip_prefix("hook-marketplace-") else {
        return Ok(false);
    };
    if !is_sha40(sha) || path != state.join(format!("hook-marketplace-{sha}")) {
        return Ok(false);
    }
    check_directory(&state, true)?;
    let policy = embedded_codex_releases_policy();
    let mut row = read_anchor(&state, sha)?;
    if !row.tag.starts_with('v')
        || read_registry(&state, &policy)?
            .rejected
            .contains(&sha.to_owned())
    {
        return Ok(false);
    }
    row.candidate = name.to_owned();
    row.marketplace_sha256 = hex::encode(Sha256::digest(hook_marketplace_bytes()));
    let _ = verify_staged_release(&state, &row, None, &policy)?;
    Ok(true)
}

fn cache_paths(state: &Path, row: &CodexReleaseAnchor) -> (PathBuf, PathBuf) {
    let parent = state.parent().unwrap_or_else(|| Path::new("/"));
    (
        state.join("native-cache").join(&row.commit),
        parent.join("plugins/cache").join(&row.marketplace),
    )
}

fn exact_link(path: &Path, target: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
        && fs::read_link(path).is_ok_and(|t| t == target)
}

fn runtime_layout(
    row: &CodexReleaseAnchor,
    files: &BTreeMap<String, InventoryFileEntry>,
) -> (String, Vec<u8>, BTreeMap<String, InventoryFileEntry>) {
    let package = format!("cache/agent-turn/{}", row.plugin_version);
    let mut metadata = python_json_dumps(&json!({
        "name": row.marketplace,
        "plugins": [{
            "name": "agent-turn",
            "source": { "source": "local", "path": format!("./{package}") },
            "policy": { "installation": "AVAILABLE", "authentication": "ON_INSTALL" }
        }]
    }))
    .expect("runtime marketplace JSON is valid")
    .into_bytes();
    metadata.push(b'\n');
    let mut expected = BTreeMap::new();
    for (p, rec) in files {
        expected.insert(format!("{package}/{p}"), rec.clone());
    }
    expected.insert(
        ".agents/plugins/marketplace.json".to_owned(),
        InventoryFileEntry {
            mode: 0o600,
            sha256: hex::encode(Sha256::digest(&metadata)),
        },
    );
    (package, metadata, expected)
}

fn ensure_private_dir_all(dir: &Path, err_msg: &str) -> Result<(), PluginError> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while fs::symlink_metadata(cur).is_err() {
        missing.push(cur.to_path_buf());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    for p in missing.into_iter().rev() {
        match fs::create_dir(&p) {
            Ok(()) => {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
                    .map_err(|_| err_lifecycle(err_msg))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(err_lifecycle(err_msg)),
        }
    }
    Ok(())
}

fn copy_dir_preserving(src: &Path, dst: &Path) -> Result<(), PluginError> {
    ensure_private_dir_all(dst, "failed creating cache dir")?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700))
        .map_err(|_| err_lifecycle("failed setting cache dir mode"))?;
    for entry in fs::read_dir(src).map_err(|_| err_lifecycle("failed reading staged dir"))? {
        let entry = entry.map_err(|_| err_lifecycle("failed reading staged entry"))?;
        let s_path = entry.path();
        let d_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&s_path)
            .map_err(|_| err_lifecycle("failed stating staged entry"))?;
        if meta.file_type().is_dir() {
            copy_dir_preserving(&s_path, &d_path)?;
        } else if meta.file_type().is_file() {
            let mode = meta.mode() & 0o777;
            let bytes =
                fs::read(&s_path).map_err(|_| err_lifecycle("failed reading staged file"))?;
            let mut opts = OpenOptions::new();
            opts.write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let mut f = opts
                .open(&d_path)
                .map_err(|_| err_lifecycle("failed creating cache file"))?;
            f.set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|_| err_lifecycle("failed setting cache file mode"))?;
            f.write_all(&bytes)
                .and_then(|_| f.flush())
                .and_then(|_| f.sync_all())
                .map_err(|_| err_lifecycle("failed writing cache file"))?;
        } else {
            return Err(err_lifecycle("unexpected symlink in staged release"));
        }
    }
    sync_dir(dst)
}

fn add_cache(
    state: &Path,
    root: &Path,
    row: &CodexReleaseAnchor,
    files: &BTreeMap<String, InventoryFileEntry>,
    policy: &CodexReleasesPolicy,
) -> Result<(PathBuf, PathBuf), PluginError> {
    let (cache, link) = cache_paths(state, row);
    for p in [
        cache.parent().unwrap(),
        link.parent().unwrap().parent().unwrap(),
        link.parent().unwrap(),
    ] {
        if fs::symlink_metadata(p).is_err() {
            ensure_private_dir_all(p, "failed creating cache parent")?;
        }
        check_directory(p, false)?;
    }
    let (package, metadata, expected) = runtime_layout(row, files);
    if fs::symlink_metadata(&cache).is_err() {
        let temp = tempfile::Builder::new()
            .prefix(".cache-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(cache.parent().unwrap())
            .map_err(|_| err_lifecycle("failed creating temp cache dir"))?;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
            .map_err(|_| err_lifecycle("failed setting temp cache dir mode"))?;
        let child = temp.path().join("candidate");
        fs::create_dir(&child).map_err(|_| err_lifecycle("failed creating candidate dir"))?;
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700))
            .map_err(|_| err_lifecycle("failed setting candidate mode"))?;
        let dest = child.join(&package);
        copy_dir_preserving(&root.join("integrations/agent-turn"), &dest)?;
        let desc = child.join(".agents/plugins/marketplace.json");
        ensure_private_dir_all(
            desc.parent().unwrap(),
            "failed creating marketplace metadata dir",
        )?;
        fs::set_permissions(
            desc.parent().unwrap().parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .map_err(|_| err_lifecycle("failed setting .agents mode"))?;
        fs::set_permissions(desc.parent().unwrap(), fs::Permissions::from_mode(0o700))
            .map_err(|_| err_lifecycle("failed setting .agents/plugins mode"))?;
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut out = opts
            .open(&desc)
            .map_err(|_| err_lifecycle("failed creating marketplace.json"))?;
        out.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| err_lifecycle("failed setting marketplace.json mode"))?;
        out.write_all(&metadata)
            .and_then(|_| out.flush())
            .and_then(|_| out.sync_all())
            .map_err(|_| err_lifecycle("failed writing marketplace.json"))?;
        sync_dir(desc.parent().unwrap())?;
        sync_dir(desc.parent().unwrap().parent().unwrap())?;
        sync_dir(dest.parent().unwrap())?;
        sync_dir(dest.parent().unwrap().parent().unwrap())?;
        sync_dir(&child)?;
        inventory(&child, &expected, policy.limits.max_bundle_bytes, false)?;
        if let Err(err) = fs::rename(&child, &cache) {
            if fs::symlink_metadata(&cache).is_err() {
                return Err(err_lifecycle(format!(
                    "failed committing runtime cache: {err}"
                )));
            }
        } else {
            sync_dir(cache.parent().unwrap())?;
        }
    }
    check_directory(&cache, true)?;
    inventory(&cache, &expected, policy.limits.max_bundle_bytes, false)?;
    let target = cache.join("cache");
    if fs::symlink_metadata(&link).is_err() {
        symlink(&target, &link)
            .map_err(|_| err_lifecycle("failed creating Codex marketplace alias"))?;
        sync_dir(link.parent().unwrap())?;
    }
    if !exact_link(&link, &target) {
        return Err(err_lifecycle("foreign Codex marketplace alias"));
    }
    Ok((cache.clone(), cache.join(package).join("hooks/hooks.json")))
}

fn get_ref_mut<'a>(
    value: &'a mut RegistryState,
    reference: &str,
) -> Result<&'a mut RegistryRefRow, PluginError> {
    if !is_ref32(reference) {
        return Err(err_lifecycle("unrecognized managed release reference"));
    }
    value
        .refs
        .get_mut(reference)
        .ok_or_else(|| err_lifecycle("unrecognized managed release reference"))
}

fn get_ref<'a>(
    value: &'a RegistryState,
    reference: &str,
) -> Result<&'a RegistryRefRow, PluginError> {
    if !is_ref32(reference) {
        return Err(err_lifecycle("unrecognized managed release reference"));
    }
    value
        .refs
        .get(reference)
        .ok_or_else(|| err_lifecycle("unrecognized managed release reference"))
}

/// Reverify the selected release and publish a durable reference before startup.
#[allow(clippy::too_many_arguments)]
pub fn reserve(
    codex_home: &Path,
    scope: &CodexScope,
    codex_version: &str,
    resume: Option<&SelectionReceipt>,
    follow: bool,
    pin: Option<&str>,
    launcher_pid: u32,
    inspector: &dyn ProcessInspector,
) -> Result<Option<LaunchSelection>, PluginError> {
    check_scope(scope)?;
    if !is_semver3(codex_version) {
        return Err(err_lifecycle("invalid Codex version"));
    }
    let policy = embedded_codex_releases_policy();
    let Some(lock) = lock_state(codex_home)? else {
        if resume.is_some() || pin.is_some() {
            return Err(err_lifecycle("managed release pin state is unavailable"));
        }
        return Ok(None);
    };
    let state = &lock.state;
    let home = state
        .parent()
        .ok_or_else(|| err_lifecycle("state has no parent"))?;
    let mut value = read_registry(state, &policy)?;
    let staged = pick_pending(state, &value.rejected)?;

    if let Some(res) = resume {
        if !selection_record_ok(res, home) || &res.scope != scope {
            return Err(err_lifecycle(
                "managed release receipt scope does not match this launch",
            ));
        }
        if &get_ref(&value, &res.reference)?.receipt != res {
            return Err(err_lifecycle(
                "managed release receipt does not match its reference",
            ));
        }
        if res.manifest_sha256 != read_anchor(state, &res.commit)?.manifest_sha256 {
            return Err(err_lifecycle(
                "managed release receipt pin differs from its digest anchor",
            ));
        }
    }

    let sha: Option<String> = if let Some(pin_str) = pin {
        if resume.is_some() || follow {
            return Err(err_lifecycle("release pin requires a fresh launch"));
        }
        let Some((p_sha, p_digest)) = pin_str.split_once(':') else {
            return Err(err_lifecycle(
                "expected a commit:manifest_sha256 release pin",
            ));
        };
        if !is_sha40(p_sha) || !is_digest64(p_digest) {
            return Err(err_lifecycle(
                "expected a commit:manifest_sha256 release pin",
            ));
        }
        let pinned =
            read_anchor(state, p_sha).map_err(|_| err_lifecycle("release pin is not installed"))?;
        if pinned.manifest_sha256 != p_digest {
            return Err(err_lifecycle("release pin differs from its digest anchor"));
        }
        Some(p_sha.to_owned())
    } else if let Some(res) = resume
        && !follow
    {
        Some(res.commit.clone())
    } else if let Some(ref st) = staged
        && !value.rejected.contains(&st.commit)
    {
        Some(st.commit.clone())
    } else {
        value.active.clone()
    };

    if sha.is_none() && staged.is_none() {
        return Ok(None);
    }
    let Some(sha) = sha else {
        return Err(err_lifecycle(
            "managed release is rejected and no usable rollback is selected",
        ));
    };
    if value.rejected.contains(&sha) {
        return Err(err_lifecycle(
            "managed release is rejected and no usable rollback is selected",
        ));
    }

    let row = read_anchor(state, &sha)?;
    if let Some(ref st) = staged
        && st.commit == sha
        && !row.matches_pending(st)
    {
        return Err(err_lifecycle(
            "pending release differs from its digest anchor",
        ));
    }
    let (root, files) = verify_staged_release(state, &row, Some(codex_version), &policy)?;
    let reference = Uuid::new_v4().simple().to_string();
    let receipt = SelectionReceipt {
        format: 1,
        reference: reference.clone(),
        home: home.to_string_lossy().into_owned(),
        scope: scope.clone(),
        commit: sha.clone(),
        manifest_sha256: row.manifest_sha256.clone(),
    };
    let launcher = process_id(inspector, launcher_pid)?;
    value.refs.insert(
        reference.clone(),
        RegistryRefRow {
            receipt: receipt.clone(),
            launcher,
            host: None,
            retained: false,
        },
    );
    write_registry(state, &value, &policy)?;

    let (runtime, hook_path) = match add_cache(state, &root, &row, &files, &policy) {
        Ok(pair) => pair,
        Err(err) => {
            value.refs.remove(&reference);
            let _ = write_registry(state, &value, &policy);
            return Err(err);
        }
    };

    let marketplace = row.marketplace.clone();
    let plugin_id = format!("agent-turn@{marketplace}");
    let settings = [
        "plugins.agent-turn@tixology.enabled=false".to_owned(),
        format!("plugins.{plugin_id}.enabled=true"),
        format!(
            "marketplaces.{marketplace}.source={}",
            serde_json::to_string(&runtime.to_string_lossy().into_owned()).unwrap()
        ),
        format!("marketplaces.{marketplace}.source_type=\"local\""),
    ];
    let mut options = Vec::with_capacity(settings.len() * 2);
    for setting in settings {
        options.push("-c".to_owned());
        options.push(setting);
    }
    let awaiting_activation = staged
        .as_ref()
        .is_some_and(|st| st.commit == sha && value.active.as_deref() != Some(sha.as_str()));
    Ok(Some(LaunchSelection {
        receipt,
        options,
        plugin_id,
        hook_path,
        reference,
        pending: awaiting_activation,
    }))
}

pub fn bind(
    codex_home: &Path,
    reference: &str,
    launcher_pid: u32,
    host_pid: u32,
    retained: bool,
    inspector: &dyn ProcessInspector,
) -> Result<(), PluginError> {
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let mut value = read_registry(&lock.state, &policy)?;
    let caller = process_id(inspector, launcher_pid)?;
    let host = process_id(inspector, host_pid)?;
    let row = get_ref_mut(&mut value, reference)?;
    if row.launcher != caller {
        return Err(err_lifecycle(
            "only the reserving launcher can bind the managed host",
        ));
    }
    if row.host.as_ref().is_some_and(|h| h != &host) {
        return Err(err_lifecycle(
            "managed release reference already binds a different host",
        ));
    }
    row.host = Some(host);
    row.retained |= retained;
    write_registry(&lock.state, &value, &policy)
}

pub fn remember_session(
    codex_home: &Path,
    reference: &str,
    session: &str,
    previous: Option<&str>,
) -> Result<(), PluginError> {
    if !is_session_uuid(session) {
        return Err(err_lifecycle("invalid Codex session ID"));
    }
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let mut value = read_registry(&lock.state, &policy)?;
    let after = get_ref(&value, reference)?.receipt.clone();
    let prior = value.sessions.get(session).cloned();
    if let Some(prev) = previous
        && prior.as_deref() != Some(prev)
        && prior.as_deref() != Some(reference)
    {
        return Err(err_lifecycle(
            "Codex session changed during release selection",
        ));
    }
    if let Some(ref p_ref) = prior {
        let before = value.refs[p_ref].receipt.clone();
        let same = if previous == Some(p_ref.as_str()) {
            before.home == after.home && before.scope == after.scope
        } else {
            before.home == after.home
                && before.scope == after.scope
                && before.commit == after.commit
                && before.manifest_sha256 == after.manifest_sha256
        };
        if !same {
            return Err(err_lifecycle(
                "Codex session is already pinned to a different managed release",
            ));
        }
        if p_ref == reference {
            return Ok(());
        }
    }
    value
        .sessions
        .insert(session.to_owned(), reference.to_owned());
    write_registry(&lock.state, &value, &policy)
}

pub fn session_receipt(
    codex_home: &Path,
    session: &str,
) -> Result<Option<SelectionReceipt>, PluginError> {
    if !is_session_uuid(session) {
        return Err(err_lifecycle("invalid Codex session ID"));
    }
    let policy = embedded_codex_releases_policy();
    let Some(lock) = lock_state(codex_home)? else {
        return Ok(None);
    };
    let value = read_registry(&lock.state, &policy)?;
    Ok(value
        .sessions
        .get(session)
        .and_then(|r| value.refs.get(r))
        .map(|row| row.receipt.clone()))
}

fn is_managed_release_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
        && fs::read_link(path)
            .ok()
            .and_then(|t| t.to_str().map(str::to_owned))
            .and_then(|s| s.strip_prefix("release-").map(is_sha40))
            .unwrap_or(false)
}

fn publish_current(
    state: &Path,
    value: &RegistryState,
    policy: &CodexReleasesPolicy,
) -> Result<Option<String>, PluginError> {
    let link = state.join("current");
    let existing = if fs::symlink_metadata(&link).is_ok() {
        if !is_managed_release_link(&link) {
            return Err(err_lifecycle("current is not a managed release link"));
        }
        fs::read_link(&link)
            .ok()
            .and_then(|t| t.to_str().map(str::to_owned))
    } else {
        None
    };
    let Some(ref sha) = value.active else {
        if existing.is_some() {
            fs::remove_file(&link).map_err(|_| err_lifecycle("failed removing current link"))?;
            sync_dir(state)?;
        }
        return Ok(None);
    };
    if value.rejected.contains(sha) {
        return Err(err_lifecycle("current release is rejected"));
    }
    let (root, _) = verify_staged_release(state, &read_anchor(state, sha)?, None, policy)?;
    let root_name = root.file_name().unwrap().to_string_lossy().into_owned();
    if existing.as_deref() != Some(root_name.as_str()) {
        let tmp = state.join(format!(".current-{}", Uuid::new_v4().simple()));
        symlink(&root_name, &tmp)
            .map_err(|_| err_lifecycle("failed creating temp current link"))?;
        if let Err(err) = fs::rename(&tmp, &link) {
            let _ = fs::remove_file(&tmp);
            return Err(err_lifecycle(format!(
                "failed updating current link: {err}"
            )));
        }
        sync_dir(state)?;
    }
    Ok(Some(root.to_string_lossy().into_owned()))
}

fn refresh_current(state: &Path, value: &RegistryState, policy: &CodexReleasesPolicy) {
    if publish_current(state, value, policy).is_err() {
        let link = state.join("current");
        if is_managed_release_link(&link)
            && let Ok(target) = fs::read_link(&link)
            && let Some(sha) = target.to_str().and_then(|s| s.strip_prefix("release-"))
            && value.rejected.iter().any(|r| r == sha)
        {
            let _ = fs::remove_file(&link);
            let _ = sync_dir(state);
        }
    }
}

pub fn repair_current(codex_home: &Path) -> Result<Option<String>, PluginError> {
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let value = read_registry(&lock.state, &policy)?;
    publish_current(&lock.state, &value, &policy)
}

pub fn mark_good(codex_home: &Path, reference: &str) -> Result<bool, PluginError> {
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let state = &lock.state;
    let mut value = read_registry(state, &policy)?;
    let receipt = get_ref(&value, reference)?.receipt.clone();
    let sha = receipt.commit.clone();
    if value.rejected.contains(&sha) {
        return Err(err_lifecycle("rejected release cannot become active"));
    }
    if value.active.as_deref() == Some(sha.as_str()) {
        if !exact_link(&state.join("current"), Path::new(&format!("release-{sha}"))) {
            refresh_current(state, &value, &policy);
        }
        return Ok(true);
    }
    let Some(staged) = pick_pending(state, &value.rejected)? else {
        return Ok(false);
    };
    if staged.commit != sha {
        return Ok(false);
    }
    let row = read_anchor(state, &sha)?;
    if row.manifest_sha256 != receipt.manifest_sha256 {
        return Err(err_lifecycle("managed release pin changed"));
    }
    let (_, files) = verify_staged_release(state, &row, None, &policy)?;
    let (cache, alias_path) = cache_paths(state, &row);
    check_directory(&cache, true)?;
    let (_, _, runtime_files) = runtime_layout(&row, &files);
    inventory(
        &cache,
        &runtime_files,
        policy.limits.max_bundle_bytes,
        false,
    )?;
    if !exact_link(&alias_path, &cache.join("cache")) {
        return Err(err_lifecycle("managed release alias changed"));
    }
    value.previous = value.active.clone();
    value.active = Some(sha);
    write_registry(state, &value, &policy)?;
    refresh_current(state, &value, &policy);
    Ok(true)
}

pub fn reject(codex_home: &Path, reference: &str) -> Result<(), PluginError> {
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let state = &lock.state;
    let mut value = read_registry(state, &policy)?;
    let sha = get_ref(&value, reference)?.receipt.commit.clone();
    if value.rejected.contains(&sha) {
        refresh_current(state, &value, &policy);
        return Ok(());
    }
    value.rejected.push(sha.clone());
    if value.active.as_deref() == Some(sha.as_str()) {
        value.active = value.previous.take();
    } else if value.previous.as_deref() == Some(sha.as_str()) {
        value.previous = None;
    }
    write_registry(state, &value, &policy)?;
    refresh_current(state, &value, &policy);
    Ok(())
}

fn process_status(inspector: &dyn ProcessInspector, identity: &ProcessIdentity) -> &'static str {
    match inspector.process_start(identity.pid) {
        None => "unknown",
        Some(started) if started == identity.start => "live",
        Some(_) => "exited",
    }
}

fn retire(
    state: &Path,
    row: &CodexReleaseAnchor,
    policy: &CodexReleasesPolicy,
) -> Result<String, PluginError> {
    let (root, files) = verify_staged_release(state, row, None, policy)?;
    let (cache, link) = cache_paths(state, row);
    if fs::symlink_metadata(&cache).is_ok() {
        check_directory(cache.parent().unwrap(), false)?;
        check_directory(&cache, true)?;
        let (_, _, expected) = runtime_layout(row, &files);
        inventory(&cache, &expected, policy.limits.max_bundle_bytes, false)?;
    }
    if fs::symlink_metadata(&link).is_ok() {
        check_directory(link.parent().unwrap().parent().unwrap(), false)?;
        check_directory(link.parent().unwrap(), false)?;
        if !exact_link(&link, &cache.join("cache")) {
            return Err(err_lifecycle("foreign alias must remain in place"));
        }
        fs::remove_file(&link).map_err(|_| err_lifecycle("failed removing alias"))?;
        sync_dir(link.parent().unwrap())?;
    }
    if cache.exists() {
        fs::remove_dir_all(&cache).map_err(|_| err_lifecycle("failed removing runtime cache"))?;
        sync_dir(cache.parent().unwrap())?;
    }
    fs::remove_dir_all(&root).map_err(|_| err_lifecycle("failed removing staged release"))?;
    sync_dir(state)?;
    Ok(root.file_name().unwrap().to_string_lossy().into_owned())
}

fn collect_locked(
    state: &Path,
    value: &mut RegistryState,
    policy: &CodexReleasesPolicy,
    inspector: &dyn ProcessInspector,
) -> Result<CollectReport, PluginError> {
    let mut retained: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(ref active) = value.active {
        retained
            .entry(format!("release-{active}"))
            .or_default()
            .push("active good selection".to_owned());
    }
    if let Some(ref prev) = value.previous {
        retained
            .entry(format!("release-{prev}"))
            .or_default()
            .push("previous good selection".to_owned());
    }
    for name in ["local.json", "pending.json"] {
        if let Some(staged) = read_pending(state, name)?
            && !value.rejected.contains(&staged.commit)
        {
            retained
                .entry(staged.candidate)
                .or_default()
                .push("pending selection".to_owned());
        }
    }
    let session_refs: BTreeSet<String> = value.sessions.values().cloned().collect();
    let mut stale = Vec::new();
    let mut observed: BTreeMap<(u32, String), &'static str> = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_millis(policy.limits.inspection_window_ms);

    for (reference, row) in &value.refs {
        let status = if row.retained || session_refs.contains(reference) {
            "retained handoff or session"
        } else {
            let identity = row.host.as_ref().unwrap_or(&row.launcher);
            let key = (identity.pid, identity.start.clone());
            if !observed.contains_key(&key)
                && observed.len() < policy.limits.max_inspections
                && Instant::now() < deadline
            {
                observed.insert(key.clone(), process_status(inspector, identity));
            }
            let result = observed.get(&key).copied().unwrap_or("inspection deferred");
            if row.host.is_some() {
                result
            } else if result == "live" {
                "live reservation"
            } else {
                "unknown launch outcome"
            }
        };
        if status == "exited" {
            stale.push(reference.clone());
        } else {
            retained
                .entry(format!("release-{}", row.receipt.commit))
                .or_default()
                .push(status.to_owned());
        }
    }
    if !stale.is_empty() {
        for r in stale {
            value.refs.remove(&r);
        }
        write_registry(state, value, policy)?;
    }

    let mut removed = Vec::new();
    let mut entries: Vec<PathBuf> = fs::read_dir(state)
        .map_err(|_| err_lifecycle("failed scanning release state"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(sha) = name.strip_prefix("release-")
            && is_sha40(sha)
            && !retained.contains_key(name)
        {
            match read_anchor(state, sha) {
                Ok(row) => {
                    let manifest_path = path.join("manifest.json");
                    let Ok(lease) = File::open(&manifest_path) else {
                        retained.insert(
                            name.to_owned(),
                            vec!["ownership or release inventory could not be verified".to_owned()],
                        );
                        continue;
                    };
                    let rc =
                        unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                    if rc != 0 {
                        retained.insert(name.to_owned(), vec!["live hook".to_owned()]);
                        continue;
                    }
                    match retire(state, &row, policy) {
                        Ok(done) => removed.push(done),
                        Err(_) => {
                            retained.insert(
                                name.to_owned(),
                                vec![
                                    "ownership or release inventory could not be verified"
                                        .to_owned(),
                                ],
                            );
                        }
                    }
                }
                Err(_) => {
                    retained.insert(
                        name.to_owned(),
                        vec!["ownership or release inventory could not be verified".to_owned()],
                    );
                }
            }
        } else if let Some(rest) = name.strip_prefix(".current-")
            && is_ref32(rest)
            && is_managed_release_link(&path)
        {
            if fs::remove_file(&path).is_ok() {
                let _ = sync_dir(state);
                removed.push(name.to_owned());
            } else {
                retained.insert(
                    name.to_owned(),
                    vec!["current link debris could not be safely removed".to_owned()],
                );
            }
        } else if name.starts_with(".stage-") {
            if check_directory(&path, true).is_ok() && fs::remove_dir_all(&path).is_ok() {
                let _ = sync_dir(state);
                removed.push(name.to_owned());
            } else {
                retained.insert(
                    name.to_owned(),
                    vec!["staging debris could not be safely removed".to_owned()],
                );
            }
        } else if name.starts_with(".registry-") {
            if read_file_bytes(&path, 0o600, policy.limits.max_registry_bytes, false).is_ok()
                && fs::remove_file(&path).is_ok()
            {
                let _ = sync_dir(state);
                removed.push(name.to_owned());
            } else {
                retained.insert(
                    name.to_owned(),
                    vec!["staging debris could not be safely removed".to_owned()],
                );
            }
        }
    }
    let runtime = state.join("native-cache");
    if fs::symlink_metadata(&runtime).is_ok() {
        match check_directory(&runtime, false) {
            Ok(()) => {
                if let Ok(entries) = fs::read_dir(&runtime) {
                    let mut cache_debris = Vec::new();
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with(".cache-") {
                            cache_debris.push((name, entry.path()));
                        }
                    }
                    cache_debris.sort_by(|a, b| a.0.cmp(&b.0));
                    for (name, path) in cache_debris {
                        let rel = format!("native-cache/{name}");
                        if check_directory(&path, true).is_ok() && fs::remove_dir_all(&path).is_ok()
                        {
                            let _ = sync_dir(&runtime);
                            removed.push(rel);
                        } else {
                            retained.insert(
                                rel,
                                vec!["staging debris could not be safely removed".to_owned()],
                            );
                        }
                    }
                }
            }
            Err(_) => {
                retained.insert(
                    "native-cache".to_owned(),
                    vec!["runtime staging ownership could not be verified".to_owned()],
                );
            }
        }
    }
    Ok(CollectReport { removed, retained })
}

pub fn collect(
    codex_home: &Path,
    inspector: &dyn ProcessInspector,
) -> Result<CollectReport, PluginError> {
    let policy = embedded_codex_releases_policy();
    let Some(lock) = lock_state(codex_home)? else {
        return Ok(CollectReport {
            removed: Vec::new(),
            retained: BTreeMap::new(),
        });
    };
    let mut value = read_registry(&lock.state, &policy)?;
    collect_locked(&lock.state, &mut value, &policy, inspector)
}

pub fn finish(
    codex_home: &Path,
    reference: &str,
    retained: bool,
    launcher_pid: u32,
    inspector: &dyn ProcessInspector,
) -> Result<CollectReport, PluginError> {
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let mut value = read_registry(&lock.state, &policy)?;
    if !retained && is_ref32(reference) && !value.refs.contains_key(reference) {
        return collect_locked(&lock.state, &mut value, &policy, inspector);
    }
    let can_delete = {
        let row = get_ref(&value, reference)?;
        match row.host.as_ref() {
            Some(host) => process_status(inspector, host) == "exited",
            None => process_id(inspector, launcher_pid).is_ok_and(|c| c == row.launcher),
        }
    };
    if retained {
        get_ref_mut(&mut value, reference)?.retained = true;
    } else if can_delete {
        value.refs.remove(reference);
        value.sessions.retain(|_, v| v != reference);
    } else {
        get_ref_mut(&mut value, reference)?.retained = false;
        value.sessions.retain(|_, v| v != reference);
    }
    write_registry(&lock.state, &value, &policy)?;
    collect_locked(&lock.state, &mut value, &policy, inspector)
}

pub fn cancel(
    codex_home: &Path,
    reference: &str,
    launcher_pid: u32,
    inspector: &dyn ProcessInspector,
) -> Result<bool, PluginError> {
    let policy = embedded_codex_releases_policy();
    let lock = lock_state(codex_home)?
        .ok_or_else(|| err_lifecycle("managed release state is unavailable"))?;
    let mut value = read_registry(&lock.state, &policy)?;
    let caller = process_id(inspector, launcher_pid)?;
    let in_session = value.sessions.values().any(|v| v == reference);
    let row = get_ref(&value, reference)?;
    if row.host.is_some() || row.retained || in_session || row.launcher != caller {
        return Ok(false);
    }
    value.refs.remove(reference);
    write_registry(&lock.state, &value, &policy)?;
    Ok(true)
}

/// Resolve the private inventory lock path matching `codex_inventory_lock.py`.
pub fn codex_inventory_lock(env_map: &BTreeMap<String, String>) -> Result<PathBuf, PluginError> {
    let namespace = env_map
        .get("TIXOLOGY_SESSION_INVENTORY")
        .map(String::as_str)
        .unwrap_or("");
    if env_map
        .get("TIXOLOGY_SESSION_SOCKET")
        .is_none_or(String::is_empty)
        || env_map
            .get("TIXOLOGY_SESSION_CAPABILITY")
            .is_none_or(String::is_empty)
        || !is_digest64(&namespace.to_ascii_lowercase())
    {
        return Err(err_lifecycle("Start the scoped Tix signing session first"));
    }
    let mut base_opt = None;
    for key in ["XDG_STATE_HOME", "XDG_CONFIG_HOME", "HOME"] {
        if let Some(raw) = env_map.get(key)
            && Path::new(raw).is_absolute()
        {
            base_opt = Some(if key == "HOME" {
                Path::new(raw).join(".local/state")
            } else {
                PathBuf::from(raw)
            });
            break;
        }
    }
    let base = base_opt.ok_or_else(|| err_lifecycle("No absolute Tix state directory"))?;
    let path = base
        .join("tixology/credentials")
        .join(format!("{namespace}.lock"));
    let canon = fs::canonicalize(&path)
        .map_err(|_| err_lifecycle("Use a canonical inventory path without symlinks"))?;
    if canon != path {
        return Err(err_lifecycle(
            "Use a canonical inventory path without symlinks",
        ));
    }
    let dir_meta = fs::symlink_metadata(path.parent().unwrap())
        .map_err(|_| err_lifecycle("credential directory unavailable"))?;
    let lock_meta =
        fs::symlink_metadata(&path).map_err(|_| err_lifecycle("inventory lock unavailable"))?;
    if !dir_meta.file_type().is_dir()
        || !lock_meta.file_type().is_file()
        || lock_meta.nlink() != 1
        || lock_meta.len() != 0
        || dir_meta.uid() != current_uid()
        || lock_meta.uid() != current_uid()
        || (dir_meta.mode() & 0o077) != 0
        || (lock_meta.mode() & 0o077) != 0
    {
        return Err(err_lifecycle(
            "Expected an owner-only credential directory and private inventory lock",
        ));
    }
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexMode {
    pub eligible: bool,
    pub exact_session: Option<String>,
    pub interactive: bool,
}

pub fn parse_codex_mode(args: &[String], managed_worker: bool) -> Result<CodexMode, PluginError> {
    let policy = embedded_codex_releases_policy();
    let builder_keys: BTreeSet<&str> = policy
        .builder_allowed_config_keys
        .iter()
        .map(String::as_str)
        .collect();
    let mut frontend: Option<&str> = None;
    let mut interactive = true;
    let mut exact: Option<String> = None;
    let mut index = 0usize;
    while index < args.len() {
        let argument = &args[index];
        let (option, value_opt) = match argument.split_once('=') {
            Some((o, v)) => (o, Some(v)),
            None => (argument.as_str(), None),
        };
        index += 1;
        if argument == "--" {
            return Ok(CodexMode {
                eligible: true,
                exact_session: exact,
                interactive,
            });
        }
        if managed_worker
            && frontend == Some("exec")
            && matches!(option, "-c" | "--config" | "--enable")
        {
            let value = match value_opt {
                Some(v) => v,
                None => {
                    if index == args.len() {
                        return Ok(CodexMode {
                            eligible: false,
                            exact_session: None,
                            interactive: false,
                        });
                    }
                    let v = args[index].as_str();
                    index += 1;
                    v
                }
            };
            if option == "--enable" {
                if value != "network_proxy" {
                    return Ok(CodexMode {
                        eligible: false,
                        exact_session: None,
                        interactive: false,
                    });
                }
            } else if !value
                .split_once('=')
                .is_some_and(|(k, _)| builder_keys.contains(k))
            {
                return Ok(CodexMode {
                    eligible: false,
                    exact_session: None,
                    interactive: false,
                });
            }
        } else if matches!(
            option,
            "-m" | "--model" | "-s" | "--sandbox" | "-a" | "--ask-for-approval" | "--color"
        ) {
            if value_opt.is_none() {
                if index == args.len() || args[index].starts_with('-') {
                    return Ok(CodexMode {
                        eligible: false,
                        exact_session: exact,
                        interactive,
                    });
                }
                index += 1;
            }
        } else if matches!(
            argument.as_str(),
            "--json" | "--strict-config" | "--skip-git-repo-check" | "--no-daemon"
        ) {
            continue;
        } else if (argument == "exec" || argument == "e") && frontend.is_none() {
            frontend = Some("exec");
            interactive = false;
        } else if argument == "resume" && matches!(frontend, None | Some("exec")) {
            if index >= args.len() || !is_session_uuid_ci(&args[index]) {
                return Err(err_lifecycle(
                    "use an exact Codex session ID to resume an enrolled home",
                ));
            }
            exact = Some(args[index].to_ascii_lowercase());
            frontend = Some("resume");
            index += 1;
        } else if argument.starts_with('-')
            || matches!(
                argument.as_str(),
                "fork"
                    | "review"
                    | "app"
                    | "app-server"
                    | "remote-control"
                    | "login"
                    | "logout"
                    | "plugin"
                    | "features"
                    | "mcp"
                    | "cloud"
                    | "agents"
                    | "queue"
                    | "sandbox"
                    | "debug"
                    | "completion"
                    | "apply"
                    | "doctor"
                    | "update"
            )
        {
            if exact.is_none()
                && let Some(pos) = args[index..].iter().position(|a| a == "resume")
            {
                let resume_idx = index + pos + 1;
                if resume_idx >= args.len() || !is_session_uuid_ci(&args[resume_idx]) {
                    return Err(err_lifecycle(
                        "use an exact Codex session ID to resume an enrolled home",
                    ));
                }
                exact = Some(args[resume_idx].to_ascii_lowercase());
            }
            return Ok(CodexMode {
                eligible: false,
                exact_session: exact,
                interactive,
            });
        } else {
            return Ok(CodexMode {
                eligible: true,
                exact_session: exact,
                interactive,
            });
        }
    }
    Ok(CodexMode {
        eligible: true,
        exact_session: exact,
        interactive,
    })
}

/// Shield the canonical Codex marketplace checkout from native Git auto-upgrade.
pub fn marketplace_guard(home: &Path) -> Result<(Vec<String>, bool), PluginError> {
    let path = home.join("config.toml");
    if !path.exists() {
        return Ok((Vec::new(), false));
    }
    let raw =
        fs::read_to_string(&path).map_err(|_| err_lifecycle("cannot read Codex config.toml"))?;
    let doc: DocumentMut = raw
        .parse()
        .map_err(|_| err_lifecycle("invalid Codex config.toml"))?;
    let source_tbl = doc
        .get("marketplaces")
        .and_then(|v| v.as_table_like())
        .and_then(|t| t.get("tixology"))
        .and_then(|v| v.as_table_like());
    let plugin_tbl = doc
        .get("plugins")
        .and_then(|v| v.as_table_like())
        .and_then(|t| t.get("agent-turn@tixology"))
        .and_then(|v| v.as_table_like());
    let source_type = source_tbl
        .and_then(|t| t.get("source_type"))
        .and_then(|v| v.as_str());
    let source_url = source_tbl
        .and_then(|t| t.get("source"))
        .and_then(|v| v.as_str());
    let source_ref = source_tbl
        .and_then(|t| t.get("ref"))
        .and_then(|v| v.as_str());
    let plugin_enabled = plugin_tbl
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool());

    if source_type == Some("local") {
        if plugin_enabled != Some(true) {
            return Ok((Vec::new(), true));
        }
        let verified = match source_url {
            Some(u) => verify_hook_marketplace(home, "local", u)?,
            None => false,
        };
        return Ok((Vec::new(), !verified));
    }
    let policy = embedded_codex_releases_policy();
    let pinned = plugin_enabled == Some(false)
        || source_ref.is_some()
        || source_url.is_some_and(|u| !policy.upstream_marketplace_urls.iter().any(|ok| ok == u));
    if source_type != Some("git") {
        return Ok((Vec::new(), pinned));
    }
    let checkout = home.join(".tmp/marketplaces/tixology");
    let manifest_path = checkout.join(".agents/plugins/marketplace.json");
    let canon = fs::canonicalize(&manifest_path)
        .map_err(|_| err_lifecycle("cannot verify the existing Codex marketplace checkout"))?;
    if canon != manifest_path {
        return Err(err_lifecycle(
            "cannot verify the existing Codex marketplace checkout",
        ));
    }
    let manifest_json: Value = serde_json::from_slice(
        &fs::read(&manifest_path)
            .map_err(|_| err_lifecycle("cannot verify the existing Codex marketplace checkout"))?,
    )
    .map_err(|_| err_lifecycle("cannot verify the existing Codex marketplace checkout"))?;
    if manifest_json.get("name").and_then(Value::as_str) != Some(policy.marketplace_name.as_str()) {
        return Err(err_lifecycle(
            "cannot verify the existing Codex marketplace checkout",
        ));
    }
    Ok((
        vec![
            "-c".to_owned(),
            "marketplaces.tixology.source_type=\"local\"".to_owned(),
            "-c".to_owned(),
            format!(
                "marketplaces.tixology.source={}",
                serde_json::to_string(&checkout.to_string_lossy().into_owned()).unwrap()
            ),
        ],
        pinned,
    ))
}

pub fn verify_trusted_hooks(
    result: &Value,
    cwd: &Path,
    selection: &LaunchSelection,
    pending_review: bool,
) -> Result<bool, PluginError> {
    let entries = result
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| err_lifecycle("invalid hooks/list response"))?;
    if entries.len() != 1 {
        return Ok(false);
    }
    let entry = &entries[0];
    let Some(entry_cwd) = entry.get("cwd").and_then(Value::as_str) else {
        return Ok(false);
    };
    if fs::canonicalize(entry_cwd).ok().as_deref() != fs::canonicalize(cwd).ok().as_deref() {
        return Ok(false);
    }
    if entry
        .get("errors")
        .and_then(Value::as_array)
        .is_none_or(|e| !e.is_empty())
    {
        return Ok(false);
    }
    let Some(all_hooks) = entry.get("hooks").and_then(Value::as_array) else {
        return Ok(false);
    };
    if all_hooks.iter().any(|h| {
        h.get("pluginId").and_then(Value::as_str) == Some("agent-turn@tixology")
            && h.get("enabled").and_then(Value::as_bool) == Some(true)
    }) {
        return Ok(false);
    }
    let hooks: Vec<&Value> = all_hooks
        .iter()
        .filter(|h| h.get("pluginId").and_then(Value::as_str) == Some(selection.plugin_id.as_str()))
        .collect();
    if hooks.is_empty() {
        return Ok(false);
    }
    let expected_path = fs::canonicalize(&selection.hook_path)
        .map_err(|_| err_lifecycle("selection hook_path does not exist"))?;
    let manifest_json: Value = serde_json::from_slice(
        &fs::read(&expected_path).map_err(|_| err_lifecycle("failed reading hook manifest"))?,
    )
    .map_err(|_| err_lifecycle("invalid hook manifest JSON"))?;
    let Some(defs) = manifest_json.get("hooks").and_then(Value::as_object) else {
        return Ok(false);
    };
    let mut expected_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (ev, groups) in defs {
        let count: usize = groups
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array).map(Vec::len))
            .sum();
        expected_counts.insert(ev.to_ascii_lowercase(), count);
    }
    let mut actual_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut statuses = BTreeSet::new();
    for h in hooks {
        if h.get("source").and_then(Value::as_str) != Some("plugin")
            || h.get("enabled").and_then(Value::as_bool) != Some(true)
        {
            return Ok(false);
        }
        let Some(sp) = h.get("sourcePath").and_then(Value::as_str) else {
            return Ok(false);
        };
        if fs::canonicalize(sp).ok().as_deref() != Some(expected_path.as_path()) {
            return Ok(false);
        }
        let Some(ev) = h.get("eventName").and_then(Value::as_str) else {
            return Ok(false);
        };
        *actual_counts.entry(ev.to_ascii_lowercase()).or_insert(0) += 1;
        let Some(st) = h.get("trustStatus").and_then(Value::as_str) else {
            return Ok(false);
        };
        statuses.insert(st.to_owned());
    }
    if actual_counts != expected_counts {
        return Ok(false);
    }
    if pending_review
        && statuses.contains("untrusted")
        && statuses.iter().all(|s| s == "trusted" || s == "untrusted")
    {
        return Err(PluginError::new(
            PluginErrorKind::PreflightFailed,
            "pending_hook_review",
            format!("{} is pending native hook review", selection.plugin_id),
        ));
    }
    Ok(statuses.len() == 1 && statuses.contains("trusted"))
}

pub struct CodexLaunchRequest<'a> {
    pub command: &'a [String],
    pub env: &'a BTreeMap<String, String>,
    pub scope: &'a CodexScope,
    pub codex_home: &'a Path,
    pub codex_version: &'a str,
    pub pin: Option<&'a str>,
    pub allow_fresh: bool,
    pub managed_worker: bool,
    pub pool_admission: bool,
    pub launcher_pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexLaunchSelection {
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub home: PathBuf,
    pub selection: Option<LaunchSelection>,
    pub flags: Vec<String>,
}

/// Select an attested Codex release launch command without mutating native
/// trust or user settings. Uses `review_fn` to verify native hook trust.
pub fn select_codex_launch(
    req: &CodexLaunchRequest<'_>,
    inspector: &dyn ProcessInspector,
    mut review_fn: impl FnMut(
        &[String],
        &BTreeMap<String, String>,
        &CodexScope,
        &LaunchSelection,
        bool,
    ) -> Result<bool, PluginError>,
) -> Result<CodexLaunchSelection, PluginError> {
    let mut child_env = req.env.clone();
    for key in [
        "TIXOLOGY_CODEX_RELEASE_REFERENCE",
        "TIXOLOGY_CODEX_RELEASE_HOOK_SOURCE",
        "TIXOLOGY_CODEX_RELEASE_WORKSPACE",
        "TIXOLOGY_CODEX_PREVIOUS_REFERENCE",
    ] {
        child_env.remove(key);
    }
    let env_pin = child_env.remove("TIXOLOGY_CODEX_RELEASE_PIN");
    let effective_pin = req.pin.or(env_pin.as_deref());
    if req.command.is_empty() {
        return Err(err_lifecycle("Codex launch command must not be empty"));
    }
    let home = req.codex_home.to_path_buf();
    let original = CodexLaunchSelection {
        command: req.command.to_vec(),
        env: child_env.clone(),
        home: home.clone(),
        selection: None,
        flags: Vec::new(),
    };
    // 1. Check executable basename is `codex`.
    if Path::new(&req.command[0])
        .file_name()
        .and_then(|n| n.to_str())
        != Some("codex")
    {
        if effective_pin.is_some() {
            return Err(err_lifecycle(
                "release pin requires the native Codex executable",
            ));
        }
        return Ok(original);
    }
    let held_fd = req
        .env
        .get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD")
        .is_some_and(|v| !v.is_empty());
    let staged = home.join("tixology-releases").is_dir();
    // 2. Pin checks (before held launch / unenrolled checks, matching Python).
    if effective_pin.is_some() {
        let pin_mode = parse_codex_mode(&req.command[1..], req.managed_worker)?;
        if !pin_mode.eligible
            || pin_mode.exact_session.is_some()
            || !req.allow_fresh
            || req.env.contains_key("TIXOLOGY_CODEX_RELEASE_REFERENCE")
            || held_fd
            || !staged
        {
            return Err(err_lifecycle(
                "release pin requires a fresh managed Codex launch",
            ));
        }
    }
    // 3. Held launch stays unmanaged.
    if held_fd {
        return Ok(original);
    }
    // 4. Unenrolled home stays untouched.
    if !staged && !home.join("plugins/cache/tixology/agent-turn").is_dir() {
        return Ok(original);
    }
    // 5. Parse Codex mode for eligible launches.
    let mode = parse_codex_mode(&req.command[1..], req.managed_worker)?;
    if mode.exact_session.is_none()
        && (!mode.eligible || req.env.contains_key("TIXOLOGY_CODEX_RELEASE_REFERENCE"))
    {
        return Ok(original);
    }
    let receipt = if staged && let Some(ref sid) = mode.exact_session {
        session_receipt(&home, sid)?
    } else {
        None
    };
    if receipt.is_some() && !mode.eligible {
        return Err(err_lifecycle(
            "use the recorded Codex release without configuration overrides for exact resume",
        ));
    }
    if !mode.eligible {
        return Ok(original);
    }
    let (hold_options, pinned) = marketplace_guard(&home)?;
    if pinned && effective_pin.is_some() {
        return Err(err_lifecycle(
            "release pin conflicts with the configured marketplace",
        ));
    }
    if pinned && receipt.is_none() {
        return Ok(original);
    }
    let local: Vec<String> = if mode.interactive && !req.command.iter().any(|a| a == "--no-daemon")
    {
        vec!["--no-daemon".to_owned()]
    } else {
        Vec::new()
    };
    let fallback: Vec<String> = if !hold_options.is_empty() {
        let mut f = hold_options.clone();
        f.extend(local.iter().cloned());
        f
    } else {
        Vec::new()
    };
    let fallback_result = {
        let mut cmd = vec![req.command[0].clone()];
        cmd.extend(fallback.iter().cloned());
        cmd.extend(req.command[1..].iter().cloned());
        CodexLaunchSelection {
            command: cmd,
            env: child_env.clone(),
            home: home.clone(),
            selection: None,
            flags: fallback.clone(),
        }
    };
    if !staged
        || (mode.exact_session.is_some() && receipt.is_none())
        || (mode.exact_session.is_none() && !req.allow_fresh)
    {
        return Ok(fallback_result);
    }
    let mut follow = receipt.is_some()
        && !pinned
        && req.env.get("TIXOLOGY_CODEX_PIN").map(String::as_str) != Some("1")
        && req.allow_fresh;

    let (sel, flags, mut reviewed_env) = loop {
        let mut current_sel: Option<LaunchSelection> = None;
        let attempt = (|| -> Result<_, PluginError> {
            let maybe_sel = reserve(
                &home,
                req.scope,
                req.codex_version,
                receipt.as_ref(),
                follow,
                effective_pin,
                req.launcher_pid,
                inspector,
            )?;
            let Some(sel) = maybe_sel else {
                if effective_pin.is_some() {
                    return Err(err_lifecycle("requested release pin is unavailable"));
                }
                if receipt.is_some() {
                    return Err(err_lifecycle("the recorded Codex release is unavailable"));
                }
                return Err(PluginError::new(
                    PluginErrorKind::NotFound,
                    "no_managed_release",
                    "no managed Codex release selected",
                ));
            };
            current_sel = Some(sel.clone());

            let mut flags = hold_options.clone();
            flags.extend(sel.options.iter().cloned());
            flags.extend(local.iter().cloned());
            let mut reviewed_env = child_env.clone();
            reviewed_env.insert(
                "TIXOLOGY_CODEX_HOST_VERSION".to_owned(),
                req.codex_version.to_owned(),
            );
            reviewed_env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
            let pending_review = req.pool_admission && mode.exact_session.is_none() && sel.pending;
            let trusted = review_fn(
                &hold_options,
                &reviewed_env,
                req.scope,
                &sel,
                pending_review,
            )?;
            if !trusted {
                return Err(PluginError::new(
                    PluginErrorKind::PreflightFailed,
                    "untrusted_codex_hooks",
                    format!("{} hooks are not trusted for this workspace", sel.plugin_id),
                ));
            }
            Ok((sel, flags, reviewed_env))
        })();

        match attempt {
            Ok(tuple) => break tuple,
            Err(err) if err.code == "no_managed_release" => {
                return Ok(fallback_result);
            }
            Err(err) => {
                if let Some(ref sel) = current_sel {
                    let _ = cancel(&home, &sel.reference, req.launcher_pid, inspector);
                }
                if req.pool_admission {
                    return Err(err);
                }
                if effective_pin.is_some() {
                    return Err(err_lifecycle(format!(
                        "hold pinned Codex launch: {}",
                        err.message
                    )));
                }
                if follow {
                    follow = false;
                    continue;
                }
                if receipt.is_some() {
                    return Err(err_lifecycle(format!(
                        "hold exact Codex resume: {}",
                        err.message
                    )));
                }
                return Ok(fallback_result);
            }
        }
    };

    let after_guard = match marketplace_guard(&home) {
        Ok(guard) => guard,
        Err(err) => {
            let _ = cancel(&home, &sel.reference, req.launcher_pid, inspector);
            return Err(err);
        }
    };
    if after_guard != (hold_options, pinned) {
        let _ = cancel(&home, &sel.reference, req.launcher_pid, inspector);
        return Err(err_lifecycle(
            "marketplace configuration changed during native review",
        ));
    }
    if let Some(prev) = receipt.as_ref().filter(|_| follow) {
        reviewed_env.insert(
            "TIXOLOGY_CODEX_PREVIOUS_REFERENCE".to_owned(),
            prev.reference.clone(),
        );
    } else if receipt.is_some() || effective_pin.is_some() {
        reviewed_env.insert("TIXOLOGY_CODEX_PIN".to_owned(), "1".to_owned());
    }
    reviewed_env.insert(
        "TIXOLOGY_CODEX_RELEASE_REFERENCE".to_owned(),
        sel.reference.clone(),
    );
    reviewed_env.insert(
        "TIXOLOGY_CODEX_RELEASE_HOOK_SOURCE".to_owned(),
        fs::canonicalize(&sel.hook_path)
            .unwrap_or_else(|_| sel.hook_path.clone())
            .to_string_lossy()
            .into_owned(),
    );
    reviewed_env.insert(
        "TIXOLOGY_CODEX_RELEASE_WORKSPACE".to_owned(),
        req.scope.workspace.clone(),
    );
    let mut cmd = vec![req.command[0].clone()];
    cmd.extend(flags.iter().cloned());
    cmd.extend(req.command[1..].iter().cloned());
    Ok(CodexLaunchSelection {
        command: cmd,
        env: reviewed_env,
        home,
        selection: Some(sel),
        flags,
    })
}
