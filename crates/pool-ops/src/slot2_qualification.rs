//! Full Slot 2 custody fence qualification matching
//! `integrations/native-pool/slot2_qualification.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CStr,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};
use tixology_turn_policy::parse_unique_json;

use crate::{
    builder_roster,
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{
        current_uid, ensure_private_dir, is_sha256_hex, lexists, now_unix_secs, open_private_read,
        run_with_deadline_env, sha256_hex, sha256_py_json, sqlite_ro_immutable_uri,
    },
};

pub const ORIGIN: &str = "https://tix.dev.epiphytic.org";
pub const PROJECT: &str = "tixology";
pub const MARKER_FILE: &str = "coordinator-reservation.json";
pub const EXACT_STATE: &str = "exact-start";
pub const ADMISSION: &str = "detached-reassignment-launch.json";
pub const RESERVATION: &str = "detached-reassignment-reservation.json";
pub const SAMPLE_MAX_AGE: f64 = 60.0;
const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

pub trait Slot2Guardian {
    fn root(&self) -> &Path;
    fn ordinary_slots(&self) -> PoolResult<Vec<u32>>;
    fn selected(&self, slot: &Path, number: u32) -> PoolResult<Value>;
    fn runtime(&self, identity: &Value) -> PoolResult<(PathBuf, BTreeMap<String, String>)>;
    fn signed_command(&self, identity: &Value, args: &[&str]) -> PoolResult<Value>;
    fn signed_status(&self, identity: &Value, ticket: &str) -> PoolResult<Value>;
    fn process_birth(&self, pid: i64) -> PoolResult<Option<String>>;
    fn process_group_clear(&self, pid: i64) -> bool;
    fn destination_broker_pid(&self) -> Option<i64> {
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ObserveOptions {
    pub target_required: bool,
    pub resuming: bool,
    pub enrolled: bool,
}

impl Default for ObserveOptions {
    fn default() -> Self {
        Self {
            target_required: true,
            resuming: false,
            enrolled: false,
        }
    }
}

/// Real pool-host guardian backed by the passwd home directory (never `$HOME`)
/// or an explicit pool root directory.
pub struct LiveNativePoolGuardian {
    root: PathBuf,
}

impl LiveNativePoolGuardian {
    /// Resolve `<pw_dir>/.local/state/tixology/native-pool` via `getpwuid(geteuid())`,
    /// refusing `$HOME` overrides and unsafe parent permissions.
    pub fn from_installed_home() -> PoolResult<Self> {
        let uid = current_uid();
        let home = unsafe {
            let pw = libc::getpwuid(uid);
            if pw.is_null() || (*pw).pw_dir.is_null() {
                return Err(PoolOpsError::new(
                    "guardian_unavailable",
                    "cannot resolve account home directory",
                ));
            }
            PathBuf::from(CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned())
        };
        let root = canonical_dir(&home.join(".local/state/tixology/native-pool"))?;
        let mut cursor = root.as_path();
        for _ in 0..4 {
            let meta = fs::symlink_metadata(cursor)?;
            if meta.uid() != uid || meta.mode() & 0o022 != 0 {
                return Err(PoolOpsError::new(
                    "guardian_unavailable",
                    "unsafe guardian installation directory",
                ));
            }
            cursor = cursor.parent().ok_or_else(|| {
                PoolOpsError::new("guardian_unavailable", "invalid guardian path")
            })?;
        }
        let source = root.join("guardian.py");
        let _ = open_private_read(&source, None, true, None)?;
        Ok(Self { root })
    }

    pub fn from_pool_root(root: PathBuf) -> PoolResult<Self> {
        let canon = canonical_dir(&root)?;
        Ok(Self { root: canon })
    }
}

impl Slot2Guardian for LiveNativePoolGuardian {
    fn root(&self) -> &Path {
        &self.root
    }

    fn ordinary_slots(&self) -> PoolResult<Vec<u32>> {
        builder_roster::builder_numbers(&self.root)
    }

    fn selected(&self, slot: &Path, number: u32) -> PoolResult<Value> {
        let sel_path = slot.join("guardian-identity-selection.json");
        let id_path = if lexists(&sel_path) {
            let sel = private_json(&sel_path)?;
            let name = sel["identity"]
                .as_str()
                .filter(|s| {
                    !s.is_empty()
                        && !s.contains('/')
                        && !s.contains('\\')
                        && *s != "."
                        && *s != ".."
                        && s.starts_with("identity")
                        && s.ends_with(".json")
                })
                .ok_or_else(|| PoolOpsError::new("invalid_input", "missing identity name"))?;
            slot.join(name)
        } else {
            slot.join("identity.json")
        };
        let mut doc = private_json(&id_path)?;
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("slot".into(), json!(number));
            obj.insert("_slot_dir".into(), json!(slot.to_string_lossy()));
            obj.insert("_identity_path".into(), json!(id_path.to_string_lossy()));
        }
        Ok(doc)
    }

    fn runtime(&self, identity: &Value) -> PoolResult<(PathBuf, BTreeMap<String, String>)> {
        let slot_dir = identity
            .get("_slot_dir")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| PoolOpsError::new("invalid_input", "missing slot directory"))?;
        let mut env = BTreeMap::new();
        for (k, v) in std::env::vars() {
            if !k.starts_with("TIXOLOGY_") {
                env.insert(k, v);
            }
        }
        env.insert("TIXOLOGY_ORIGIN".into(), ORIGIN.to_owned());
        env.insert("TIXOLOGY_PROJECT".into(), PROJECT.to_owned());
        let rt_path = slot_dir.join("guardian-runtime.json");
        let binary = if lexists(&rt_path) {
            let rt = private_json(&rt_path)?;
            if let Some(st) = rt.get("XDG_STATE_HOME").and_then(Value::as_str) {
                env.insert("XDG_STATE_HOME".into(), st.to_owned());
            }
            match rt.get("binary").and_then(Value::as_str) {
                Some(bin) => PathBuf::from(bin),
                None => std::env::current_exe()?,
            }
        } else {
            std::env::current_exe()?
        };
        if !env.contains_key("XDG_STATE_HOME") {
            let alt = slot_dir.join("activity-state");
            if alt.is_dir() {
                env.insert("XDG_STATE_HOME".into(), alt.to_string_lossy().into_owned());
            }
        }
        Ok((binary, env))
    }

    fn signed_command(&self, identity: &Value, args: &[&str]) -> PoolResult<Value> {
        let (binary, env) = self.runtime(identity)?;
        let slot_dir = identity
            .get("_slot_dir")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| PoolOpsError::new("invalid_input", "missing slot directory"))?;
        let id_file = if let Some(id_path) = identity.get("_identity_path").and_then(Value::as_str)
        {
            vec!["--identity-file".to_owned(), id_path.to_owned()]
        } else if let Some(p) = identity.get("profile").and_then(Value::as_str) {
            vec!["--profile".to_owned(), p.to_owned()]
        } else {
            vec![
                "--identity-file".to_owned(),
                slot_dir
                    .join("identity.json")
                    .to_string_lossy()
                    .into_owned(),
            ]
        };
        let mut cmd_args = vec![
            "--origin".to_owned(),
            ORIGIN.to_owned(),
            "--project".to_owned(),
            PROJECT.to_owned(),
        ];
        cmd_args.extend(id_file);
        cmd_args.extend(args.iter().map(|s| (*s).to_owned()));
        let out = run_with_deadline_env(
            &binary.to_string_lossy(),
            &cmd_args,
            Some(&slot_dir.join("work")),
            Some(&env),
            true,
            None,
            Duration::from_secs(15),
        )?;
        if out.timed_out || out.status != 0 {
            return Err(PoolOpsError::new(
                "subprocess_failed",
                "signed command failed",
            ));
        }
        let text = std::str::from_utf8(&out.stdout)
            .map_err(|_| PoolOpsError::new("invalid_input", "non-UTF8 signed output"))?;
        if args == ["pubkey"] {
            return Ok(Value::String(text.trim().to_owned()));
        }
        Ok(serde_json::from_str(text)?)
    }

    fn signed_status(&self, identity: &Value, ticket: &str) -> PoolResult<Value> {
        self.signed_command(identity, &["status", ticket])
    }

    fn process_birth(&self, pid: i64) -> PoolResult<Option<String>> {
        if pid <= 1 {
            return Err(PoolOpsError::new(
                "invalid_input",
                "invalid pid for process_birth",
            ));
        }
        let ps = if Path::new("/bin/ps").exists() {
            "/bin/ps"
        } else {
            "/usr/bin/ps"
        };
        let mut env = BTreeMap::new();
        env.insert("LC_ALL".to_owned(), "C".to_owned());
        env.insert("TZ".to_owned(), "UTC".to_owned());
        let out = run_with_deadline_env(
            ps,
            &[
                "-p".to_owned(),
                pid.to_string(),
                "-o".to_owned(),
                "stat=,lstart=".to_owned(),
            ],
            None,
            Some(&env),
            true,
            None,
            Duration::from_secs(5),
        )?;
        if out.timed_out {
            return Err(PoolOpsError::new(
                "subprocess_failed",
                "cannot verify process birth: ps timed out",
            ));
        }
        let raw_stdout = std::str::from_utf8(&out.stdout)
            .map_err(|_| PoolOpsError::new("subprocess_failed", "cannot verify process birth"))?;
        let trimmed = raw_stdout.trim();
        if out.status == 1 && trimmed.is_empty() && out.stderr.is_empty() {
            return Ok(None);
        }
        if out.status != 0 || trimmed.is_empty() || trimmed.contains('\n') {
            return Err(PoolOpsError::new(
                "subprocess_failed",
                "cannot verify process birth",
            ));
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let stat = parts
            .next()
            .ok_or_else(|| PoolOpsError::new("subprocess_failed", "cannot verify process birth"))?;
        let lstart = parts
            .next()
            .map(str::trim)
            .ok_or_else(|| PoolOpsError::new("subprocess_failed", "cannot verify process birth"))?;
        if stat.starts_with('Z') {
            return Ok(None);
        }
        if lstart.is_empty() {
            return Err(PoolOpsError::new(
                "subprocess_failed",
                "cannot verify process birth",
            ));
        }
        Ok(Some(lstart.to_owned()))
    }

    fn process_group_clear(&self, pid: i64) -> bool {
        if pid <= 1 {
            return false;
        }
        let rc = unsafe { libc::kill(-(pid as libc::pid_t), 0) };
        if rc == -1 {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        } else {
            false
        }
    }
}

fn blocked(reason: &str) -> Value {
    json!({ "mode": "dry", "status": "blocked", "blocker": reason })
}

fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_task_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("/task/") else {
        return false;
    };
    let Some(body) = rest.strip_suffix('/') else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    body.split('/').all(|seg| {
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        (first.is_ascii_alphanumeric() || first == b'_' || first == b'-')
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    })
}

fn as_strict_i64(val: &Value) -> Option<i64> {
    if val.is_boolean() {
        return None;
    }
    val.as_i64()
}

fn private_json(path: &Path) -> PoolResult<Value> {
    let raw = open_private_read(path, None, true, None)?;
    let mode_meta = fs::symlink_metadata(path)?;
    if mode_meta.mode() & 0o077 != 0 {
        return Err(PoolOpsError::new("insecure_path", "private file expected"));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| PoolOpsError::new("invalid_json", "invalid UTF-8 private JSON"))?;
    parse_unique_json(text).map_err(Into::into)
}

fn canonical_dir(path: &Path) -> PoolResult<PathBuf> {
    if !path.is_absolute() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "expected a canonical directory",
        ));
    }
    let canon = path.canonicalize()?;
    if canon != path || !canon.is_dir() {
        return Err(PoolOpsError::new(
            "insecure_path",
            "expected a canonical directory",
        ));
    }
    Ok(canon)
}

fn paths_disjoint(left: &Path, right: &Path) -> bool {
    !left.starts_with(right) && !right.starts_with(left)
}

pub fn disjoint(left: &Path, right: &Path) -> bool {
    let Ok(l) = left.canonicalize() else {
        return false;
    };
    let Ok(r) = right.canonicalize() else {
        return false;
    };
    paths_disjoint(&l, &r)
}

fn absent(paths: &[PathBuf]) -> bool {
    paths.iter().all(|p| !lexists(p))
}

fn git_directories(work: &Path) -> PoolResult<(PathBuf, PathBuf)> {
    for key in ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"] {
        if std::env::var_os(key).is_some() {
            return Err(PoolOpsError::new(
                "insecure_path",
                "Git path overrides are active",
            ));
        }
    }
    let out = run_with_deadline_env(
        "git",
        &[
            "-C".to_owned(),
            work.to_string_lossy().into_owned(),
            "rev-parse".to_owned(),
            "--show-toplevel".to_owned(),
            "--absolute-git-dir".to_owned(),
        ],
        None,
        None,
        false,
        None,
        Duration::from_secs(5),
    )?;
    if out.timed_out || out.status != 0 {
        return Err(PoolOpsError::new(
            "subprocess_failed",
            "git rev-parse failed",
        ));
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| PoolOpsError::new("invalid_input", "invalid git output"))?;
    let mut lines = text.lines();
    let (Some(top), Some(meta), None) = (lines.next(), lines.next(), lines.next()) else {
        return Err(PoolOpsError::new("invalid_input", "unexpected git output"));
    };
    if Path::new(top) != work {
        return Err(PoolOpsError::new(
            "invalid_input",
            "workspace is not a Git checkout root",
        ));
    }
    let git_dir = canonical_dir(Path::new(meta))?;
    let common_out = run_with_deadline_env(
        "git",
        &[
            "-C".to_owned(),
            work.to_string_lossy().into_owned(),
            "rev-parse".to_owned(),
            "--git-common-dir".to_owned(),
        ],
        None,
        None,
        false,
        None,
        Duration::from_secs(5),
    )?;
    if common_out.timed_out || common_out.status != 0 {
        return Err(PoolOpsError::new(
            "subprocess_failed",
            "git common dir failed",
        ));
    }
    let common_raw = std::str::from_utf8(&common_out.stdout)
        .map_err(|_| PoolOpsError::new("invalid_input", "invalid git output"))?
        .trim();
    let common_path = {
        let p = Path::new(common_raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            work.join(p)
        }
    };
    let common_dir = canonical_dir(&common_path)?;
    Ok((git_dir, common_dir))
}

fn clean_enrollment(guardian: &dyn Slot2Guardian, state: &Path, owner: &str) -> PoolResult<bool> {
    let base = state.join("tixology");
    if !lexists(&base) {
        return Ok(true);
    }
    let credentials = canonical_dir(&base.join("credentials"))?;
    let base_entries: Vec<PathBuf> = fs::read_dir(&base)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    if base_entries.len() != 1 || base_entries[0] != credentials {
        return Ok(false);
    }
    let entries: BTreeSet<PathBuf> = fs::read_dir(&credentials)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    let inventories: Vec<&PathBuf> = entries
        .iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    if inventories.len() != 1 {
        return Ok(false);
    }
    let inv_path = inventories[0];
    if !inv_path
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(is_sha256_hex)
    {
        return Ok(false);
    }
    let lock_path = inv_path.with_extension("lock");
    if entries.iter().any(|p| p != inv_path && p != &lock_path) {
        return Ok(false);
    }
    if entries.contains(&lock_path) {
        let _ = open_private_read(&lock_path, None, true, None)?;
    }
    let inv = private_json(inv_path)?;
    if inv
        .get("leases")
        .and_then(Value::as_object)
        .is_none_or(|m| !m.is_empty())
    {
        return Ok(false);
    }
    let Some(workers) = inv.get("workers").and_then(Value::as_object) else {
        return Ok(false);
    };
    if workers.len() != 1 {
        return Ok(false);
    }
    let worker = workers.values().next().unwrap();
    if worker.get("origin").and_then(Value::as_str) != Some(ORIGIN)
        || worker.get("project").and_then(Value::as_str) != Some(PROJECT)
        || worker.get("public_key").and_then(Value::as_str) != Some(owner)
    {
        return Ok(false);
    }
    let allowed = guardian.destination_broker_pid();
    let raw_pids: Vec<&str> = match worker.get("processes") {
        Some(Value::Object(map)) => map.keys().map(String::as_str).collect(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Ok(false);
                };
                out.push(s);
            }
            out
        }
        _ => return Ok(false),
    };
    for raw_pid in raw_pids {
        if raw_pid.is_empty()
            || raw_pid.starts_with('0')
            || !raw_pid.bytes().all(|b| b.is_ascii_digit())
        {
            return Ok(false);
        }
        let Ok(pid) = raw_pid.parse::<i64>() else {
            return Ok(false);
        };
        if pid <= 1 {
            return Ok(false);
        }
        if allowed != Some(pid)
            && (guardian.process_birth(pid)?.is_some() || !guardian.process_group_clear(pid))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn workspace_paths(
    guardian: &dyn Slot2Guardian,
    slot: &Path,
    historical: &Path,
    destination: &Path,
    orig_id: &Value,
    dest_id: &Value,
    options: ObserveOptions,
) -> PoolResult<Value> {
    let work = canonical_dir(&destination.join("work"))?;
    let (_, dest_env) = guardian.runtime(dest_id)?;
    let state_str = dest_env
        .get("XDG_STATE_HOME")
        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing XDG_STATE_HOME"))?;
    let state = canonical_dir(Path::new(state_str))?;
    let (_, orig_env) = guardian.runtime(orig_id)?;
    let orig_state_str = orig_env
        .get("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| format!("{h}/.local/state"))
        })
        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing original XDG_STATE_HOME"))?;
    let orig_state = canonical_dir(Path::new(&orig_state_str))?;
    let state_meta = fs::symlink_metadata(&state)?;
    let forbidden_names: Vec<PathBuf> = [
        "active.json",
        "loop",
        "supervisor.pid",
        "supervisor.next.pid",
        "launch.lock",
        MARKER_FILE,
        ADMISSION,
        RESERVATION,
    ]
    .into_iter()
    .map(|n| destination.join(n))
    .collect();
    if state != destination.join("activity-state")
        || state_meta.uid() != current_uid()
        || state_meta.mode() & 0o077 != 0
        || !paths_disjoint(&state, &work)
        || !paths_disjoint(destination, slot)
        || !paths_disjoint(destination, historical)
        || state == orig_state
        || orig_state.starts_with(&state)
        || !paths_disjoint(&state, &orig_state.join("tixology/action-outbox"))
        || !absent(&forbidden_names)
        || (!options.resuming && lexists(&destination.join(EXACT_STATE)))
    {
        return Err(PoolOpsError::new(
            "workspace_unverified",
            "destination overlaps retained state or has earlier activity",
        ));
    }
    if !options.resuming || options.enrolled {
        let ok = if options.enrolled {
            clean_enrollment(
                guardian,
                &state,
                dest_id["public_key"].as_str().unwrap_or(""),
            )?
        } else {
            !lexists(&state.join("tixology"))
        };
        if !ok {
            return Err(PoolOpsError::new(
                "workspace_unverified",
                "destination enrollment is not clean",
            ));
        }
    }
    let (dest_git, dest_common) = git_directories(&work)?;
    let (hist_git, hist_common) = git_directories(&canonical_dir(&historical.join("work"))?)?;
    let (slot_git, slot_common) = git_directories(&canonical_dir(&slot.join("work"))?)?;
    let dest_meta = [dest_git.clone(), dest_common.clone()];
    let retained_meta = [hist_git, hist_common, slot_git, slot_common];
    if dest_meta
        .iter()
        .any(|e| !e.starts_with(&work) || e == &work)
        || dest_meta
            .iter()
            .any(|e| retained_meta.iter().any(|o| !disjoint(e, o)))
        || ((!options.resuming || options.enrolled)
            && lexists(&dest_git.join("tixology-activity-worktree")))
    {
        return Err(PoolOpsError::new(
            "workspace_unverified",
            "destination must have independent Git metadata",
        ));
    }
    let mut all_paths = vec![
        slot.to_path_buf(),
        historical.to_path_buf(),
        destination.to_path_buf(),
        work,
        state,
        orig_state,
    ];
    all_paths.extend(dest_meta);
    all_paths.extend(retained_meta);
    let mut snap = Vec::with_capacity(all_paths.len());
    for p in all_paths {
        let info = fs::metadata(&p)?;
        snap.push(json!([p.to_string_lossy(), info.dev(), info.ino()]));
    }
    Ok(Value::Array(snap))
}

fn ready_ticket(
    guardian: &dyn Slot2Guardian,
    isolated: &Value,
    ticket: &str,
    task_path: &str,
    owner: &str,
) -> PoolResult<Option<Value>> {
    let mut seen_paths = BTreeSet::new();
    let mut target = None;
    let mut after: Option<String> = None;
    for _ in 0..10 {
        let page = if let Some(ref cursor) = after {
            guardian.signed_command(isolated, &["ready", "--after", cursor])?
        } else {
            guardian.signed_command(isolated, &["ready"])?
        };
        let rows = page
            .as_array()
            .ok_or_else(|| PoolOpsError::new("ready_unverified", "invalid ready page"))?;
        if rows.len() > 100 {
            return Err(PoolOpsError::new("ready_unverified", "invalid ready page"));
        }
        for row in rows {
            let p = row
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| PoolOpsError::new("ready_unverified", "invalid ready row"))?;
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| PoolOpsError::new("ready_unverified", "invalid ready row"))?;
            if !is_task_path(p)
                || !is_id(id)
                || row.get("status").and_then(Value::as_str) != Some("ready")
                || !seen_paths.insert(p.to_owned())
            {
                return Err(PoolOpsError::new("ready_unverified", "invalid ready row"));
            }
            if id == ticket || p == task_path {
                let assignee = row.get("assignee").and_then(Value::as_str);
                if target.is_some()
                    || (id, p) != (ticket, task_path)
                    || (assignee.is_some() && assignee != Some(owner))
                {
                    return Err(PoolOpsError::new(
                        "ready_unverified",
                        "ready row does not match the exact task and actor",
                    ));
                }
                target = Some(json!([
                    ticket,
                    task_path,
                    row.get("assignee").cloned().unwrap_or(Value::Null),
                    row.get("version").cloned().unwrap_or(Value::Null),
                ]));
            }
        }
        if rows.len() < 100 {
            return Ok(target);
        }
        after = rows
            .last()
            .and_then(|r| r.get("path"))
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    Err(PoolOpsError::new(
        "ready_unverified",
        "incomplete ready scan",
    ))
}

fn coordinator_turn(
    guardian: &dyn Slot2Guardian,
    isolated: &Value,
    ticket: &str,
    sequence: i64,
    coordinator: &str,
) -> PoolResult<Value> {
    let mut after = sequence - 1;
    let mut matched = Vec::new();
    let mut completed = false;
    for _ in 0..64 {
        let after_s = after.to_string();
        let page = guardian.signed_command(isolated, &["comments", ticket, "--after", &after_s])?;
        let updates = page
            .get("updates")
            .and_then(Value::as_array)
            .ok_or_else(|| PoolOpsError::new("coordinator_turn_unverified", "missing updates"))?;
        for row in updates {
            if row.get("sequence").and_then(as_strict_i64) == Some(sequence) {
                matched.push(row.clone());
            }
        }
        let next = page.get("next_cursor");
        match next {
            None | Some(Value::Null) => {
                completed = true;
                break;
            }
            Some(v) => {
                let n = as_strict_i64(v).ok_or_else(|| {
                    PoolOpsError::new("coordinator_turn_unverified", "invalid cursor")
                })?;
                if n <= after {
                    return Err(PoolOpsError::new(
                        "coordinator_turn_unverified",
                        "cursor did not advance",
                    ));
                }
                after = n;
            }
        }
    }
    if !completed {
        return Err(PoolOpsError::new(
            "coordinator_turn_unverified",
            "comment scan exceeded page limit",
        ));
    }
    if matched.len() != 1 {
        return Err(PoolOpsError::new(
            "coordinator_turn_unverified",
            "expected exactly one coordinator turn",
        ));
    }
    let row = matched.into_iter().next().unwrap();
    let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
    let comment = row.get("comment").and_then(Value::as_str).unwrap_or("");
    if as_strict_i64(&row["sequence"]) != Some(sequence)
        || row.get("task_id").and_then(Value::as_str) != Some(ticket)
        || row.get("owner").and_then(Value::as_str) != Some(coordinator)
        || !matches!(kind, "comment" | "turn_update")
        || comment.trim().is_empty()
    {
        return Err(PoolOpsError::new(
            "coordinator_turn_unverified",
            "turn does not match coordinator and ticket",
        ));
    }
    Ok(row)
}

fn latest_loop_binding(loop_dir: &Path) -> PoolResult<Option<PathBuf>> {
    let mut best: Option<((i64, i64, PathBuf), PathBuf)> = None;
    for entry in fs::read_dir(loop_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("claim-") {
            continue;
        }
        let bp = entry.path().join("binding.json");
        if let Ok(meta) = fs::metadata(&bp) {
            let key = (meta.mtime(), meta.mtime_nsec(), bp.clone());
            if best.as_ref().is_none_or(|(b, _)| key > *b) {
                best = Some((key, bp));
            }
        }
    }
    Ok(best.map(|(_, p)| p))
}

fn binding_at(loop_dir: &Path, owner: &str) -> PoolResult<(PathBuf, Value)> {
    let canon_loop = canonical_dir(loop_dir)?;
    let path = latest_loop_binding(&canon_loop)?
        .ok_or_else(|| PoolOpsError::new("binding_missing", "missing exact local binding"))?;
    if path.canonicalize().ok().as_deref() != Some(path.as_path()) {
        return Err(PoolOpsError::new("binding_missing", "noncanonical binding"));
    }
    let row = private_json(&path)?;
    let ticket = row.get("ticket").and_then(Value::as_str).unwrap_or("");
    let claim = row.get("claim").and_then(Value::as_str).unwrap_or("");
    let generation = row.get("generation").and_then(Value::as_str).unwrap_or("");
    if row.get("origin").and_then(Value::as_str) != Some(ORIGIN)
        || row.get("project").and_then(Value::as_str) != Some(PROJECT)
        || row.get("signer").and_then(Value::as_str) != Some(owner)
        || !is_id(ticket)
        || !is_sha256_hex(claim)
        || !is_sha256_hex(generation)
    {
        return Err(PoolOpsError::new(
            "binding_invalid",
            "binding is outside the enrolled scope",
        ));
    }
    let mut out = Map::new();
    for key in [
        "origin",
        "project",
        "ticket",
        "claim",
        "signer",
        "generation",
    ] {
        out.insert(key.to_owned(), row[key].clone());
    }
    Ok((path, Value::Object(out)))
}

fn quiescent(
    guardian: &dyn Slot2Guardian,
    slot: &Path,
    historical: &Path,
    path: &Path,
    binding: &Value,
) -> PoolResult<Value> {
    let exit_path = path.with_extension("json.exit.json");
    let receipt = private_json(&exit_path)?;
    let slot_pid: i64 = String::from_utf8(open_private_read(
        &slot.join("supervisor.pid"),
        None,
        true,
        None,
    )?)
    .ok()
    .and_then(|s| s.trim().parse().ok())
    .ok_or_else(|| PoolOpsError::new("quiescence_unverified", "invalid slot supervisor pid"))?;
    let hist_pid: i64 = String::from_utf8(open_private_read(
        &historical.join("supervisor.pid"),
        None,
        true,
        None,
    )?)
    .ok()
    .and_then(|s| s.trim().parse().ok())
    .ok_or_else(|| PoolOpsError::new("quiescence_unverified", "invalid hist supervisor pid"))?;
    let r_pid = receipt
        .get("pid")
        .and_then(as_strict_i64)
        .ok_or_else(|| PoolOpsError::new("quiescence_unverified", "invalid receipt pid"))?;
    let r_sup = receipt
        .get("supervisor_pid")
        .and_then(as_strict_i64)
        .ok_or_else(|| PoolOpsError::new("quiescence_unverified", "invalid supervisor pid"))?;
    let state = receipt.get("state").and_then(Value::as_str).unwrap_or("");
    let r_binding = receipt
        .get("binding")
        .and_then(Value::as_object)
        .ok_or_else(|| PoolOpsError::new("quiescence_unverified", "missing receipt binding"))?;
    let binding_matches = binding
        .as_object()
        .is_some_and(|b| b.iter().all(|(k, v)| r_binding.get(k) == Some(v)));
    let pids: BTreeSet<i64> = [slot_pid, hist_pid, r_pid, r_sup].into_iter().collect();
    let mut live_pid = false;
    for &p in &pids {
        if guardian.process_birth(p)?.is_some() {
            live_pid = true;
            break;
        }
    }
    if !matches!(state, "running" | "review_required")
        || !binding_matches
        || pids.iter().any(|&p| p < 2)
        || live_pid
        || pids.iter().any(|&p| !guardian.process_group_clear(p))
    {
        return Err(PoolOpsError::new(
            "quiescence_unverified",
            "worker or process group is unverified",
        ));
    }
    Ok(json!([receipt, [slot_pid, hist_pid]]))
}

fn outbox_snapshot(path: &Path, binding: &Value, require_pending: bool) -> PoolResult<Value> {
    let journal = path.with_extension("json.sqlite3");
    let sidecars: Vec<PathBuf> = ["-wal", "-shm", "-journal"]
        .into_iter()
        .map(|s| PathBuf::from(format!("{}{s}", journal.display())))
        .collect();
    if !absent(&sidecars) {
        return Err(PoolOpsError::new(
            "outbox_unverified",
            "outbox has unresolved SQLite sidecars",
        ));
    }
    if !require_pending && !lexists(&journal) {
        return Ok(Value::Null);
    }
    let meta1 = fs::symlink_metadata(&journal)?;
    if meta1.mode() & 0o077 != 0 {
        return Err(PoolOpsError::new("outbox_unverified", "outbox not private"));
    }
    let bytes1 = open_private_read(&journal, None, true, None)?;
    let snap1 = json!([meta1.dev(), meta1.ino(), sha256_hex(&bytes1)]);
    let local = json!({
        "project": binding["project"],
        "ticket": binding["ticket"],
        "claim": binding["claim"],
    });
    let uri = sqlite_ro_immutable_uri(&journal)?;
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let b_rows: Vec<String> = {
        let mut b_stmt = conn.prepare("SELECT value FROM binding LIMIT 2")?;
        b_stmt
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?
    };
    if b_rows.len() != 1 {
        return Err(PoolOpsError::new(
            "outbox_unverified",
            "invalid binding rows",
        ));
    }
    let pair: Value = serde_json::from_str(&b_rows[0])?;
    let pair_arr = pair
        .as_array()
        .filter(|a| a.len() == 2)
        .ok_or_else(|| PoolOpsError::new("outbox_unverified", "invalid binding pair"))?;
    let selector = pair_arr[0]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| PoolOpsError::new("outbox_unverified", "invalid binding selector"))?;
    let bound = &pair_arr[1];
    let signer = binding["signer"].as_str().unwrap_or("");
    let kind = selector[0].as_str().unwrap_or("");
    let sel_ok = match kind {
        "pointer" => selector.len() == 4 && selector[3].as_str() == Some(signer),
        "workspace" => {
            selector.len() == 5
                && selector[1].as_str() == Some(ORIGIN)
                && selector[2].as_str() == Some(PROJECT)
                && selector[4].as_str() == Some(signer)
        }
        "profile" => {
            selector.len() == 2 && selector[1].as_str().is_some_and(|s| !s.trim().is_empty())
        }
        _ => false,
    };
    if bound != &local || !sel_ok {
        return Err(PoolOpsError::new(
            "outbox_unverified",
            "outbox binding differs from the retained claim",
        ));
    }
    let rows: Vec<(String, String, Option<String>)> = {
        let mut u_stmt = conn.prepare(
            "SELECT turn_id, payload, delivery FROM updates WHERE delivery IS NOT 'accepted'",
        )?;
        u_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut has_pending = false;
    for (turn, raw, delivery) in rows {
        let payload: Value = serde_json::from_str(&raw)?;
        if turn.is_empty()
            || payload.get("turn_id").and_then(Value::as_str) != Some(turn.as_str())
            || payload.get("project") != Some(&local["project"])
            || payload.get("ticket") != Some(&local["ticket"])
            || payload.get("claim") != Some(&local["claim"])
        {
            return Err(PoolOpsError::new(
                "outbox_unverified",
                "outbox row belongs to another claim",
            ));
        }
        if delivery.as_deref() == Some("pending") {
            has_pending = true;
        }
        if !require_pending {
            return Err(PoolOpsError::new(
                "outbox_unverified",
                "idle checkpoint still has unaccepted updates",
            ));
        }
    }
    if require_pending && !has_pending {
        return Err(PoolOpsError::new(
            "outbox_unverified",
            "original pending update is unavailable",
        ));
    }
    drop(conn);
    if !absent(&sidecars) {
        return Err(PoolOpsError::new("outbox_unverified", "sidecars appeared"));
    }
    let meta2 = fs::symlink_metadata(&journal)?;
    let bytes2 = open_private_read(&journal, None, true, None)?;
    let snap2 = json!([meta2.dev(), meta2.ino(), sha256_hex(&bytes2)]);
    if snap1 != snap2 {
        return Err(PoolOpsError::new(
            "outbox_unverified",
            "outbox changed during the read",
        ));
    }
    Ok(snap1)
}

fn checkpoint_receipt(
    guardian: &dyn Slot2Guardian,
    original: &Value,
    binding: &Value,
    state: &Value,
) -> PoolResult<Value> {
    let st = state.get("status").and_then(Value::as_str).unwrap_or("");
    let path = state.get("path").and_then(Value::as_str).unwrap_or("");
    if !matches!(st, "awaiting_review" | "held")
        || state.get("id") != Some(&binding["ticket"])
        || !is_task_path(path)
        || ["claimant", "generation", "expires_at"]
            .iter()
            .any(|k| state.get(*k).is_some_and(|v| !v.is_null()))
    {
        return Err(PoolOpsError::new(
            "checkpoint_unverified",
            "checkpoint has no settled detached status",
        ));
    }
    let ticket = binding["ticket"].as_str().unwrap();
    let claim = binding["claim"].as_str().unwrap();
    let generation = binding["generation"].as_str().unwrap();
    let route = format!("/tasks/{ticket}/detached-review");
    let witness_route = format!("{route}/receipts/by-claim?claim={claim}&generation={generation}");
    let witness = guardian.signed_command(original, &["request", "GET", &witness_route])?;
    let op = witness
        .get("operation_id")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| PoolOpsError::new("checkpoint_unverified", "invalid detached operation"))?;
    let receipt_route = format!("{route}/receipts/{op}");
    let receipt = guardian.signed_command(original, &["request", "GET", &receipt_route])?;
    if receipt != witness
        || receipt.get("released").and_then(Value::as_bool) != Some(true)
        || receipt.get("task_id") != Some(&binding["ticket"])
        || receipt.get("owner") != Some(&binding["signer"])
        || receipt.get("claim_id") != Some(&binding["claim"])
        || receipt.get("generation") != Some(&binding["generation"])
        || receipt.get("handoff_operation_id").and_then(Value::as_str) != Some(op)
        || receipt.get("state").and_then(Value::as_str) != Some(st)
        || receipt
            .get("revision")
            .and_then(as_strict_i64)
            .is_none_or(|r| r < 1)
    {
        return Err(PoolOpsError::new(
            "checkpoint_unverified",
            "immutable receipt differs from the checkpoint",
        ));
    }
    let view = guardian.signed_command(original, &["request", "GET", &route])?;
    if view.get("protocol").and_then(Value::as_str) != Some("detached-review-v1")
        || view.get("supported").and_then(Value::as_bool) != Some(true)
        || [
            "task_id",
            "owner",
            "claim_id",
            "generation",
            "handoff_operation_id",
            "state",
            "revision",
        ]
        .iter()
        .any(|k| view.get(*k) != receipt.get(*k))
    {
        return Err(PoolOpsError::new(
            "checkpoint_unverified",
            "current detached view differs from the checkpoint receipt",
        ));
    }
    Ok(json!([receipt, view]))
}

/// Full Slot 2 custody fence observation matching `slot2_qualification.py:observe`.
#[allow(clippy::too_many_arguments)]
pub fn observe_with_clock<C: FnMut() -> f64>(
    guardian: &dyn Slot2Guardian,
    destination_number: u32,
    ticket: &str,
    task_path: &str,
    turn_sequence: i64,
    historical_generation: &str,
    options: ObserveOptions,
    mut clock: C,
) -> Value {
    let mut reason = "invalid_target";
    let res: PoolResult<Value> = (|| {
        if !is_id(ticket)
            || !is_task_path(task_path)
            || turn_sequence < 1
            || !is_sha256_hex(historical_generation)
            || destination_number < 1
        {
            return Err(PoolOpsError::new(reason, reason));
        }

        reason = "reservation_unverified";
        let root = canonical_dir(guardian.root())?;
        let slot = canonical_dir(&root.join("slot-2"))?;
        let marker = slot.join(MARKER_FILE);
        let marker_bytes = open_private_read(&marker, None, true, None)?;
        if fs::symlink_metadata(&marker)?.mode() & 0o077 != 0 {
            return Err(PoolOpsError::new(reason, reason));
        }
        let marker_text =
            std::str::from_utf8(&marker_bytes).map_err(|_| PoolOpsError::new(reason, reason))?;
        let reservation = parse_unique_json(marker_text)?;
        let work = canonical_dir(Path::new(
            reservation["work"]
                .as_str()
                .ok_or_else(|| PoolOpsError::new(reason, reason))?,
        ))?;
        let loop_dir = canonical_dir(Path::new(
            reservation["loop"]
                .as_str()
                .ok_or_else(|| PoolOpsError::new(reason, reason))?,
        ))?;
        let owner = reservation["signer"]
            .as_str()
            .ok_or_else(|| PoolOpsError::new(reason, reason))?
            .to_owned();
        let hist_parent = work
            .parent()
            .ok_or_else(|| PoolOpsError::new(reason, reason))?
            .to_path_buf();
        if reservation["slot"].as_str() != Some("slot-2")
            || !is_sha256_hex(&owner)
            || work.file_name().and_then(|n| n.to_str()) != Some("work")
            || loop_dir != hist_parent.join("loop")
            || !disjoint(&slot, &hist_parent)
        {
            return Err(PoolOpsError::new(reason, reason));
        }

        reason = "workspace_unverified";
        let roster = guardian.ordinary_slots()?;
        if !roster.contains(&2) || roster.contains(&destination_number) {
            return Err(PoolOpsError::new(reason, reason));
        }
        let destination = canonical_dir(&root.join(format!("slot-{destination_number}")))?;
        let original = guardian.selected(&slot, 2)?;
        let isolated = guardian.selected(&destination, destination_number)?;

        reason = "signer_unverified";
        let started = clock();
        for identity in [&original, &isolated] {
            if identity.get("public_key").and_then(Value::as_str) != Some(owner.as_str())
                || guardian.signed_command(identity, &["pubkey"])?.as_str() != Some(owner.as_str())
            {
                return Err(PoolOpsError::new(reason, reason));
            }
        }

        reason = "ready_unverified";
        let ready = if options.target_required {
            match ready_ticket(guardian, &isolated, ticket, task_path, &owner)? {
                Some(r) => r,
                None => {
                    return Err(PoolOpsError::new(
                        "no_eligible_ticket",
                        "no_eligible_ticket",
                    ));
                }
            }
        } else {
            Value::Null
        };

        reason = "status_unverified";
        let target = if options.target_required {
            let st = guardian.signed_status(&isolated, ticket)?;
            if st.get("id").and_then(Value::as_str) != Some(ticket)
                || st.get("path").and_then(Value::as_str) != Some(task_path)
                || st.get("status").and_then(Value::as_str) != Some("open")
                || ["claimant", "generation", "expires_at"]
                    .iter()
                    .any(|k| st.get(*k).is_some_and(|v| !v.is_null()))
            {
                return Err(PoolOpsError::new(reason, reason));
            }
            st
        } else {
            Value::Null
        };

        reason = "coordinator_turn_unverified";
        let proposer = canonical_dir(&root.join("review"))?.join("repository-proposer");
        let coordinator = String::from_utf8(open_private_read(&proposer, None, true, None)?)
            .map_err(|_| PoolOpsError::new(reason, reason))?
            .trim()
            .to_owned();
        if !is_sha256_hex(&coordinator) || coordinator == owner {
            return Err(PoolOpsError::new(reason, reason));
        }
        let turn = coordinator_turn(guardian, &isolated, ticket, turn_sequence, &coordinator)?;

        reason = "workspace_unverified";
        let paths = workspace_paths(
            guardian,
            &slot,
            &hist_parent,
            &destination,
            &original,
            &isolated,
            options,
        )?;

        reason = "historical_binding_unverified";
        let (old_path, old) = binding_at(&loop_dir, &owner)?;
        if old["generation"].as_str() != Some(historical_generation)
            || old["ticket"].as_str() == Some(ticket)
        {
            return Err(PoolOpsError::new(reason, reason));
        }

        reason = "quiescence_unverified";
        let processes = quiescent(guardian, &slot, &hist_parent, &old_path, &old)?;

        reason = "outbox_unverified";
        let pending = outbox_snapshot(&old_path, &old, true)?;

        reason = "checkpoint_unverified";
        let (idle_path, idle) = binding_at(&slot.join("loop"), &owner)?;
        if idle["generation"] == old["generation"]
            || idle["ticket"] == old["ticket"]
            || idle["ticket"].as_str() == Some(ticket)
        {
            return Err(PoolOpsError::new(reason, reason));
        }
        let settled_journal = outbox_snapshot(&idle_path, &idle, false)?;

        let read_checkpoint = || -> PoolResult<Value> {
            let st = guardian.signed_status(&original, idle["ticket"].as_str().unwrap())?;
            let rc = checkpoint_receipt(guardian, &original, &idle, &st)?;
            Ok(json!([st, rc]))
        };
        let read_old_status = || -> PoolResult<Value> {
            let st = guardian.signed_status(&original, old["ticket"].as_str().unwrap())?;
            let status_s = st.get("status").and_then(Value::as_str).unwrap_or("");
            let path_s = st.get("path").and_then(Value::as_str).unwrap_or("");
            if st.get("id") != Some(&old["ticket"])
                || !is_task_path(path_s)
                || !matches!(
                    status_s,
                    "open" | "held" | "completed" | "awaiting_review" | "reviewing"
                )
                || ["claimant", "generation", "expires_at"]
                    .iter()
                    .any(|k| st.get(*k).is_some_and(|v| !v.is_null()))
            {
                return Err(PoolOpsError::new(
                    "checkpoint_unverified",
                    "retained claim status is unsettled",
                ));
            }
            Ok(st)
        };
        let checkpoint = read_checkpoint()?;
        let retained_status = read_old_status()?;

        reason = "readback_unverified";
        if options.target_required
            && (ready_ticket(guardian, &isolated, ticket, task_path, &owner)?
                .unwrap_or(Value::Null)
                != ready
                || guardian.signed_status(&isolated, ticket)? != target)
        {
            return Err(PoolOpsError::new(reason, reason));
        }
        if coordinator_turn(guardian, &isolated, ticket, turn_sequence, &coordinator)? != turn
            || read_checkpoint()? != checkpoint
            || read_old_status()? != retained_status
            || open_private_read(&marker, None, true, None)? != marker_bytes
            || String::from_utf8(open_private_read(&proposer, None, true, None)?)
                .map_err(|_| PoolOpsError::new(reason, reason))?
                .trim()
                != coordinator
            || guardian.ordinary_slots()? != roster
            || guardian.selected(&slot, 2)? != original
            || guardian.selected(&destination, destination_number)? != isolated
            || guardian.signed_command(&original, &["pubkey"])?.as_str() != Some(owner.as_str())
            || guardian.signed_command(&isolated, &["pubkey"])?.as_str() != Some(owner.as_str())
            || workspace_paths(
                guardian,
                &slot,
                &hist_parent,
                &destination,
                &original,
                &isolated,
                options,
            )? != paths
            || binding_at(&loop_dir, &owner)? != (old_path.clone(), old.clone())
            || binding_at(&slot.join("loop"), &owner)? != (idle_path.clone(), idle.clone())
            || outbox_snapshot(&old_path, &old, true)? != pending
            || outbox_snapshot(&idle_path, &idle, false)? != settled_journal
            || quiescent(guardian, &slot, &hist_parent, &old_path, &old)? != processes
        {
            return Err(PoolOpsError::new(reason, reason));
        }
        let elapsed = clock() - started;
        if !(0.0..=SAMPLE_MAX_AGE).contains(&elapsed) {
            return Err(PoolOpsError::new(reason, reason));
        }

        let fence = sha256_py_json(&json!({
            "reservation": sha256_hex(&marker_bytes),
            "roster": roster,
            "paths": paths,
            "coordinator": coordinator,
            "dry_turn": turn,
            "historical": [old_path.to_string_lossy(), old, processes, pending, retained_status],
            "checkpoint": [idle_path.to_string_lossy(), idle, settled_journal, checkpoint],
        }));
        Ok(json!({
            "mode": "dry",
            "status": "qualified",
            "fence": fence,
            "ready": ready,
            "target": target,
            "owner": owner,
            "coordinator": coordinator,
        }))
    })();
    match res {
        Ok(val) => val,
        Err(err) if err.code == "no_eligible_ticket" => blocked("no_eligible_ticket"),
        Err(_) => blocked(reason),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn dry_proof_with_clock<C: FnMut() -> f64>(
    guardian: &dyn Slot2Guardian,
    destination_number: u32,
    ticket: &str,
    task_path: &str,
    turn_sequence: i64,
    historical_generation: &str,
    mut options: ObserveOptions,
    clock: C,
) -> Value {
    options.enrolled = true;
    let mut result = observe_with_clock(
        guardian,
        destination_number,
        ticket,
        task_path,
        turn_sequence,
        historical_generation,
        options,
        clock,
    );
    if result.get("status").and_then(Value::as_str) != Some("qualified") {
        return result;
    }
    let version = result
        .get("ready")
        .and_then(Value::as_array)
        .and_then(|a| a.get(3))
        .and_then(as_strict_i64);
    let Some(v) = version.filter(|&v| (1..=MAX_SAFE_INT).contains(&v)) else {
        return blocked("ready_version_unverified");
    };
    let digest = sha256_py_json(&result);
    if let Some(obj) = result.as_object_mut() {
        obj.insert("version".into(), json!(v));
        obj.insert("digest".into(), json!(digest));
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub fn qualification_with_clock<C: FnMut() -> f64>(
    guardian: &dyn Slot2Guardian,
    destination_number: u32,
    ticket: &str,
    task_path: &str,
    turn_sequence: i64,
    historical_generation: &str,
    options: ObserveOptions,
    clock: C,
) -> Value {
    let result = observe_with_clock(
        guardian,
        destination_number,
        ticket,
        task_path,
        turn_sequence,
        historical_generation,
        options,
        clock,
    );
    if result.get("status").and_then(Value::as_str) == Some("qualified") {
        blocked("exact_start_unsupported")
    } else {
        result
    }
}

pub fn qualify_cli(
    destination_slot: u32,
    ticket: &str,
    task_path: &str,
    coordinator_sequence: i64,
    historical_generation: &str,
    proof: bool,
    pool_override: Option<&Path>,
) -> Value {
    let guardian = match pool_override {
        Some(p) => LiveNativePoolGuardian::from_pool_root(p.to_path_buf()),
        None => LiveNativePoolGuardian::from_installed_home(),
    };
    let Ok(g) = guardian else {
        return blocked("guardian_unavailable");
    };
    if proof {
        let res = dry_proof_with_clock(
            &g,
            destination_slot,
            ticket,
            task_path,
            coordinator_sequence,
            historical_generation,
            ObserveOptions::default(),
            now_unix_secs,
        );
        if res.get("status").and_then(Value::as_str) == Some("qualified") {
            return json!({
                "mode": res["mode"],
                "status": res["status"],
                "digest": res["digest"],
                "version": res["version"],
            });
        }
        res
    } else {
        qualification_with_clock(
            &g,
            destination_slot,
            ticket,
            task_path,
            coordinator_sequence,
            historical_generation,
            ObserveOptions::default(),
            now_unix_secs,
        )
    }
}

pub fn fingerprint_sqlite_outbox(path: &Path) -> PoolResult<Value> {
    if !path.is_file() {
        return Err(PoolOpsError::new("blocked", "outbox database missing"));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = format!("{}{suffix}", path.display());
        if Path::new(&sidecar).exists() {
            return Err(PoolOpsError::new(
                "blocked",
                "outbox has unresolved SQLite sidecars",
            ));
        }
    }
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        path.canonicalize()?
    };
    let uri = sqlite_ro_immutable_uri(&abs_path)?;
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let has_binding: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='binding'",
        [],
        |row| row.get(0),
    )?;
    if has_binding != 1 {
        return Err(PoolOpsError::new(
            "blocked",
            "outbox database missing required binding table",
        ));
    }
    let mut stmt = conn.prepare("SELECT value FROM binding LIMIT 2")?;
    let rows: Vec<String> = stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    if rows.len() != 1 {
        return Err(PoolOpsError::new(
            "blocked",
            "outbox binding table must contain exactly one row",
        ));
    }
    let parsed: Value = serde_json::from_str(&rows[0])
        .map_err(|_| PoolOpsError::new("blocked", "outbox binding value is not valid JSON"))?;
    let pair = parsed
        .as_array()
        .filter(|a| a.len() == 2 && a[0].is_array() && a[1].is_object())
        .ok_or_else(|| PoolOpsError::new("blocked", "outbox binding format mismatch"))?;
    let selector = pair[0].as_array().unwrap();
    let kind = selector.first().and_then(Value::as_str).unwrap_or("");
    if !matches!(kind, "profile" | "pointer" | "workspace") {
        return Err(PoolOpsError::new(
            "blocked",
            "outbox binding selector kind invalid",
        ));
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
        [],
        |row| row.get(0),
    )?;
    let bytes = fs::read(path)?;
    Ok(json!({
        "tables": count,
        "sha256": sha256_hex(&bytes),
        "bytes": bytes.len(),
        "selector": kind,
        "binding": pair[1],
    }))
}

/// Standalone local Slot 2 fence check (no stub blocker). Verifies directory
/// existence/privacy, worktree disjointness, absence of active claim,
/// reservation marker, and outbox SQLite binding.
pub fn qualify_fence(
    active_worktree: &Path,
    historical_worktree: &Path,
    active_slot_dir: &Path,
    owner_hex: &str,
    outbox_path: Option<&Path>,
) -> Value {
    let mut blockers = Vec::new();
    if !is_sha256_hex(owner_hex) {
        blockers.push("invalid_owner_identity".to_owned());
    }
    if !active_worktree.is_dir() || !historical_worktree.is_dir() {
        blockers.push("worktree_missing".to_owned());
    } else if !disjoint(active_worktree, historical_worktree) {
        blockers.push("worktrees_overlap".to_owned());
    }
    if !active_slot_dir.is_dir() {
        blockers.push("slot_dir_missing".to_owned());
    } else if ensure_private_dir(active_slot_dir).is_err() {
        blockers.push("slot_dir_insecure".to_owned());
    } else {
        if active_slot_dir.join("active.json").exists() {
            blockers.push("active_claim_present".to_owned());
        }
        if !active_slot_dir.join(MARKER_FILE).exists() {
            blockers.push("reservation_marker_missing".to_owned());
        }
    }
    match outbox_path {
        Some(ob) if !ob.is_file() => blockers.push("outbox_missing".to_owned()),
        Some(ob) => {
            if let Err(err) = fingerprint_sqlite_outbox(ob) {
                blockers.push(format!("outbox_invalid:{}", err.message));
            }
        }
        None => blockers.push("outbox_unverified".to_owned()),
    }
    let ok = blockers.is_empty();
    json!({
        "mode": "dry",
        "status": if ok { "local_checks_passed" } else { "blocked" },
        "qualified": ok,
        "blockers": blockers,
        "owner": owner_hex,
    })
}
