//! Advisory custody migration inventory and staging matching
//! `integrations/native-pool/migration_inventory.py` and `migration_stage.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};

use crate::{
    builder_roster,
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{
        current_uid, is_hex_lower, is_sha256_hex, lexists, run_with_deadline_env, sha256_hex,
        sha256_py_json, sqlite_ro_immutable_uri,
    },
    scheduler_guard,
};

pub const BASE_DIGESTS: &[(&str, &str)] = &[
    (
        "guardian.py",
        "4b5434c38aeed70e7cc5efbf87fd66b89879e9d218f4d43d0e8688a8e6381dff",
    ),
    (
        "launch.py",
        "a719476c5ba34d89b9950f967602b30180ea5e2b6c68b3454c57e372685e2d02",
    ),
];

fn read_inventory_json(path: &Path) -> PoolResult<Value> {
    if path.canonicalize().ok().as_deref() != Some(path) {
        return Err(PoolOpsError::new("insecure_path", "unsafe inventory input"));
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(PoolOpsError::new("insecure_path", "unsafe inventory input"));
    }
    let bytes = fs::read(path)?;
    if bytes.len() > (1 << 20) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "oversized inventory input",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| PoolOpsError::new("invalid_json", "invalid UTF-8 inventory input"))?;
    tixology_turn_policy::parse_unique_json(text).map_err(Into::into)
}

fn is_valid_identity_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("identity") else {
        return false;
    };
    let Some(mid) = rest.strip_suffix(".json") else {
        return false;
    };
    mid.is_empty()
        || (mid.starts_with('-')
            && mid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

fn is_valid_slot_dir_name(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("slot-")?;
    if rest.is_empty() || rest.starts_with('0') || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}

fn read_activity_counts(work: &Path) -> PoolResult<(i64, i64)> {
    if work.canonicalize().ok().as_deref() != Some(work) {
        return Err(PoolOpsError::new("insecure_path", "untrusted worktree"));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let path_env = std::env::var("PATH").unwrap_or_default();
    let mut env = BTreeMap::new();
    env.insert("HOME".to_owned(), home.clone());
    env.insert("PATH".to_owned(), path_env);
    env.insert("GIT_OPTIONAL_LOCKS".to_owned(), "0".to_owned());
    let out = run_with_deadline_env(
        "git",
        &[
            "-C".to_owned(),
            work.to_string_lossy().into_owned(),
            "rev-parse".to_owned(),
            "--absolute-git-dir".to_owned(),
        ],
        None,
        Some(&env),
        true,
        None,
        Duration::from_secs(5),
    )?;
    if out.timed_out || out.status != 0 {
        return Err(PoolOpsError::new(
            "subprocess_failed",
            "git rev-parse failed",
        ));
    }
    let git_dir_str = std::str::from_utf8(&out.stdout)
        .map_err(|_| PoolOpsError::new("invalid_input", "invalid git dir output"))?
        .trim();
    let git_dir = Path::new(git_dir_str);
    let marker = git_dir.join("tixology-activity-worktree");
    if marker.canonicalize().ok().as_deref() != Some(marker.as_path())
        || !marker.is_file()
        || fs::metadata(&marker)?.len() > 128
    {
        return Err(PoolOpsError::new(
            "insecure_path",
            "unverified outbox marker",
        ));
    }
    let marker_text = fs::read_to_string(&marker)?;
    let parts: Vec<&str> = marker_text.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(PoolOpsError::new(
            "invalid_input",
            "unverified outbox marker",
        ));
    }
    let (name, device, inode) = (parts[0], parts[1], parts[2]);
    let git_meta = fs::metadata(git_dir)?;
    if !is_hex_lower(name, 32)
        || device != git_meta.dev().to_string()
        || inode != git_meta.ino().to_string()
    {
        return Err(PoolOpsError::new("insecure_path", "foreign outbox"));
    }
    let state_base = std::env::var("XDG_STATE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(&home).join(".local/state"));
    let db_path = state_base
        .join("tixology/action-outbox")
        .join(format!("{name}.sqlite3"));
    let db_meta = fs::symlink_metadata(&db_path)?;
    if db_path.canonicalize().ok().as_deref() != Some(db_path.as_path())
        || !db_meta.file_type().is_file()
        || db_meta.uid() != current_uid()
        || db_meta.mode() & 0o077 != 0
        || ["-wal", "-journal", "-shm"]
            .iter()
            .any(|sfx| lexists(Path::new(&format!("{}{sfx}", db_path.display()))))
    {
        return Err(PoolOpsError::new(
            "insecure_path",
            "unsettled or unsafe outbox",
        ));
    }
    let uri = sqlite_ro_immutable_uri(&db_path)?;
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let row: (i64, i64) = conn.query_row(
        "SELECT (SELECT COUNT(*) FROM queue WHERE delivery IS NOT 'accepted'), (SELECT COUNT(*) FROM overflow)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(row)
}

/// Collect advisory custody status for a single slot directory.
pub fn collect(slot: &Path, roster: &[u32]) -> Value {
    let number = slot
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(is_valid_slot_dir_name)
        .unwrap_or(0);
    let in_roster = roster.contains(&number);
    let safe = slot.canonicalize().ok().as_deref() == Some(slot) && slot.is_dir();
    if !safe {
        return json!({
            "slot": number, "roster": in_roster, "configured": false,
            "claims": null, "checkpoint": null, "pid": null, "reserved": null,
            "grants": null, "bindings": null, "pending": null, "overflow": null,
            "archives": null, "signer": null
        });
    }
    let mut row = json!({
        "slot": number,
        "roster": in_roster,
        "configured": scheduler_guard::guardian_owns(slot),
        "claims": lexists(&slot.join("active.json")),
        "checkpoint": lexists(&slot.join("guardian-slot.json")),
        "pid": lexists(&slot.join("supervisor.pid")),
        "reserved": lexists(&slot.join("coordinator-reservation.json")),
        "grants": 0,
        "bindings": null,
        "pending": null,
        "overflow": null,
        "archives": null,
        "signer": null,
    });
    let grant_res: PoolResult<i64> = (|| {
        let sel = read_inventory_json(&slot.join("guardian-identity-selection.json"))?;
        let name = sel["identity"]
            .as_str()
            .filter(|s| is_valid_identity_name(s))
            .ok_or_else(|| PoolOpsError::new("invalid_input", "unknown identity"))?;
        let id_doc = read_inventory_json(&slot.join(name))?;
        let signer = id_doc["public_key"]
            .as_str()
            .filter(|s| is_sha256_hex(s))
            .ok_or_else(|| PoolOpsError::new("invalid_input", "invalid identity"))?
            .to_owned();
        // Retain the validated signer even if a subsequent provisioning receipt check fails,
        // matching Python's migration_inventory.py so duplicate signers are always counted.
        row["signer"] = json!(signer);
        let mut found = false;
        let mut count = 0i64;
        for entry in fs::read_dir(slot)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("provision") && fname.ends_with(".json") {
                let proof = read_inventory_json(&entry.path())?;
                let proof_obj = proof.as_object().ok_or_else(|| {
                    PoolOpsError::new("invalid_input", "malformed provisioning receipt")
                })?;
                let proof_pk = match proof_obj.get("identity") {
                    None => None,
                    Some(id_val) => id_val
                        .as_object()
                        .ok_or_else(|| {
                            PoolOpsError::new("invalid_input", "malformed provisioning receipt")
                        })?
                        .get("public_key")
                        .and_then(Value::as_str),
                };
                if proof_pk == Some(signer.as_str()) {
                    if found {
                        return Err(PoolOpsError::new(
                            "invalid_input",
                            "ambiguous provisioning receipts",
                        ));
                    }
                    found = true;
                    let grants = proof_obj
                        .get("result")
                        .and_then(Value::as_object)
                        .and_then(|r| r.get("grants"))
                        .and_then(Value::as_array)
                        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing grants"))?;
                    let mut total = 0i64;
                    for g in grants {
                        let gobj = g.as_object().ok_or_else(|| {
                            PoolOpsError::new("invalid_input", "malformed grant entry")
                        })?;
                        let recipient = gobj.get("recipient").ok_or_else(|| {
                            PoolOpsError::new("invalid_input", "missing grant recipient")
                        })?;
                        let delegable = gobj.get("delegable").ok_or_else(|| {
                            PoolOpsError::new("invalid_input", "missing grant delegable")
                        })?;
                        let revoked_at = gobj.get("revoked_at").ok_or_else(|| {
                            PoolOpsError::new("invalid_input", "missing grant revoked_at")
                        })?;
                        if recipient.as_str() == Some(signer.as_str())
                            && delegable.as_bool() == Some(false)
                            && revoked_at.is_null()
                        {
                            total += 1;
                        }
                    }
                    count = total;
                }
            }
        }
        Ok(count)
    })();
    match grant_res {
        Ok(count) => {
            row["grants"] = json!(count);
        }
        Err(_) => {
            row["grants"] = Value::Null;
        }
    }

    let loop_dir = slot.join("loop");
    if loop_dir.canonicalize().ok().as_deref() == Some(loop_dir.as_path())
        && let Ok(entries) = fs::read_dir(&loop_dir)
    {
        let mut bindings = 0usize;
        let mut ok = true;
        for entry in entries {
            let Ok(e) = entry else {
                ok = false;
                break;
            };
            if e.file_name().to_string_lossy().starts_with("claim-")
                && lexists(&e.path().join("binding.json"))
            {
                bindings += 1;
            }
        }
        if ok {
            row["bindings"] = json!(bindings);
        }
    }
    if let Ok(rt) = read_inventory_json(&slot.join("detached-review-runtime.json"))
        && let Some(arch_str) = rt.get("checkpoint_archive").and_then(Value::as_str)
    {
        let arch = Path::new(arch_str);
        if arch.canonicalize().ok().as_deref() == Some(arch)
            && arch.is_dir()
            && let Ok(entries) = fs::read_dir(arch)
        {
            let mut count = 0usize;
            let mut ok = true;
            for entry in entries {
                if entry.is_err() {
                    ok = false;
                    break;
                }
                count += 1;
            }
            if ok {
                row["archives"] = json!(count);
            }
        }
    }
    if let Ok((pending, overflow)) = read_activity_counts(&slot.join("work")) {
        row["pending"] = json!(pending);
        row["overflow"] = json!(overflow);
    }
    row
}

/// Classify collected slot rows into public rows with SHA-256 evidence digests
/// and blocker lists (omitting the private `signer` field from public output).
pub fn classify(rows: &[Value]) -> Vec<Value> {
    let mut signers: BTreeMap<Option<&str>, usize> = BTreeMap::new();
    for r in rows {
        let s = r.get("signer").and_then(Value::as_str);
        *signers.entry(s).or_insert(0) += 1;
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut blockers: Vec<Value> = Vec::new();
        for key in ["claims", "checkpoint", "pid", "reserved"] {
            if row.get(key).and_then(Value::as_bool) != Some(false) {
                blockers.push(json!(key));
            }
        }
        for key in ["archives", "bindings", "pending", "overflow"] {
            if row.get(key).and_then(Value::as_i64) != Some(0) {
                blockers.push(json!(key));
            }
        }
        for key in ["roster", "configured"] {
            if row.get(key).and_then(Value::as_bool) != Some(true) {
                blockers.push(json!(key));
            }
        }
        let signer_opt = row.get("signer").and_then(Value::as_str);
        if signer_opt.is_none() || signers.get(&signer_opt).copied().unwrap_or(0) != 1 {
            blockers.push(json!("signer"));
        }
        let grants_truthy = match row.get("grants") {
            Some(Value::Number(n)) => n.as_i64().is_some_and(|v| v != 0),
            Some(Value::Bool(b)) => *b,
            _ => false,
        };
        if !grants_truthy {
            blockers.push(json!("grants"));
        }
        let digest = sha256_py_json(row);
        let mut public = Map::new();
        if let Some(obj) = row.as_object() {
            for (k, v) in obj {
                if k != "signer" {
                    public.insert(k.clone(), v.clone());
                }
            }
        }
        public.insert("evidence".into(), json!(digest));
        public.insert("blockers".into(), Value::Array(blockers));
        out.push(Value::Object(public));
    }
    out
}

/// Produce the advisory pool inventory JSON report and its classified rows.
pub fn inventory_report(pool: &Path) -> PoolResult<(Value, Vec<Value>)> {
    let root = pool.canonicalize()?;
    let roster = builder_roster::builder_numbers(&root)?;
    let mut slot_nums: BTreeSet<u32> = roster.iter().copied().collect();
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if let Some(num) = is_valid_slot_dir_name(&entry.file_name().to_string_lossy()) {
            slot_nums.insert(num);
        }
    }
    let raw_rows: Vec<Value> = slot_nums
        .into_iter()
        .map(|num| collect(&root.join(format!("slot-{num}")), &roster))
        .collect();
    let classified = classify(&raw_rows);
    let report = json!({ "advisory": true, "slots": classified });
    Ok((report, classified))
}

/// Produce the advisory pool inventory JSON and optional shadow canary verdict.
pub fn inventory_pool(pool: &Path, shadow_slot: Option<u32>) -> PoolResult<(Value, Option<Value>)> {
    let (report, classified) = inventory_report(pool)?;
    let shadow_res = if let Some(canary) = shadow_slot {
        let selected = scheduler_guard::shadow(&classified, canary)?;
        Some(json!({ "shadow": selected, "dispatch": false }))
    } else {
        None
    };
    Ok((report, shadow_res))
}

fn check_python_syntax(name: &str, source: &str) -> PoolResult<()> {
    let out = run_with_deadline_env(
        "python3",
        &[
            "-B".to_owned(),
            "-c".to_owned(),
            "import sys; compile(sys.stdin.buffer.read(), sys.argv[1], 'exec')".to_owned(),
            name.to_owned(),
        ],
        None,
        None,
        false,
        Some(source.as_bytes()),
        Duration::from_secs(10),
    )?;
    if out.timed_out || out.status != 0 {
        return Err(PoolOpsError::new(
            "invalid_input",
            "transformed Python syntax check failed",
        ));
    }
    Ok(())
}

/// Apply the reviewed scheduler-guard anchor transformation to `guardian.py`
/// or `launch.py`, rejecting drift or duplicate anchors.
pub fn transform(name: &str, source: &str) -> PoolResult<String> {
    let (old, new) = match name {
        "guardian.py" => (
            "def tick(n,now):\n    slot=root/f'slot-{n}'\n",
            "def tick(n,now):\n    slot=root/f'slot-{n}'\n    from scheduler_guard import guardian_owns\n    if not guardian_owns(slot):\n        return\n",
        ),
        "launch.py" => (
            "if number>LEGACY_COUNT:\n    lock=lock_launch(slot)\n",
            "from scheduler_guard import lock_guardian_launch\nlock=lock_guardian_launch(slot)\nos.set_inheritable(lock.fileno(),True)\nif number>LEGACY_COUNT:\n",
        ),
        _ => {
            return Err(PoolOpsError::new(
                "invalid_input",
                "unexpected scheduler source",
            ));
        }
    };
    if source.matches(old).count() != 1 || source.contains("scheduler_guard") {
        return Err(PoolOpsError::new("invalid_input", "scheduler source drift"));
    }
    let output = source.replace(old, new);
    check_python_syntax(name, &output)?;
    Ok(output)
}

fn resolve_stage_target(target: &Path) -> PoolResult<PathBuf> {
    let abs = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()?.canonicalize()?.join(target)
    };
    let mut existing = abs;
    let mut suffix = Vec::new();
    while fs::symlink_metadata(&existing).is_err() {
        let Some(name) = existing.file_name() else {
            break;
        };
        suffix.push(name.to_owned());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent.to_path_buf();
    }
    let mut resolved = existing.canonicalize().unwrap_or(existing);
    for part in suffix.into_iter().rev() {
        if part == "." {
            continue;
        } else if part == ".." {
            resolved.pop();
        } else {
            resolved.push(part);
        }
    }
    Ok(resolved)
}

/// Stage the reviewed guardian and launcher changes plus `scheduler_guard.py`
/// bytes into a new private `0700` directory outside `pool`.
pub fn stage_with_guard_bytes(
    pool: &Path,
    target: &Path,
    guard_bytes: &[u8],
) -> PoolResult<Vec<(String, String)>> {
    let canon_pool = pool.canonicalize()?;
    let target_resolved = resolve_stage_target(target)?;
    if target_resolved.starts_with(&canon_pool) {
        return Err(PoolOpsError::new("invalid_input", "stage outside the pool"));
    }

    let mut prepared: Vec<(String, Vec<u8>)> = Vec::with_capacity(3);
    for (name, expected_digest) in BASE_DIGESTS {
        let path = pool.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() {
            return Err(PoolOpsError::new(
                "invalid_input",
                "expected a regular source",
            ));
        }
        let bytes = fs::read(&path)?;
        if sha256_hex(&bytes) != *expected_digest {
            return Err(PoolOpsError::new(
                "digest_mismatch",
                "unreviewed scheduler source",
            ));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| PoolOpsError::new("invalid_input", "non-UTF8 scheduler source"))?;
        prepared.push(((*name).to_owned(), transform(name, text)?.into_bytes()));
    }
    prepared.push(("scheduler_guard.py".to_owned(), guard_bytes.to_vec()));

    fs::create_dir(&target_resolved)?;
    fs::set_permissions(&target_resolved, fs::Permissions::from_mode(0o700))?;
    let mut results = Vec::with_capacity(prepared.len());
    for (name, data) in prepared {
        let dst = target_resolved.join(&name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&dst)?;
        file.write_all(&data)?;
        file.flush()?;
        results.push((sha256_hex(&data), name));
    }
    Ok(results)
}

/// Stage the reviewed guardian and launcher changes plus `scheduler_guard.py`
/// into a new private `0700` directory outside `pool`.
pub fn stage(
    pool: &Path,
    target: &Path,
    scheduler_guard_path: &Path,
) -> PoolResult<Vec<(String, String)>> {
    let guard_bytes = fs::read(scheduler_guard_path)?;
    stage_with_guard_bytes(pool, target, &guard_bytes)
}
