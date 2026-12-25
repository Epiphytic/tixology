//! Canonical JSON lock encoding, validation, and container profile rendering
//! matching `integrations/agent-turn/skills/ci-setup/ci_lock.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    error::{CiOpsError, CiResult},
    process::{parse_unique_json, sha256_hex},
};

pub const BANNED_TOOLS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "ash",
    "ksh",
    "env",
    "busybox",
    "pwsh",
    "powershell",
    "cmd",
    "sudo",
    "xargs",
];

const SECRET_PREFIXES: &[&str] = &[".env", ".ssh", ".aws", ".gnupg", ".netrc", ".npmrc"];
const SECRET_NAMES: &[&str] = &[
    "credentials",
    "credentials.json",
    "auth.json",
    "id_rsa",
    "id_ed25519",
];
const SECRET_SUFFIXES: &[&str] = &[".key", ".pem", ".p12"];

fn refuse(message: &'static str) -> CiOpsError {
    CiOpsError::new("refused", message)
}

/// Compact UTF-8 JSON with sorted keys matching Python
/// `json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`.
///
/// Uses `serde_json`'s default `BTreeMap` object ordering without the 64-level
/// depth limit imposed on execution briefs so deep workflow `fields` shapes encode cleanly.
pub fn encode(value: &Value) -> CiResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(Into::into)
}

/// Parse JSON while rejecting duplicate object keys at every nesting level.
pub fn parse(text: &str) -> CiResult<Value> {
    parse_unique_json(text)
}

/// SHA-256 hex digest of canonical compact JSON bytes for `value`.
pub fn digest(value: &Value) -> CiResult<String> {
    Ok(sha256_hex(&encode(value)?))
}

/// SHA-256 hex digest of raw bytes.
pub fn digest_bytes(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// Validate a repository-relative path and verify no path component is a symlink.
/// Matches `ci_lock.py:relative(root, name)`.
pub fn relative_no_symlink(root: &Path, name: &str) -> CiResult<PathBuf> {
    if name.is_empty()
        || name.len() > 256
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
    {
        return Err(refuse("invalid relative path"));
    }
    let mut cur = root.to_path_buf();
    for part in name.split('/') {
        if matches!(part, "" | "." | "..") {
            return Err(refuse("invalid relative path component"));
        }
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(refuse("symlink path component refused"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(refuse("cannot inspect path component")),
        }
    }
    Ok(cur)
}

pub fn is_secret_path(name: &str) -> bool {
    name.split('/').any(|part| {
        let lower = part.to_ascii_lowercase();
        SECRET_PREFIXES.iter().any(|p| lower.starts_with(p))
            || SECRET_NAMES.iter().any(|n| lower == *n)
            || SECRET_SUFFIXES.iter().any(|s| lower.ends_with(s))
    })
}

pub fn is_banned_tool(tool: &str) -> bool {
    let lower = tool.to_ascii_lowercase();
    BANNED_TOOLS.contains(&lower.as_str())
}

pub fn matches_tool_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn matches_tool_version(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut rest_count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        rest_count += 1;
    }
    (1..=3).contains(&rest_count)
}

pub fn matches_fetch_ref(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'-'))
}

pub fn matches_check_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

pub fn matches_runner_token(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn matches_perm_key(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn matches_registry_target(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b':' | b'/' | b'[' | b']' | b'-')
        })
}

/// Matches `ci_lock.py` image reference pattern:
/// `(?:[a-z0-9.-]+:[1-9][0-9]{0,4}/)?[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}`.
pub fn matches_image_ref(s: &str) -> bool {
    let Some((repo_part, hex_part)) = s.split_once("@sha256:") else {
        return false;
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return false;
    }
    let name = if let Some((host_port, rest)) = repo_part.split_once('/') {
        if let Some((host, port)) = host_port.split_once(':') {
            let host_ok = !host.is_empty()
                && host.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
                });
            let port_bytes = port.as_bytes();
            let port_ok = (1..=5).contains(&port_bytes.len())
                && matches!(port_bytes[0], b'1'..=b'9')
                && port_bytes[1..].iter().all(|b| b.is_ascii_digit());
            if host_ok && port_ok { rest } else { repo_part }
        } else {
            repo_part
        }
    } else {
        repo_part
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let is_sep = |b: u8| matches!(b, b'.' | b'_' | b'/' | b'-');
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    let mut prev_sep = false;
    for &b in bytes {
        if is_alnum(b) {
            prev_sep = false;
        } else if is_sep(b) && !prev_sep {
            prev_sep = true;
        } else {
            return false;
        }
    }
    true
}

/// Rejects characters whose Unicode General Category starts with `C`
/// (`Cc` control, `Cf` format, `Co` private use, plus ASCII `< 0x20`).
pub fn has_unicode_control_char(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        c.is_control()
            || u < 0x20
            || matches!(
                u,
                0x00ad
                    | 0x0600..=0x0605
                    | 0x061c
                    | 0x06dd
                    | 0x070f
                    | 0x0890..=0x0891
                    | 0x08e2
                    | 0x180e
                    | 0x200b..=0x200f
                    | 0x202a..=0x202e
                    | 0x2060..=0x2064
                    | 0x2066..=0x206f
                    | 0xfeff
                    | 0xfff9..=0xfffb
                    | 0xe000..=0xf8ff
                    | 0xf0000..=0xffffd
                    | 0x100000..=0x10fffd
                    | 0xe0001
                    | 0xe0020..=0xe007f
            )
    })
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Pure-Rust case-insensitive check matching all 7 branches of `CREDENTIAL_RE`
/// in `convert.py` and `ci_lock.py`.
pub fn contains_credential(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let lb = lower.as_bytes();

    // Branch 1: (?<![a-z0-9])(?:gh[pousr]_|github_pat_|\bsk-|akia)[a-z0-9_-]{16,}
    const TOKEN_PREFIXES: &[(&str, bool)] = &[
        ("ghp_", false),
        ("gho_", false),
        ("ghu_", false),
        ("ghs_", false),
        ("ghr_", false),
        ("github_pat_", false),
        ("sk-", true),
        ("akia", false),
    ];
    for i in 0..lb.len() {
        let prev = if i == 0 { None } else { Some(lb[i - 1]) };
        let no_alnum_before = !matches!(prev, Some(b) if b.is_ascii_alphanumeric());
        let word_boundary_before =
            !matches!(prev, Some(b) if b.is_ascii_alphanumeric() || b == b'_');
        if !no_alnum_before {
            continue;
        }
        for &(prefix, need_word_boundary) in TOKEN_PREFIXES {
            if need_word_boundary && !word_boundary_before {
                continue;
            }
            if lb[i..].starts_with(prefix.as_bytes()) {
                let tail = &lb[i + prefix.len()..];
                let count = tail.iter().take_while(|&&b| is_token_char(b)).count();
                if count >= 16 {
                    return true;
                }
            }
        }
    }

    // Branch 2: ://[^/\s]*@
    let mut search = arg;
    while let Some(pos) = search.find("://") {
        let rest = &search[pos + 3..];
        for ch in rest.chars() {
            if ch == '@' {
                return true;
            }
            if ch == '/' || ch.is_whitespace() {
                break;
            }
        }
        search = rest;
    }

    // Branch 3: (?:^|[-?&])(?:access|refresh|auth|id)token=
    for key in ["accesstoken=", "refreshtoken=", "authtoken=", "idtoken="] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(key) {
            let idx = from + rel;
            if idx == 0 || matches!(lb[idx - 1], b'-' | b'?' | b'&') {
                return true;
            }
            from = idx + 1;
        }
    }

    // Branch 4: ^--?(?:access|refresh|auth|id)token$
    if matches!(
        lower.as_str(),
        "-accesstoken"
            | "--accesstoken"
            | "-refreshtoken"
            | "--refreshtoken"
            | "-authtoken"
            | "--authtoken"
            | "-idtoken"
            | "--idtoken"
    ) {
        return true;
    }

    // Branch 5: bearer\s+
    let mut from = 0;
    while let Some(rel) = lower[from..].find("bearer") {
        let end = from + rel + 6;
        if let Some(next_ch) = lower[end..].chars().next()
            && next_ch.is_whitespace()
        {
            return true;
        }
        from = end;
    }

    // Branch 6: (?:^|[-_])(?:password|passwd|token|secret|api[_-]?key)=
    for key in [
        "password=",
        "passwd=",
        "token=",
        "secret=",
        "apikey=",
        "api_key=",
        "api-key=",
    ] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(key) {
            let idx = from + rel;
            if idx == 0 || matches!(lb[idx - 1], b'-' | b'_') {
                return true;
            }
            from = idx + 1;
        }
    }

    // Branch 7: ^--?(?:[\w-]*[-_])?(?:password|passwd|token|secret|api[_-]?key)$
    if let Some(stripped) = lower
        .strip_prefix('-')
        .map(|s| s.strip_prefix('-').unwrap_or(s))
    {
        for suffix in [
            "password", "passwd", "token", "secret", "apikey", "api_key", "api-key",
        ] {
            if let Some(prefix) = stripped.strip_suffix(suffix)
                && (prefix.is_empty()
                    || ((prefix.ends_with('-') || prefix.ends_with('_'))
                        && prefix.chars().all(|c| is_word_char(c) || c == '-')))
            {
                return true;
            }
        }
    }

    false
}

pub fn exact_keys(obj: &Map<String, Value>, expected: &[&str]) -> bool {
    obj.len() == expected.len() && expected.iter().all(|k| obj.contains_key(*k))
}

pub fn validate_tools(tools: &Value) -> CiResult<&Map<String, Value>> {
    let obj = tools
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| refuse("invalid tools map"))?;
    for (tool, version) in obj {
        if is_banned_tool(tool) || !matches_tool_name(tool) {
            return Err(refuse("disallowed or invalid tool name"));
        }
        let ver = version
            .as_str()
            .ok_or_else(|| refuse("tool version must be a string"))?;
        if !matches_tool_version(ver) {
            return Err(refuse("invalid tool version"));
        }
    }
    Ok(obj)
}

pub fn validate_lists(spec: &Map<String, Value>) -> CiResult<()> {
    for key in ["inputs", "fixtures", "fetch_refs"] {
        let arr = spec
            .get(key)
            .and_then(Value::as_array)
            .ok_or_else(|| refuse("profile list field missing or not an array"))?;
        let mut seen = BTreeSet::new();
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| refuse("profile list entry must be a string"))?;
            if !seen.insert(s) {
                return Err(refuse("duplicate entry in profile list"));
            }
            if key == "fetch_refs" && !matches_fetch_ref(s) {
                return Err(refuse("invalid fetch_ref"));
            }
        }
    }
    let inputs = spec["inputs"].as_array().unwrap();
    if inputs.is_empty() {
        return Err(refuse("inputs must be non-empty"));
    }
    Ok(())
}

pub fn hash_declared_files(root: &Path, names: &[Value]) -> CiResult<Map<String, Value>> {
    let mut hashed = Map::new();
    for item in names {
        let name = item
            .as_str()
            .ok_or_else(|| refuse("declared file name must be a string"))?;
        if is_secret_path(name) {
            return Err(refuse("secret-shaped path refused"));
        }
        let path = relative_no_symlink(root, name)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| refuse("declared input missing"))?;
        if !meta.file_type().is_file() {
            return Err(refuse("declared input must be a regular file"));
        }
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        let mut file = opts
            .open(&path)
            .map_err(|_| refuse("cannot safely open declared input"))?;
        let fmeta = file
            .metadata()
            .map_err(|_| refuse("cannot inspect declared input"))?;
        if !fmeta.file_type().is_file() {
            return Err(refuse("declared input must be a regular file"));
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65_536];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|_| refuse("cannot read declared input"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let sha = hex::encode(hasher.finalize());
        let executable = (fmeta.permissions().mode() & 0o111) != 0;
        hashed.insert(
            name.to_owned(),
            json!({"executable": executable, "sha256": sha}),
        );
    }
    Ok(hashed)
}

pub fn validate_checks(
    root: &Path,
    checks_val: &Value,
    tools: &Map<String, Value>,
    max_timeout: i64,
) -> CiResult<()> {
    let checks = checks_val
        .as_array()
        .filter(|arr| (1..=32).contains(&arr.len()))
        .ok_or_else(|| refuse("checks must contain 1..=32 entries"))?;
    let mut ids = BTreeSet::new();
    for check_val in checks {
        let check = check_val
            .as_object()
            .ok_or_else(|| refuse("check entry must be an object"))?;
        if !exact_keys(check, &["check_id", "version", "argv", "cwd", "timeout"]) {
            return Err(refuse("check entry has invalid keys"));
        }
        let check_id = check["check_id"]
            .as_str()
            .filter(|s| matches_check_id(s))
            .ok_or_else(|| refuse("invalid check_id"))?;
        let _version = check["version"]
            .as_str()
            .filter(|s| matches_check_id(s))
            .ok_or_else(|| refuse("invalid check version"))?;
        if !ids.insert(check_id) {
            return Err(refuse("duplicate check_id"));
        }
        let argv = check["argv"]
            .as_array()
            .filter(|a| (1..=32).contains(&a.len()))
            .ok_or_else(|| refuse("check argv must contain 1..=32 strings"))?;
        for (idx, arg_val) in argv.iter().enumerate() {
            let arg = arg_val
                .as_str()
                .filter(|s| !s.is_empty() && s.chars().count() <= 256)
                .ok_or_else(|| refuse("invalid check argv item"))?;
            if has_unicode_control_char(arg) || contains_credential(arg) {
                return Err(refuse(
                    "check argv contains disallowed character or credential",
                ));
            }
            if idx == 0 && !tools.contains_key(arg) {
                return Err(refuse("check argv[0] is not declared in tools"));
            }
        }
        let timeout = check["timeout"]
            .as_i64()
            .filter(|&t| (1..=max_timeout).contains(&t))
            .ok_or_else(|| refuse("invalid check timeout"))?;
        let _ = timeout;
        let cwd = check["cwd"]
            .as_str()
            .ok_or_else(|| refuse("check cwd must be a string"))?;
        if cwd != "." {
            let cwd_path = relative_no_symlink(root, cwd)?;
            if !cwd_path.is_dir() {
                return Err(refuse("check cwd directory missing"));
            }
        }
    }
    Ok(())
}

/// Render an offline container CI profile identically to `ci_lock.py:render(root, spec)`.
pub fn render_container(
    root: &Path,
    spec: &Value,
) -> CiResult<(BTreeMap<String, Vec<u8>>, String)> {
    let obj = spec
        .as_object()
        .ok_or_else(|| refuse("container profile must be an object"))?;
    if !exact_keys(
        obj,
        &[
            "version",
            "image",
            "platform",
            "tools",
            "inputs",
            "fixtures",
            "checks",
            "fetch_refs",
        ],
    ) {
        return Err(refuse("container profile has invalid keys"));
    }
    if obj["version"].as_i64() != Some(1) {
        return Err(refuse("container profile version must be integer 1"));
    }
    let image = obj["image"]
        .as_str()
        .filter(|s| matches_image_ref(s))
        .ok_or_else(|| refuse("invalid container image digest reference"))?;
    let platform = obj["platform"]
        .as_str()
        .filter(|s| matches!(*s, "linux/amd64" | "linux/arm64"))
        .ok_or_else(|| refuse("unsupported container platform"))?;
    let tools = validate_tools(&obj["tools"])?;
    validate_lists(obj)?;
    validate_checks(root, &obj["checks"], tools, 3600)?;

    let mut plan = obj.clone();
    plan.remove("fetch_refs");
    let inputs = hash_declared_files(root, obj["inputs"].as_array().unwrap())?;
    let fixtures = hash_declared_files(root, obj["fixtures"].as_array().unwrap())?;
    plan.insert("inputs".to_owned(), Value::Object(inputs));
    plan.insert("fixtures".to_owned(), Value::Object(fixtures));
    let plan_val = Value::Object(plan);

    let env = json!({
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONHASHSEED": "0",
        "SOURCE_DATE_EPOCH": "0",
        "TZ": "UTC",
    });
    let policy = json!({
        "clock": "source-date-epoch",
        "cpus": 2,
        "env": env,
        "fetch_refs": obj["fetch_refs"],
        "memory_mib": 4096,
        "network": "none",
        "pids": 256,
        "seed": 0,
        "test_refs": [],
    });
    let lock = json!({
        "plan": plan_val,
        "plan_sha256": digest(&plan_val)?,
        "policy": policy,
        "policy_sha256": digest(&policy)?,
    });
    let container = json!({
        "containerEnv": env,
        "containerUser": "ci",
        "image": image,
        "remoteUser": "ci",
        "runArgs": [
            format!("--platform={platform}"),
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--cpus=2",
            "--memory=4096m",
            "--pids-limit=256",
        ],
        "updateRemoteUserUID": false,
        "workspaceFolder": "/workspace",
        "workspaceMount": "type=volume,target=/workspace",
    });

    let mut files = BTreeMap::new();
    files.insert("ci.lock.json".to_owned(), encode(&lock)?);
    files.insert("devcontainer.json".to_owned(), encode(&container)?);
    files.insert("source.json".to_owned(), encode(spec)?);

    let mut manifest = Map::new();
    for (name, data) in &files {
        manifest.insert(name.clone(), Value::String(digest_bytes(data)));
    }
    let profile_digest = digest(&Value::Object(manifest))?;
    Ok((files, profile_digest))
}
