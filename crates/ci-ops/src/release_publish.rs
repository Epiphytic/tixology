//! Release build, native provenance archival, SSH-signed annotated tag
//! creation/verification, GitHub Releases publication with partial-failure
//! recovery, and independent public/private verification matching
//! `.github/scripts/tix_release_publish.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    error::{CiOpsError, CiResult},
    event::TixShadowRunner,
    process::{
        ProcessOptions, current_uid, ensure_private_dir, flock_dir_exclusive_nonblocking,
        fsync_dir, is_safe_ci_id, is_safe_repo_name, is_sha1_hex, is_sha256_hex, now_unix_ms,
        now_unix_secs, parse_unique_json, python_compact_ascii_json, run_with_deadline, sha256_hex,
    },
    release::parse_release_tag,
};

pub const PRODUCTION_REPOSITORY: &str = "epiphytic/tixology";
pub const PRODUCTION_REPOSITORY_ID: i64 = 1_481_722_192;
pub const TARGETS: [&str; 4] = [
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-gnu",
];
pub const BUILD_ASSETS: [&str; 5] = [
    "tix-agent-turn.zip",
    "tix-aarch64-apple-darwin",
    "tix-aarch64-unknown-linux-gnu",
    "tix-x86_64-apple-darwin",
    "tix-x86_64-unknown-linux-gnu",
];
pub const STATEMENT_ASSET: &str = "statement.json";
pub const ALL_PUBLISHED_ASSETS: [&str; 6] = [
    "statement.json",
    "tix-aarch64-apple-darwin",
    "tix-aarch64-unknown-linux-gnu",
    "tix-agent-turn.zip",
    "tix-x86_64-apple-darwin",
    "tix-x86_64-unknown-linux-gnu",
];
pub const APPLE_ARCHIVE: &str = "tix-macos-developer-id.zip";
pub const APPLE_PUBLISHER_ID: i64 = 62_965_078;
pub const APPLE_MARKER: &str = "<!-- tixology-apple-attachment-v1 -->";
pub const INTENT_MARKER: &str = "tixology-release-intent-v1";
pub const MAX_ASSET_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Trait abstracting GitHub Releases REST API calls (implemented via `ureq` in CLI).
pub trait ReleaseGithubClient {
    fn get_repo(&mut self) -> CiResult<Value>;
    fn get_json(&mut self, path: &str) -> CiResult<Value>;
    fn get_paginated(&mut self, path: &str) -> CiResult<Vec<Value>>;
    fn post_json(&mut self, path: &str, body: &Value) -> CiResult<Value>;
    fn patch_release(&mut self, release_id: i64, body: &Value) -> CiResult<Value>;
    fn upload_asset(&mut self, release_id: i64, name: &str, file_path: &Path) -> CiResult<Value>;
    fn download_asset(&mut self, asset_id: i64, dest: &Path) -> CiResult<()>;
}

/// Parameters for `publish_release`.
pub struct PublishParams<'a> {
    pub repository: &'a str,
    pub repository_id: i64,
    pub tag: &'a str,
    pub commit: &'a str,
    pub pull: i64,
    pub notes_path: &'a Path,
    pub assets_dir: &'a Path,
    pub statement_dir: &'a Path,
    pub pin_path: &'a Path,
    pub state_dir: &'a Path,
    pub expected_publisher_id: i64,
    pub expected_publisher_login: &'a str,
    pub tag_key_path: &'a Path,
    pub allowed_signers_path: &'a Path,
    pub tag_principal: &'a str,
    pub tagger_name: &'a str,
    pub tagger_email: &'a str,
    pub tag_timestamp: Option<i64>,
    pub mode: &'a str,
    pub repo_dir: Option<&'a Path>,
    pub interrupt_after: Option<&'a str>,
}

/// Parameters for `verify_release`.
pub struct VerifyReleaseParams<'a> {
    pub repository: &'a str,
    pub repository_id: i64,
    pub tag: &'a str,
    pub commit: &'a str,
    pub pin_path: &'a Path,
    pub allowed_signers_path: &'a Path,
    pub tag_principal: &'a str,
    pub expected_publisher_id: i64,
    pub expected_publisher_login: &'a str,
    pub tix_archive_dir: Option<&'a Path>,
    pub repo_dir: Option<&'a Path>,
}

fn encode_ascii(value: &Value) -> CiResult<Vec<u8>> {
    Ok(python_compact_ascii_json(value)?.into_bytes())
}

fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_sha256_hex)
}

fn sha256_file(path: &Path) -> CiResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn read_regular(path: &Path, limit: u64, private_file: bool) -> CiResult<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || meta.len() == 0 || meta.len() > limit {
        return Err(CiOpsError::new(
            "refused",
            "expected non-empty single-link regular file within size limit",
        ));
    }
    if private_file && (meta.uid() != current_uid() || meta.mode() & 0o077 != 0) {
        return Err(CiOpsError::new(
            "refused",
            "file must be owned by current user with 0600 permissions",
        ));
    }
    let mut buf = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(CiOpsError::new("refused", "file exceeds size limit"));
    }
    let after = file.metadata()?;
    if (after.len(), after.ctime_nsec()) != (meta.len(), meta.ctime_nsec()) {
        return Err(CiOpsError::new("refused", "file modified during read"));
    }
    Ok(buf)
}

fn trusted_parents(path: &Path) -> CiResult<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let uid = current_uid();
    for (index, parent) in abs.ancestors().skip(1).enumerate() {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.file_type().is_dir() || (meta.uid() != 0 && meta.uid() != uid) {
            return Err(CiOpsError::new("refused", "untrusted parent directory"));
        }
        if meta.mode() & 0o022 != 0
            && !(index > 0 && meta.uid() == 0 && (meta.mode() & 0o1000 != 0))
        {
            return Err(CiOpsError::new(
                "refused",
                "writable non-sticky parent directory",
            ));
        }
    }
    Ok(())
}

fn write_new_synced(path: &Path, data: &[u8], mode: u32) -> CiResult<()> {
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = opts.open(path)?;
    file.write_all(data)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn reserve_marker(state_dir: &Path, name: &str, payload: &[u8]) -> CiResult<bool> {
    let marker = state_dir.join(name);
    if fs::symlink_metadata(&marker).is_ok() {
        let existing = read_regular(&marker, 65_536, true)?;
        if existing != payload {
            return Err(CiOpsError::new("refused", "conflicting reservation marker"));
        }
        return Ok(false);
    }
    let tmp = tempfile::Builder::new()
        .prefix(&format!(".{name}.tmp-"))
        .tempfile_in(state_dir)?;
    let tmp_path = tmp.path().to_path_buf();
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    {
        let mut f = OpenOptions::new().write(true).open(&tmp_path)?;
        f.write_all(payload)?;
        f.flush()?;
        f.sync_all()?;
    }
    let created = match fs::hard_link(&tmp_path, &marker) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = read_regular(&marker, 65_536, true)?;
            if existing != payload {
                return Err(CiOpsError::new("refused", "conflicting reservation marker"));
            }
            false
        }
        Err(e) => return Err(e.into()),
    };
    let _ = fs::remove_file(&tmp_path);
    drop(tmp);
    fsync_dir(state_dir)?;
    Ok(created)
}

fn format_utc_iso(seconds: i64) -> CiResult<String> {
    if seconds < 0 {
        return Err(CiOpsError::new("refused", "negative unix timestamp"));
    }
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    Ok(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn validate_tag(tag: &str) -> CiResult<()> {
    parse_release_tag(tag)
        .map(|_| ())
        .ok_or_else(|| CiOpsError::new("refused", "invalid release tag"))
}

fn validate_oid(oid: &str) -> CiResult<()> {
    if is_sha1_hex(oid) {
        Ok(())
    } else {
        Err(CiOpsError::new("refused", "invalid commit/tag SHA"))
    }
}

fn validate_repo(repository: &str, repository_id: i64) -> CiResult<()> {
    if !is_safe_repo_name(repository) || repository_id <= 0 {
        return Err(CiOpsError::new("refused", "invalid repository or id"));
    }
    Ok(())
}

/// Enforce shadow isolation AND positive official-repository allowlist in production mode (AAF-04).
pub fn assert_publication_target(repository: &str, repository_id: i64, mode: &str) -> CiResult<()> {
    validate_repo(repository, repository_id)?;
    if !matches!(mode, "shadow" | "production") {
        return Err(CiOpsError::new("refused", "invalid publication mode"));
    }
    if mode == "production" {
        if !repository.eq_ignore_ascii_case(PRODUCTION_REPOSITORY)
            || repository_id != PRODUCTION_REPOSITORY_ID
        {
            return Err(CiOpsError::new(
                "refused",
                "production publication is restricted to epiphytic/tixology (id 1481722192)",
            ));
        }
    } else if repository.eq_ignore_ascii_case(PRODUCTION_REPOSITORY)
        || repository_id == PRODUCTION_REPOSITORY_ID
    {
        return Err(CiOpsError::new(
            "refused",
            "production publication is forbidden in shadow mode",
        ));
    }
    Ok(())
}

/// Build one locked CLI release binary and verify architecture and version.
pub fn build_target(
    target: &str,
    tag: &str,
    repo_dir: &Path,
    out_dir: &Path,
    target_dir: Option<&Path>,
) -> CiResult<Value> {
    if !TARGETS.contains(&target) {
        return Err(CiOpsError::new("refused", "unsupported build target"));
    }
    validate_tag(tag)?;
    let repo_abs = repo_dir.canonicalize()?;
    fs::create_dir_all(out_dir)?;
    let out_abs = out_dir.canonicalize()?;
    let version = &tag[1..];
    let td = target_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_abs.join("target"));
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    env.insert("TIX_RELEASE_VERSION".into(), version.to_owned());
    let args = vec![
        "build".into(),
        "--locked".into(),
        "--release".into(),
        "--manifest-path".into(),
        repo_abs
            .join("crates/cli/Cargo.toml")
            .to_string_lossy()
            .into_owned(),
        "--bin".into(),
        "tix".into(),
        "--target".into(),
        target.into(),
        "--target-dir".into(),
        td.to_string_lossy().into_owned(),
    ];
    let res = run_with_deadline(
        "cargo",
        &args,
        &ProcessOptions {
            cwd: Some(&repo_abs),
            env: Some(&env),
            clear_env: true,
            timeout: Duration::from_secs(900),
            ..Default::default()
        },
        None,
    )?;
    if res.status != 0 || res.timed_out {
        return Err(CiOpsError::new("refused", "cargo release build failed"));
    }
    let built = td.join(target).join("release/tix");
    let asset_name = format!("tix-{target}");
    let asset_path = out_abs.join(&asset_name);
    fs::copy(&built, &asset_path)?;
    fs::set_permissions(&asset_path, fs::Permissions::from_mode(0o755))?;

    let mut run_version = true;
    if target.ends_with("-apple-darwin") {
        let mac_arch = if target.starts_with("aarch64-") {
            "arm64"
        } else {
            "x86_64"
        };
        let lipo = run_with_deadline(
            "xcrun",
            &[
                "lipo".into(),
                "-verify_arch".into(),
                mac_arch.into(),
                asset_path.to_string_lossy().into_owned(),
            ],
            &ProcessOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            None,
        )?;
        if lipo.status != 0 {
            return Err(CiOpsError::new("refused", "lipo verify_arch failed"));
        }
        if target == "x86_64-apple-darwin" {
            let probe = run_with_deadline(
                "arch",
                &["-x86_64".into(), "/usr/bin/true".into()],
                &ProcessOptions {
                    timeout: Duration::from_secs(10),
                    ..Default::default()
                },
                None,
            )?;
            run_version = probe.status == 0;
        }
    }
    if run_version {
        let ver = run_with_deadline(
            asset_path.to_string_lossy().as_ref(),
            &["--version".into()],
            &ProcessOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            None,
        )?;
        if ver.status != 0
            || String::from_utf8_lossy(&ver.stdout).trim() != format!("tix {version}")
        {
            return Err(CiOpsError::new("refused", "built binary version mismatch"));
        }
    }
    let digest = sha256_file(&asset_path)?;
    let size = fs::metadata(&asset_path)?.len();
    Ok(json!({
        "name": asset_name,
        "size": size,
        "sha256": format!("sha256:{digest}"),
    }))
}

/// Build deterministic `tix-agent-turn.zip` natively in Rust from the exact release commit.
pub fn bundle_plugin(tag: &str, commit: &str, repo_dir: &Path, out_dir: &Path) -> CiResult<Value> {
    validate_tag(tag)?;
    validate_oid(commit)?;
    let repo_abs = repo_dir.canonicalize()?;
    fs::create_dir_all(out_dir)?;
    let out_abs = out_dir.canonicalize()?;
    let target = out_abs.join("tix-agent-turn.zip");
    crate::release_bundle::build_plugin_bundle(tag, commit, &repo_abs, &target)
}

/// Return sorted exact inventory for release assets (no symlinks or extras).
pub fn inventory_assets(assets_dir: &Path, include_statement: bool) -> CiResult<Vec<Value>> {
    let dir_meta = fs::symlink_metadata(assets_dir)?;
    if !dir_meta.file_type().is_dir() {
        return Err(CiOpsError::new(
            "refused",
            "assets_dir must be a real directory",
        ));
    }
    let expected: BTreeSet<&str> = if include_statement {
        ALL_PUBLISHED_ASSETS.into_iter().collect()
    } else {
        BUILD_ASSETS.into_iter().collect()
    };
    let mut present = BTreeMap::new();
    for entry in fs::read_dir(assets_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        present.insert(name, entry.path());
    }
    let actual: BTreeSet<&str> = present.keys().map(String::as_str).collect();
    if actual != expected {
        return Err(CiOpsError::new(
            "refused",
            "assets_dir contents do not match exact expected asset set",
        ));
    }
    let mut rows = Vec::with_capacity(expected.len());
    for name in expected {
        let path = &present[name];
        let info = fs::symlink_metadata(path)?;
        if !info.file_type().is_file()
            || info.nlink() != 1
            || info.len() == 0
            || info.len() > MAX_ASSET_BYTES
        {
            return Err(CiOpsError::new("refused", "invalid asset file entry"));
        }
        let digest = sha256_file(path)?;
        let after = fs::symlink_metadata(path)?;
        if (after.len(), after.ctime_nsec()) != (info.len(), info.ctime_nsec()) {
            return Err(CiOpsError::new("refused", "asset modified during hashing"));
        }
        rows.push(json!({
            "name": name,
            "digest": format!("sha256:{digest}"),
            "size": info.len(),
        }));
    }
    Ok(rows)
}

/// Build canonical Git annotated tag object payload (without signature).
pub fn build_tag_payload(
    tag: &str,
    commit: &str,
    tagger_name: &str,
    tagger_email: &str,
    timestamp: i64,
    message: &str,
) -> CiResult<Vec<u8>> {
    validate_tag(tag)?;
    validate_oid(commit)?;
    if tagger_name.is_empty()
        || tagger_name.contains(['\n', '<', '>'])
        || tagger_email.is_empty()
        || tagger_email.contains(['\n', '<', '>'])
        || timestamp < 0
        || message.trim().is_empty()
    {
        return Err(CiOpsError::new("refused", "invalid tag payload metadata"));
    }
    let msg = if message.ends_with('\n') {
        message.to_owned()
    } else {
        format!("{message}\n")
    };
    Ok(format!(
        "object {commit}\ntype commit\ntag {tag}\ntagger {tagger_name} <{tagger_email}> {timestamp} +0000\n\n{msg}"
    )
    .into_bytes())
}

/// Strictly parse `object`, `type`, `tag`, and `tagger` headers from a Git tag payload.
pub fn parse_tag_payload(payload_bytes: &[u8]) -> CiResult<BTreeMap<String, String>> {
    let sep = payload_bytes
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(|| CiOpsError::new("refused", "tag payload missing header separator"))?;
    let header_bytes = &payload_bytes[..sep];
    let body_bytes = &payload_bytes[sep + 2..];
    if body_bytes.is_empty() {
        return Err(CiOpsError::new("refused", "tag payload body is empty"));
    }
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| CiOpsError::new("refused", "tag headers not UTF-8"))?;
    let mut headers = BTreeMap::new();
    for line in header_text.lines() {
        let (k, v) = line
            .split_once(' ')
            .ok_or_else(|| CiOpsError::new("refused", "malformed tag header line"))?;
        if headers.insert(k.to_owned(), v.to_owned()).is_some() {
            return Err(CiOpsError::new("refused", "duplicate tag header key"));
        }
    }
    for req in ["object", "type", "tag", "tagger"] {
        if !headers.contains_key(req) {
            return Err(CiOpsError::new(
                "refused",
                format!("missing tag header {req}"),
            ));
        }
    }
    validate_oid(&headers["object"])?;
    if headers["type"] != "commit" {
        return Err(CiOpsError::new("refused", "tag target type must be commit"));
    }
    validate_tag(&headers["tag"])?;
    Ok(headers)
}

/// Sign canonical Git tag payload bytes with an SSH private key (namespace `git`).
pub fn sign_tag_payload(payload_bytes: &[u8], key_path: &Path) -> CiResult<String> {
    let key_abs = if key_path.is_absolute() {
        key_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(key_path)
    };
    trusted_parents(&key_abs)?;
    let _ = read_regular(&key_abs, 65_536, true)?;
    let tmp = tempfile::tempdir()?;
    let payload_file = tmp.path().join("tag.payload");
    fs::write(&payload_file, payload_bytes)?;
    let res = run_with_deadline(
        "ssh-keygen",
        &[
            "-Y".into(),
            "sign".into(),
            "-f".into(),
            key_abs.to_string_lossy().into_owned(),
            "-n".into(),
            "git".into(),
            payload_file.to_string_lossy().into_owned(),
        ],
        &ProcessOptions {
            timeout: Duration::from_secs(30),
            ..Default::default()
        },
        None,
    )?;
    if res.status != 0 || res.timed_out {
        return Err(CiOpsError::new("refused", "ssh-keygen sign failed"));
    }
    let sig_text = fs::read_to_string(tmp.path().join("tag.payload.sig"))?;
    if !sig_text.contains("-----BEGIN SSH SIGNATURE-----")
        || !sig_text.contains("-----END SSH SIGNATURE-----")
    {
        return Err(CiOpsError::new("refused", "invalid SSH signature armor"));
    }
    Ok(sig_text)
}

/// Verify SSH signature over exact tag payload and check object/type/tag headers.
pub fn verify_tag_signature(
    payload_bytes: &[u8],
    signature_text: &str,
    allowed_signers_text: &str,
    expected_tag: &str,
    expected_commit: &str,
    principal: &str,
) -> CiResult<BTreeMap<String, String>> {
    validate_tag(expected_tag)?;
    validate_oid(expected_commit)?;
    if principal.is_empty()
        || principal.contains(['\n', '\0'])
        || !signature_text.contains("-----BEGIN SSH SIGNATURE-----")
        || allowed_signers_text.trim().is_empty()
    {
        return Err(CiOpsError::new("refused", "invalid tag verification input"));
    }
    let headers = parse_tag_payload(payload_bytes)?;
    if headers["object"] != expected_commit
        || headers["type"] != "commit"
        || headers["tag"] != expected_tag
    {
        return Err(CiOpsError::new(
            "refused",
            "tag headers mismatch expectations",
        ));
    }
    let tmp = tempfile::tempdir()?;
    let sig_file = tmp.path().join("tag.sig");
    let signers_file = tmp.path().join("allowed_signers");
    fs::write(&sig_file, signature_text)?;
    fs::write(&signers_file, allowed_signers_text)?;
    let res = run_with_deadline(
        "ssh-keygen",
        &[
            "-Y".into(),
            "verify".into(),
            "-f".into(),
            signers_file.to_string_lossy().into_owned(),
            "-I".into(),
            principal.into(),
            "-n".into(),
            "git".into(),
            "-s".into(),
            sig_file.to_string_lossy().into_owned(),
        ],
        &ProcessOptions {
            stdin: Some(payload_bytes),
            timeout: Duration::from_secs(30),
            ..Default::default()
        },
        None,
    )?;
    if res.status != 0 || res.timed_out {
        return Err(CiOpsError::new(
            "refused",
            "annotated tag SSH signature verification failed",
        ));
    }
    Ok(headers)
}

/// Extract `ASSET_DIGEST <name> sha256:<hex> <size>` records from build log bytes.
pub fn extract_asset_digests_from_log(log_bytes: &[u8]) -> CiResult<BTreeMap<String, Value>> {
    let mut found = BTreeMap::new();
    for raw_line in log_bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(text) = std::str::from_utf8(line) else {
            continue;
        };
        let Some(rest) = text.strip_prefix("ASSET_DIGEST ") else {
            continue;
        };
        let parts: Vec<&str> = rest.split(' ').collect();
        if parts.len() != 3 {
            continue;
        }
        let (name, digest, size_str) = (parts[0], parts[1], parts[2]);
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        let size_ok = !size_str.is_empty()
            && !size_str.starts_with('0')
            && size_str.bytes().all(|b| b.is_ascii_digit());
        if !name_ok || !is_sha256_digest(digest) || !size_ok {
            continue;
        }
        let size: u64 = size_str
            .parse()
            .map_err(|_| CiOpsError::new("refused", "invalid asset size in log"))?;
        let row = json!({ "name": name, "digest": digest, "size": size });
        if let Some(prev) = found.get(name)
            && prev != &row
        {
            return Err(CiOpsError::new("refused", "conflicting ASSET_DIGEST lines"));
        }
        found.insert(name.to_owned(), row);
    }
    Ok(found)
}

/// Independently verify all required Tix CI runs and build asset digests.
pub fn verify_tix_evidence(
    evidence_path: &Path,
    assets_dir: &Path,
    runner: &mut dyn TixShadowRunner,
    now_ms: i64,
) -> CiResult<Value> {
    let raw = read_regular(evidence_path, MAX_JSON_BYTES as u64, true)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CiOpsError::new("refused", "evidence file not UTF-8"))?;
    let spec = parse_unique_json(text)?;
    let obj = spec
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "evidence must be object"))?;
    let expected_keys: BTreeSet<&str> = [
        "project",
        "ticket",
        "revision",
        "repository",
        "commit",
        "tree",
        "tag",
        "required_runs",
    ]
    .into_iter()
    .collect();
    let actual_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    if actual_keys != expected_keys {
        return Err(CiOpsError::new("refused", "evidence fields mismatch"));
    }
    let project = obj["project"]
        .as_str()
        .filter(|s| is_safe_ci_id(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid evidence project"))?;
    let ticket = obj["ticket"]
        .as_str()
        .filter(|s| is_safe_ci_id(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid evidence ticket"))?;
    let revision = obj["revision"]
        .as_i64()
        .filter(|v| *v > 0)
        .ok_or_else(|| CiOpsError::new("refused", "invalid evidence revision"))?;
    let repository = obj["repository"]
        .as_str()
        .filter(|s| is_safe_repo_name(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid evidence repository"))?;
    let commit = obj["commit"].as_str().unwrap_or("");
    let tree = obj["tree"].as_str().unwrap_or("");
    let tag = obj["tag"].as_str().unwrap_or("");
    validate_oid(commit)?;
    validate_oid(tree)?;
    validate_tag(tag)?;
    let runs = obj["required_runs"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| CiOpsError::new("refused", "required_runs must be non-empty"))?;

    let inv_rows = inventory_assets(assets_dir, false)?;
    let mut asset_inv = BTreeMap::new();
    for row in inv_rows {
        asset_inv.insert(row["name"].as_str().unwrap().to_owned(), row);
    }

    let mut observed_build_assets = BTreeSet::new();
    let mut verified_runs = Vec::new();
    let mut seen_run_ids = BTreeSet::new();
    let work_dir = evidence_path.parent().unwrap_or_else(|| Path::new("."));

    for entry in runs {
        let eobj = entry
            .as_object()
            .ok_or_else(|| CiOpsError::new("refused", "run entry must be object"))?;
        let req_id = eobj
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|s| is_safe_ci_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid entry request_id"))?;
        let run_id = eobj
            .get("run_id")
            .and_then(Value::as_str)
            .filter(|s| is_safe_ci_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid entry run_id"))?;
        let check_id = eobj
            .get("check_id")
            .and_then(Value::as_str)
            .filter(|s| is_safe_ci_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid entry check_id"))?;
        if !seen_run_ids.insert(run_id.to_owned()) {
            return Err(CiOpsError::new("refused", "duplicate run_id in evidence"));
        }
        let trust = eobj
            .get("trust")
            .ok_or_else(|| CiOpsError::new("refused", "missing trust object"))?;
        let admitted = trust
            .get("admitted_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("refused", "missing admitted_at_ms"))?;
        if admitted > now_ms {
            return Err(CiOpsError::new("refused", "trust admitted_at_ms in future"));
        }

        let tmp = tempfile::tempdir()?;
        let trust_file = tmp.path().join("assignment.json");
        write_new_synced(&trust_file, &encode_ascii(trust)?, 0o600)?;
        let verify_args = vec![
            "verify".into(),
            ticket.into(),
            req_id.into(),
            run_id.into(),
            "--trust".into(),
            trust_file.to_string_lossy().into_owned(),
        ];
        let verified = runner.run_ci_json(project, &verify_args, work_dir)?;
        drop(tmp);
        if verified["verification"].as_str() != Some("signature_and_assignment") {
            return Err(CiOpsError::new("refused", "verification mode mismatch"));
        }
        let run = &verified["run"];
        if run["project"].as_str() != Some(project)
            || run["ticket"].as_str() != Some(ticket)
            || run["revision"].as_i64() != Some(revision)
            || run["repository"].as_str() != Some(repository)
            || run["head"].as_str() != Some(commit)
            || run["tree"].as_str() != Some(tree)
            || run["request_id"].as_str() != Some(req_id)
            || run["run_id"].as_str() != Some(run_id)
            || run["check"]["kind"].as_str() != Some("command")
            || run["check"]["check_id"].as_str() != Some(check_id)
            || run["result_code"].as_str() != Some("passed")
            || run["archive"]["complete"].as_bool() != Some(true)
            || run["exit_code"].as_i64() != Some(0)
            || !run["signal"].is_null()
        {
            return Err(CiOpsError::new("refused", "verified run metadata mismatch"));
        }

        let server = runner.run_ci_json(
            project,
            &[
                "inspect".into(),
                ticket.into(),
                req_id.into(),
                run_id.into(),
            ],
            work_dir,
        )?;
        if server["run"] != *run
            || server["verified_outcome"].as_str() != Some("passed")
            || server["archive_key_version"]
                .as_i64()
                .is_none_or(|v| v <= 0)
        {
            return Err(CiOpsError::new("refused", "server run metadata mismatch"));
        }
        let disp_resp = runner.run_ci_json(
            project,
            &["inspect".into(), ticket.into(), req_id.into()],
            work_dir,
        )?;
        let dispatch = &disp_resp["dispatch"];
        if dispatch["state"].as_str() != Some("passed")
            || dispatch
                .get("superseded_at")
                .is_some_and(|v| !v.is_null() && v.as_i64() != Some(0))
        {
            return Err(CiOpsError::new("refused", "dispatch state not passed"));
        }
        let matched: Vec<&Value> = dispatch["checks"]
            .as_array()
            .ok_or_else(|| CiOpsError::new("refused", "dispatch missing checks"))?
            .iter()
            .filter(|r| r["check_id"].as_str() == Some(check_id))
            .collect();
        if matched.len() != 1
            || matched[0]["state"].as_str() != Some("passed")
            || matched[0]["run_id"].as_str() != Some(run_id)
            || matched[0]["attempt"] != run["attempt"]
            || matched[0].get("retry_authorized").is_some_and(|v| {
                !v.is_null() && v.as_i64() != Some(0) && v.as_bool() != Some(false)
            })
        {
            return Err(CiOpsError::new("refused", "dispatch check mismatch"));
        }

        let envelope = runner.run_ci_json(
            project,
            &["export".into(), ticket.into(), req_id.into(), run_id.into()],
            work_dir,
        )?;
        let raw_log = runner.run_ci_logs_raw(
            project,
            &[
                "logs".into(),
                ticket.into(),
                req_id.into(),
                run_id.into(),
                "--raw".into(),
            ],
            work_dir,
        )?;
        let expected_asset = eobj.get("expected_asset").and_then(Value::as_str);
        if let Some(asset_name) = expected_asset {
            let expected_row = asset_inv
                .get(asset_name)
                .ok_or_else(|| CiOpsError::new("refused", "unexpected asset name"))?;
            let digests = extract_asset_digests_from_log(&raw_log)?;
            if digests.get(asset_name) != Some(expected_row) {
                return Err(CiOpsError::new(
                    "refused",
                    format!("log ASSET_DIGEST mismatch for {asset_name}"),
                ));
            }
            if !observed_build_assets.insert(asset_name.to_owned()) {
                return Err(CiOpsError::new("refused", "duplicate build asset run"));
            }
        }
        verified_runs.push(json!({
            "request_id": req_id,
            "run_id": run_id,
            "check_id": check_id,
            "attempt": run["attempt"],
            "expected_asset": expected_asset,
            "envelope": envelope,
            "log_sha256": sha256_hex(&raw_log),
            "archive_key_version": server["archive_key_version"],
        }));
    }

    let required_assets: BTreeSet<String> = BUILD_ASSETS.iter().map(|s| (*s).to_owned()).collect();
    if observed_build_assets != required_assets {
        return Err(CiOpsError::new(
            "refused",
            "missing verified build runs for one or more required assets",
        ));
    }
    verified_runs.sort_by(|a, b| {
        (
            a["request_id"].as_str(),
            a["check_id"].as_str(),
            a["run_id"].as_str(),
        )
            .cmp(&(
                b["request_id"].as_str(),
                b["check_id"].as_str(),
                b["run_id"].as_str(),
            ))
    });
    let mut assets_map = serde_json::Map::new();
    let mut sizes_map = serde_json::Map::new();
    for (name, row) in asset_inv {
        let bare = row["digest"]
            .as_str()
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap()
            .to_owned();
        assets_map.insert(name.clone(), Value::String(bare));
        sizes_map.insert(name, row["size"].clone());
    }
    Ok(json!({
        "format": 1,
        "type": "tix-release-original-v1",
        "project": project,
        "ticket": ticket,
        "revision": revision,
        "repository": repository,
        "tag": tag,
        "commit": commit,
        "tree": tree,
        "assets": Value::Object(assets_map),
        "asset_sizes": Value::Object(sizes_map),
        "runs": Value::Array(verified_runs),
    }))
}

/// Write immutable private `archive/original` atomically before any public export.
pub fn archive_private_original(archive_dir: &Path, original_obj: &Value) -> CiResult<String> {
    if !archive_dir.exists() {
        fs::create_dir_all(archive_dir)?;
        fs::set_permissions(archive_dir, fs::Permissions::from_mode(0o700))?;
    }
    let _lock = flock_dir_exclusive_nonblocking(archive_dir)?;
    let payload = encode_ascii(original_obj)?;
    let original_path = archive_dir.join("original");
    if fs::symlink_metadata(&original_path).is_ok() {
        let existing = read_regular(&original_path, MAX_ASSET_BYTES, true)?;
        if existing != payload {
            return Err(CiOpsError::new(
                "refused",
                "existing archive/original disagrees with new payload",
            ));
        }
    } else {
        let tmp = tempfile::tempdir_in(archive_dir)?;
        let staged = tmp.path().join("original");
        write_new_synced(&staged, &payload, 0o600)?;
        fs::rename(&staged, &original_path)?;
        fsync_dir(archive_dir)?;
    }
    Ok(sha256_hex(&payload))
}

/// Export canonical `statement.json` natively in Rust and immediately verify as consumer.
#[allow(clippy::too_many_arguments)]
pub fn export_public_statement(
    tag: &str,
    commit: &str,
    repository: &str,
    assets_dir: &Path,
    pin_path: &Path,
    out_dir: &Path,
    archive_dir: &Path,
    issuer_path: &Path,
    key_path: &Path,
    _repo_dir: Option<&Path>,
    withhold: bool,
) -> CiResult<Value> {
    validate_tag(tag)?;
    validate_oid(commit)?;
    if !is_safe_repo_name(repository) {
        return Err(CiOpsError::new("refused", "invalid repository"));
    }
    if withhold {
        return Err(CiOpsError::new(
            "refused",
            "public export withheld by operator policy",
        ));
    }
    crate::release_statement::export_statement(
        tag,
        commit,
        repository,
        assets_dir,
        pin_path,
        out_dir,
        archive_dir,
        issuer_path,
        key_path,
    )
}

pub fn verify_statement_dir(
    tag: &str,
    commit: &str,
    repository: &str,
    assets_dir: &Path,
    pin_path: &Path,
    statement_dir: &Path,
    _repo_dir: Option<&Path>,
) -> CiResult<()> {
    let _ = crate::release_statement::inspect_statement_dir(
        statement_dir,
        tag,
        commit,
        repository,
        assets_dir,
        pin_path,
    )?;
    Ok(())
}

pub fn build_release_body(
    notes_text: &str,
    pull: i64,
    statement_sha256: &str,
    expected_inventory: &[Value],
) -> CiResult<String> {
    let intent_json = python_compact_ascii_json(&Value::Array(expected_inventory.to_vec()))?;
    let notes = notes_text.trim_end_matches('\n');
    Ok(format!(
        "{notes}\n\nRelease PR #{pull} · Native Tix statement sha256:{statement_sha256}\n\n{APPLE_MARKER}\n\n<!-- {INTENT_MARKER}\n{intent_json}\n-->"
    ))
}

fn check_matching_assets(
    observed: &[Value],
    expected_inventory: &[Value],
    complete: bool,
    allow_apple: bool,
) -> CiResult<()> {
    let mut names = BTreeSet::new();
    let mut filtered = Vec::new();
    let mut apple_seen = 0usize;
    for item in observed {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "asset missing name"))?;
        if !names.insert(name) {
            return Err(CiOpsError::new("refused", "duplicate asset name"));
        }
        if allow_apple && name == APPLE_ARCHIVE {
            apple_seen += 1;
            if apple_seen > 1
                || item
                    .get("uploader")
                    .and_then(|u| u.get("id"))
                    .and_then(Value::as_i64)
                    != Some(APPLE_PUBLISHER_ID)
                || item.get("state").and_then(Value::as_str) != Some("uploaded")
                || item
                    .get("size")
                    .and_then(Value::as_u64)
                    .is_none_or(|s| s == 0)
                || !item
                    .get("digest")
                    .and_then(Value::as_str)
                    .is_some_and(is_sha256_digest)
            {
                return Err(CiOpsError::new("refused", "invalid Apple archive asset"));
            }
            continue;
        }
        filtered.push(item);
    }
    let mut expected_map = BTreeMap::new();
    for row in expected_inventory {
        expected_map.insert(row["name"].as_str().unwrap(), row);
    }
    for item in &filtered {
        let name = item["name"].as_str().unwrap();
        let exp = expected_map
            .get(name)
            .ok_or_else(|| CiOpsError::new("refused", "unexpected asset"))?;
        if item.get("state").and_then(Value::as_str) != Some("uploaded")
            || item.get("digest") != exp.get("digest")
            || item.get("size") != exp.get("size")
        {
            return Err(CiOpsError::new("refused", format!("asset {name} mismatch")));
        }
    }
    if complete && filtered.len() != expected_map.len() {
        return Err(CiOpsError::new(
            "refused",
            "missing expected release assets",
        ));
    }
    Ok(())
}

fn read_exact_tag_ref(client: &mut dyn ReleaseGithubClient, tag: &str) -> CiResult<Option<Value>> {
    let ref_name = format!("refs/tags/{tag}");
    let matches = client.get_json(&format!("git/matching-refs/tags/{tag}"))?;
    let arr = matches
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "matching-refs must be array"))?;
    let exact: Vec<&Value> = arr
        .iter()
        .filter(|row| row.get("ref").and_then(Value::as_str) == Some(ref_name.as_str()))
        .collect();
    if exact.len() > 1 {
        return Err(CiOpsError::new("refused", "multiple matching tag refs"));
    }
    Ok(exact.first().map(|v| (*v).clone()))
}

fn verify_tag_object(
    tag_obj: &Value,
    tag: &str,
    commit: &str,
    allowed_signers_text: &str,
    principal: &str,
) -> CiResult<String> {
    if let Some(t) = tag_obj.get("tag")
        && t.as_str() != Some(tag)
    {
        return Err(CiOpsError::new("refused", "tag object name mismatch"));
    }
    let target = tag_obj
        .get("object")
        .ok_or_else(|| CiOpsError::new("refused", "tag object missing target"))?;
    if target.get("type").and_then(Value::as_str) != Some("commit")
        || target.get("sha").and_then(Value::as_str) != Some(commit)
    {
        return Err(CiOpsError::new("refused", "tag object target mismatch"));
    }
    let verification = tag_obj
        .get("verification")
        .ok_or_else(|| CiOpsError::new("refused", "tag object missing verification"))?;
    let payload = verification
        .get("payload")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "tag verification missing payload"))?;
    let signature = verification
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "tag verification missing signature"))?;
    verify_tag_signature(
        payload.as_bytes(),
        signature,
        allowed_signers_text,
        tag,
        commit,
        principal,
    )?;
    let tag_sha = tag_obj
        .get("sha")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "tag object missing sha"))?;
    validate_oid(tag_sha)?;
    Ok(tag_sha.to_owned())
}

fn verify_remote_signed_tag(
    client: &mut dyn ReleaseGithubClient,
    ref_obj: &Value,
    tag: &str,
    commit: &str,
    allowed_signers_text: &str,
    principal: &str,
) -> CiResult<String> {
    let obj = ref_obj
        .get("object")
        .ok_or_else(|| CiOpsError::new("refused", "tag ref missing object"))?;
    if obj.get("type").and_then(Value::as_str) != Some("tag") {
        return Err(CiOpsError::new(
            "refused",
            "release tag must be a signed annotated tag object",
        ));
    }
    let tag_sha = obj
        .get("sha")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "tag ref missing sha"))?;
    validate_oid(tag_sha)?;
    let tag_obj = client.get_json(&format!("git/tags/{tag_sha}"))?;
    let returned = verify_tag_object(&tag_obj, tag, commit, allowed_signers_text, principal)?;
    if returned != tag_sha {
        return Err(CiOpsError::new("refused", "tag sha mismatch"));
    }
    Ok(tag_sha.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn check_release_identity(
    release: &Value,
    tag: &str,
    commit: &str,
    release_id: i64,
    draft: bool,
    expected_publisher_id: i64,
    expected_publisher_login: &str,
    intent_body: &str,
) -> CiResult<()> {
    if release.get("id").and_then(Value::as_i64) != Some(release_id)
        || release.get("tag_name").and_then(Value::as_str) != Some(tag)
        || release.get("name").and_then(Value::as_str) != Some(tag)
        || release.get("target_commitish").and_then(Value::as_str) != Some(commit)
        || release
            .get("author")
            .and_then(|a| a.get("id"))
            .and_then(Value::as_i64)
            != Some(expected_publisher_id)
        || release
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            != Some(expected_publisher_login)
        || release.get("draft").and_then(Value::as_bool) != Some(draft)
        || release.get("prerelease").and_then(Value::as_bool) != Some(false)
        || release.get("body").and_then(Value::as_str) != Some(intent_body)
    {
        return Err(CiOpsError::new("refused", "release identity mismatch"));
    }
    Ok(())
}

/// Trait verifying GitHub Actions build provenance attestations for each
/// downloaded workflow release asset (V3-2).
pub trait AttestationVerifier {
    fn verify_asset_attestation(
        &mut self,
        file_path: &Path,
        repository: &str,
        base_branch_short: &str,
        commit: &str,
    ) -> CiResult<()>;
}

/// Real `AttestationVerifier` invoking `gh attestation verify` against the
/// exact repository, `release.yml` workflow, `base_branch`, and merge commit.
pub struct GhAttestationVerifier {
    pub gh_bin: std::path::PathBuf,
}

impl AttestationVerifier for GhAttestationVerifier {
    fn verify_asset_attestation(
        &mut self,
        file_path: &Path,
        repository: &str,
        base_branch_short: &str,
        commit: &str,
    ) -> CiResult<()> {
        let args = vec![
            "attestation".to_owned(),
            "verify".to_owned(),
            file_path.to_string_lossy().into_owned(),
            "--repo".to_owned(),
            repository.to_owned(),
            "--signer-workflow".to_owned(),
            format!("{repository}/.github/workflows/release.yml"),
            "--source-ref".to_owned(),
            format!("refs/heads/{base_branch_short}"),
            "--source-digest".to_owned(),
            commit.to_owned(),
        ];
        let res = run_with_deadline(
            &self.gh_bin.to_string_lossy(),
            &args,
            &ProcessOptions {
                timeout: Duration::from_secs(60),
                ..Default::default()
            },
            None,
        )?;
        if res.timed_out || res.status != 0 {
            return Err(CiOpsError::new(
                "attestation_verify_failed",
                format!(
                    "gh attestation verify failed for {}",
                    file_path.file_name().unwrap_or_default().to_string_lossy()
                ),
            ));
        }
        Ok(())
    }
}

/// Parameters for `verify_workflow_release` (verifying a release already
/// published by `.github/workflows/release.yml` without requiring
/// `statement.json` or an SSH-signed annotated tag).
pub struct VerifyWorkflowReleaseParams<'a> {
    pub repository: &'a str,
    pub repository_id: i64,
    pub tag: &'a str,
    pub commit: &'a str,
    pub base_branch: &'a str,
    pub expected_publisher_login: Option<&'a str>,
    pub expected_publisher_id: Option<i64>,
}

/// Independently verify a release published by `.github/workflows/release.yml`.
/// Accepts either a lightweight commit tag or an annotated tag resolving to
/// exact `commit`, requires uploader identity + reported `digest` + verified
/// attestation for all 5 `BUILD_ASSETS`, and never requires `statement.json`.
pub fn verify_workflow_release(
    p: &VerifyWorkflowReleaseParams<'_>,
    client: &mut dyn ReleaseGithubClient,
    verifier: &mut dyn AttestationVerifier,
) -> CiResult<Value> {
    validate_repo(p.repository, p.repository_id)?;
    validate_tag(p.tag)?;
    validate_oid(p.commit)?;
    let base_short = p
        .base_branch
        .strip_prefix("refs/remotes/origin/")
        .or_else(|| p.base_branch.strip_prefix("origin/"))
        .or_else(|| p.base_branch.strip_prefix("refs/heads/"))
        .unwrap_or(p.base_branch);
    let repo_meta = client.get_repo()?;
    let canonical_repo = match (
        repo_meta.get("id").and_then(Value::as_i64),
        repo_meta.get("full_name").and_then(Value::as_str),
    ) {
        (Some(id), Some(name))
            if id == p.repository_id && name.eq_ignore_ascii_case(p.repository) =>
        {
            name.to_owned()
        }
        _ => {
            return Err(CiOpsError::new("refused", "repository metadata mismatch"));
        }
    };

    let ref_obj = read_exact_tag_ref(client, p.tag)?
        .ok_or_else(|| CiOpsError::new("refused", "workflow release tag ref missing"))?;
    let mut obj = ref_obj
        .get("object")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "tag ref missing object"))?;
    let tag_sha = obj
        .get("sha")
        .and_then(Value::as_str)
        .filter(|s| is_sha1_hex(s))
        .ok_or_else(|| CiOpsError::new("refused", "invalid tag ref sha"))?
        .to_owned();
    let mut cur_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let mut cur_sha = tag_sha.clone();
    let mut fetched_tag: Value;
    for _ in 0..16 {
        if cur_type == "commit" {
            break;
        }
        if cur_type != "tag" {
            return Err(CiOpsError::new(
                "refused",
                "release tag does not resolve to a commit",
            ));
        }
        fetched_tag = client.get_json(&format!("git/tags/{cur_sha}"))?;
        obj = fetched_tag
            .get("object")
            .and_then(Value::as_object)
            .ok_or_else(|| CiOpsError::new("refused", "tag object missing target"))?;
        cur_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        cur_sha = obj
            .get("sha")
            .and_then(Value::as_str)
            .filter(|s| is_sha1_hex(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid nested tag sha"))?
            .to_owned();
    }
    if cur_type != "commit" || cur_sha != p.commit {
        return Err(CiOpsError::new(
            "refused",
            "workflow release tag does not resolve to expected commit",
        ));
    }

    let all_releases = client.get_paginated("releases")?;
    let matching: Vec<Value> = all_releases
        .into_iter()
        .filter(|rel| rel.get("tag_name").and_then(Value::as_str) == Some(p.tag))
        .collect();
    if matching.len() != 1 {
        return Err(CiOpsError::new(
            "refused",
            "expected exactly one workflow release for tag",
        ));
    }
    let release = &matching[0];
    let release_id = release
        .get("id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| CiOpsError::new("refused", "workflow release missing id"))?;
    if release.get("draft").and_then(Value::as_bool) != Some(false)
        || release.get("prerelease").and_then(Value::as_bool) != Some(false)
        || release.get("target_commitish").and_then(Value::as_str) != Some(p.commit)
        || release.get("name").and_then(Value::as_str) != Some(p.tag)
    {
        return Err(CiOpsError::new(
            "refused",
            "workflow release metadata mismatch",
        ));
    }
    if let Some(expected_login) = p.expected_publisher_login {
        let actual_login = release
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str);
        if !actual_login.is_some_and(|l| l.eq_ignore_ascii_case(expected_login)) {
            return Err(CiOpsError::new(
                "refused",
                format!(
                    "workflow release author '{actual_login:?}' != expected '{expected_login}'"
                ),
            ));
        }
    }
    if let Some(expected_id) = p.expected_publisher_id
        && expected_id > 0
    {
        let actual_id = release
            .get("author")
            .and_then(|a| a.get("id"))
            .and_then(Value::as_i64);
        if actual_id != Some(expected_id) {
            return Err(CiOpsError::new(
                "refused",
                format!("workflow release author id '{actual_id:?}' != expected '{expected_id}'"),
            ));
        }
    }

    let assets = client.get_paginated(&format!("releases/{release_id}/assets"))?;
    let mut by_name: BTreeMap<String, &Value> = BTreeMap::new();
    for asset in &assets {
        let name = asset
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "asset missing name"))?;
        if by_name.insert(name.to_owned(), asset).is_some() {
            return Err(CiOpsError::new("refused", "duplicate release asset name"));
        }
    }
    let tmp = tempfile::tempdir()?;
    let mut downloaded_digests = serde_json::Map::new();
    let mut attested_targets = Vec::new();
    let mut verified_asset_count = 0usize;
    for name in BUILD_ASSETS {
        let asset = by_name.get(name).copied().ok_or_else(|| {
            CiOpsError::new("refused", format!("missing workflow release asset: {name}"))
        })?;
        if asset.get("state").and_then(Value::as_str) != Some("uploaded") {
            return Err(CiOpsError::new(
                "refused",
                format!("workflow release asset {name} is not uploaded"),
            ));
        }
        // V3-2: Verify uploader identity on every workflow asset.
        if let Some(expected_login) = p.expected_publisher_login {
            let uploader_login = asset
                .get("uploader")
                .and_then(|u| u.get("login"))
                .and_then(Value::as_str);
            if !uploader_login.is_some_and(|l| l.eq_ignore_ascii_case(expected_login)) {
                return Err(CiOpsError::new(
                    "asset_uploader_mismatch",
                    format!(
                        "workflow asset {name} uploader login '{uploader_login:?}' != expected '{expected_login}'"
                    ),
                ));
            }
        }
        if let Some(expected_id) = p.expected_publisher_id
            && expected_id > 0
        {
            let uploader_id = asset
                .get("uploader")
                .and_then(|u| u.get("id"))
                .and_then(Value::as_i64);
            if uploader_id != Some(expected_id) {
                return Err(CiOpsError::new(
                    "asset_uploader_mismatch",
                    format!(
                        "workflow asset {name} uploader id '{uploader_id:?}' != expected '{expected_id}'"
                    ),
                ));
            }
        }
        // V3-2: Require GitHub-reported digest (fail closed if missing) and match downloaded bytes.
        let reported = asset
            .get("digest")
            .and_then(Value::as_str)
            .filter(|d| is_sha256_digest(d))
            .ok_or_else(|| {
                CiOpsError::new(
                    "missing_asset_digest",
                    format!("workflow release asset {name} is missing a valid sha256 digest"),
                )
            })?;
        let aid = asset
            .get("id")
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .ok_or_else(|| CiOpsError::new("refused", "asset missing id"))?;
        let dest = tmp.path().join(name);
        client.download_asset(aid, &dest)?;
        let actual_digest = format!("sha256:{}", sha256_file(&dest)?);
        if reported != actual_digest {
            return Err(CiOpsError::new(
                "asset_digest_mismatch",
                format!("downloaded workflow asset {name} digest mismatch"),
            ));
        }
        // V3-2: Explicitly verify build provenance attestation for every asset.
        verifier.verify_asset_attestation(&dest, &canonical_repo, base_short, p.commit)?;
        verified_asset_count += 1;
        downloaded_digests.insert(name.to_owned(), Value::String(actual_digest));
        if let Some(target) = name.strip_prefix("tix-")
            && TARGETS.contains(&target)
        {
            attested_targets.push(target.to_owned());
        }
    }
    attested_targets.sort();
    let provenance_verified = verified_asset_count == BUILD_ASSETS.len();
    Ok(json!({
        "status": "verified_workflow_release",
        "repository": canonical_repo,
        "tag": p.tag,
        "tag_sha": tag_sha,
        "commit": p.commit,
        "release_id": release_id,
        "digests": Value::Object(downloaded_digests),
        "attested_targets": attested_targets,
        "provenance_verified": provenance_verified,
    }))
}

/// Publish one immutable signed release with retry and single-publisher enforcement.
pub fn publish_release(
    p: &PublishParams<'_>,
    client: &mut dyn ReleaseGithubClient,
) -> CiResult<Value> {
    assert_publication_target(p.repository, p.repository_id, p.mode)?;
    validate_tag(p.tag)?;
    validate_oid(p.commit)?;
    if p.pull <= 0 || p.expected_publisher_id <= 0 || p.expected_publisher_login.is_empty() {
        return Err(CiOpsError::new(
            "refused",
            "invalid publisher/PR parameters",
        ));
    }

    let _lock = flock_dir_exclusive_nonblocking(p.state_dir)?;
    let repo_meta = client.get_repo()?;
    let canonical_repo = match (
        repo_meta.get("id").and_then(Value::as_i64),
        repo_meta.get("full_name").and_then(Value::as_str),
    ) {
        (Some(id), Some(name))
            if id == p.repository_id && name.eq_ignore_ascii_case(p.repository) =>
        {
            name.to_owned()
        }
        _ => {
            return Err(CiOpsError::new("refused", "repository metadata mismatch"));
        }
    };
    verify_statement_dir(
        p.tag,
        p.commit,
        &canonical_repo,
        p.assets_dir,
        p.pin_path,
        p.statement_dir,
        p.repo_dir,
    )?;
    let build_inv = inventory_assets(p.assets_dir, false)?;
    let stmt_path = p.statement_dir.join(STATEMENT_ASSET);
    let stmt_sha = sha256_file(&stmt_path)?;
    let stmt_size = fs::metadata(&stmt_path)?.len();
    let mut expected_inventory = build_inv.clone();
    expected_inventory.push(json!({
        "name": STATEMENT_ASSET,
        "digest": format!("sha256:{stmt_sha}"),
        "size": stmt_size,
    }));
    expected_inventory.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    let mut asset_paths = BTreeMap::new();
    for row in &build_inv {
        let name = row["name"].as_str().unwrap().to_owned();
        asset_paths.insert(name.clone(), p.assets_dir.join(name));
    }
    asset_paths.insert(STATEMENT_ASSET.to_owned(), stmt_path);

    let notes_raw = read_regular(p.notes_path, MAX_JSON_BYTES as u64, false)?;
    let notes_text = std::str::from_utf8(&notes_raw)
        .map_err(|_| CiOpsError::new("refused", "release notes not UTF-8"))?;
    let intent_body = build_release_body(notes_text, p.pull, &stmt_sha, &expected_inventory)?;
    let allowed_signers_text = fs::read_to_string(p.allowed_signers_path)?;

    // Step 1: Signed annotated tag.
    let tag_marker_data = encode_ascii(&json!({
        "tag": p.tag,
        "commit": p.commit,
        "repository": canonical_repo,
    }))?;
    let tag_marker_name = format!("tag-{}", &sha256_hex(&tag_marker_data)[..24]);
    let mut ref_obj = read_exact_tag_ref(client, p.tag)?;
    if ref_obj.is_none() {
        if !reserve_marker(p.state_dir, &tag_marker_name, &tag_marker_data)? {
            return Err(CiOpsError::new(
                "refused",
                "tag creation reservation already exists; reconcile remote refs before retrying",
            ));
        }
        let ts = p.tag_timestamp.unwrap_or_else(now_unix_secs);
        let msg = format!("Release {}", p.tag);
        let payload = build_tag_payload(p.tag, p.commit, p.tagger_name, p.tagger_email, ts, &msg)?;
        let sig = sign_tag_payload(&payload, p.tag_key_path)?;
        let created_tag = client.post_json(
            "git/tags",
            &json!({
                "tag": p.tag,
                "message": format!("{msg}\n{sig}"),
                "object": p.commit,
                "type": "commit",
                "tagger": {
                    "name": p.tagger_name,
                    "email": p.tagger_email,
                    "date": format_utc_iso(ts)?,
                },
            }),
        )?;
        let tag_sha = verify_tag_object(
            &created_tag,
            p.tag,
            p.commit,
            &allowed_signers_text,
            p.tag_principal,
        )?;
        let _ = client.post_json(
            "git/refs",
            &json!({ "ref": format!("refs/tags/{}", p.tag), "sha": tag_sha }),
        )?;
        if p.interrupt_after == Some("tag") {
            return Err(CiOpsError::new(
                "refused",
                "injected interruption after tag",
            ));
        }
        ref_obj = read_exact_tag_ref(client, p.tag)?;
    }
    let ref_val = ref_obj.ok_or_else(|| CiOpsError::new("refused", "tag ref missing"))?;
    let mut tag_sha = verify_remote_signed_tag(
        client,
        &ref_val,
        p.tag,
        p.commit,
        &allowed_signers_text,
        p.tag_principal,
    )?;

    // Step 2: Draft release creation or lookup.
    let all_releases = client.get_paginated("releases")?;
    let matching: Vec<Value> = all_releases
        .into_iter()
        .filter(|rel| rel.get("tag_name").and_then(Value::as_str) == Some(p.tag))
        .collect();
    if matching.len() > 1 {
        return Err(CiOpsError::new("refused", "multiple releases for tag"));
    }
    let release = if let Some(existing) = matching.into_iter().next() {
        existing
    } else {
        let draft_marker_data = encode_ascii(&json!({
            "tag": p.tag,
            "commit": p.commit,
            "intent_sha256": sha256_hex(intent_body.as_bytes()),
        }))?;
        let draft_marker_name = format!("draft-{}", &sha256_hex(&draft_marker_data)[..24]);
        if !reserve_marker(p.state_dir, &draft_marker_name, &draft_marker_data)? {
            return Err(CiOpsError::new(
                "refused",
                "draft release reservation already exists; reconcile remote releases before retrying",
            ));
        }
        let created = client.post_json(
            "releases",
            &json!({
                "tag_name": p.tag,
                "name": p.tag,
                "target_commitish": p.commit,
                "draft": true,
                "prerelease": false,
                "body": intent_body,
            }),
        )?;
        if p.interrupt_after == Some("draft") {
            return Err(CiOpsError::new(
                "refused",
                "injected interruption after draft",
            ));
        }
        created
    };
    let release_id = release
        .get("id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| CiOpsError::new("refused", "invalid release id"))?;

    // Step 3: Already-published idempotency check.
    if release.get("draft").and_then(Value::as_bool) == Some(false) {
        check_release_identity(
            &release,
            p.tag,
            p.commit,
            release_id,
            false,
            p.expected_publisher_id,
            p.expected_publisher_login,
            &intent_body,
        )?;
        let observed = client.get_paginated(&format!("releases/{release_id}/assets"))?;
        check_matching_assets(&observed, &expected_inventory, true, true)?;
        return Ok(json!({
            "status": "already_published",
            "tag": p.tag,
            "tag_sha": tag_sha,
            "commit": p.commit,
            "release_id": release_id,
            "html_url": release.get("html_url"),
            "statement_sha256": stmt_sha,
        }));
    }

    // Step 4: Draft verification & partial-recovery asset uploads.
    check_release_identity(
        &release,
        p.tag,
        p.commit,
        release_id,
        true,
        p.expected_publisher_id,
        p.expected_publisher_login,
        &intent_body,
    )?;
    let observed = client.get_paginated(&format!("releases/{release_id}/assets"))?;
    check_matching_assets(&observed, &expected_inventory, false, false)?;
    let existing_names: BTreeSet<&str> = observed
        .iter()
        .filter_map(|i| i.get("name").and_then(Value::as_str))
        .collect();
    let mut uploaded_count = 0usize;
    for row in &expected_inventory {
        let name = row["name"].as_str().unwrap();
        if existing_names.contains(name) {
            continue;
        }
        client.upload_asset(release_id, name, &asset_paths[name])?;
        uploaded_count += 1;
        if p.interrupt_after == Some(format!("upload:{uploaded_count}").as_str()) {
            return Err(CiOpsError::new(
                "refused",
                format!("injected interruption after upload {uploaded_count}"),
            ));
        }
    }

    let observed_after = client.get_paginated(&format!("releases/{release_id}/assets"))?;
    check_matching_assets(&observed_after, &expected_inventory, true, false)?;
    let ref_check = read_exact_tag_ref(client, p.tag)?
        .ok_or_else(|| CiOpsError::new("refused", "tag ref missing before publish"))?;
    verify_remote_signed_tag(
        client,
        &ref_check,
        p.tag,
        p.commit,
        &allowed_signers_text,
        p.tag_principal,
    )?;
    let draft_check = client.get_json(&format!("releases/{release_id}"))?;
    check_release_identity(
        &draft_check,
        p.tag,
        p.commit,
        release_id,
        true,
        p.expected_publisher_id,
        p.expected_publisher_login,
        &intent_body,
    )?;

    // Step 5: Publish transition & readback.
    let pub_marker_data = encode_ascii(&json!({
        "tag": p.tag,
        "commit": p.commit,
        "release_id": release_id,
        "statement_sha256": stmt_sha,
    }))?;
    let pub_marker_name = format!("publish-{}", &sha256_hex(&pub_marker_data)[..24]);
    if !reserve_marker(p.state_dir, &pub_marker_name, &pub_marker_data)? {
        return Err(CiOpsError::new(
            "refused",
            "publish reservation already exists; reconcile remote release state before retrying",
        ));
    }
    client.patch_release(
        release_id,
        &json!({ "draft": false, "make_latest": "legacy" }),
    )?;
    if p.interrupt_after == Some("publish") {
        return Err(CiOpsError::new(
            "refused",
            "injected interruption after publish",
        ));
    }

    let published = client.get_json(&format!("releases/{release_id}"))?;
    check_release_identity(
        &published,
        p.tag,
        p.commit,
        release_id,
        false,
        p.expected_publisher_id,
        p.expected_publisher_login,
        &intent_body,
    )?;
    let obs_pub = client.get_paginated(&format!("releases/{release_id}/assets"))?;
    check_matching_assets(&obs_pub, &expected_inventory, true, false)?;
    let final_ref = read_exact_tag_ref(client, p.tag)?
        .ok_or_else(|| CiOpsError::new("refused", "tag ref missing after publish"))?;
    tag_sha = verify_remote_signed_tag(
        client,
        &final_ref,
        p.tag,
        p.commit,
        &allowed_signers_text,
        p.tag_principal,
    )?;
    Ok(json!({
        "status": "published",
        "tag": p.tag,
        "tag_sha": tag_sha,
        "commit": p.commit,
        "release_id": release_id,
        "html_url": published.get("html_url"),
        "statement_sha256": stmt_sha,
        "assets": Value::Array(expected_inventory),
    }))
}

/// Independently verify published release publicly and optionally cross-check private Tix archive.
pub fn verify_release(
    p: &VerifyReleaseParams<'_>,
    client: &mut dyn ReleaseGithubClient,
) -> CiResult<Value> {
    validate_repo(p.repository, p.repository_id)?;
    validate_tag(p.tag)?;
    validate_oid(p.commit)?;
    let repo_meta = client.get_repo()?;
    let canonical_repo = match (
        repo_meta.get("id").and_then(Value::as_i64),
        repo_meta.get("full_name").and_then(Value::as_str),
    ) {
        (Some(id), Some(name))
            if id == p.repository_id && name.eq_ignore_ascii_case(p.repository) =>
        {
            name.to_owned()
        }
        _ => {
            return Err(CiOpsError::new("refused", "repository metadata mismatch"));
        }
    };

    let allowed_signers_text = fs::read_to_string(p.allowed_signers_path)?;
    let ref_obj = read_exact_tag_ref(client, p.tag)?
        .ok_or_else(|| CiOpsError::new("refused", "release tag ref missing"))?;
    let tag_sha = verify_remote_signed_tag(
        client,
        &ref_obj,
        p.tag,
        p.commit,
        &allowed_signers_text,
        p.tag_principal,
    )?;

    let all_releases = client.get_paginated("releases")?;
    let matching: Vec<Value> = all_releases
        .into_iter()
        .filter(|rel| rel.get("tag_name").and_then(Value::as_str) == Some(p.tag))
        .collect();
    if matching.len() != 1 {
        return Err(CiOpsError::new(
            "refused",
            "expected exactly one release for tag",
        ));
    }
    let release = &matching[0];
    if release.get("draft").and_then(Value::as_bool) != Some(false)
        || release.get("prerelease").and_then(Value::as_bool) != Some(false)
        || release.get("target_commitish").and_then(Value::as_str) != Some(p.commit)
        || release.get("name").and_then(Value::as_str) != Some(p.tag)
        || release
            .get("author")
            .and_then(|a| a.get("id"))
            .and_then(Value::as_i64)
            != Some(p.expected_publisher_id)
        || release
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            != Some(p.expected_publisher_login)
    {
        return Err(CiOpsError::new(
            "refused",
            "published release metadata mismatch",
        ));
    }
    let release_id = release["id"]
        .as_i64()
        .ok_or_else(|| CiOpsError::new("refused", "release missing id"))?;
    let assets = client.get_paginated(&format!("releases/{release_id}/assets"))?;
    let mut by_name = BTreeMap::new();
    for item in &assets {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "asset missing name"))?;
        if by_name.insert(name, item).is_some() {
            return Err(CiOpsError::new("refused", "duplicate asset name"));
        }
    }
    let allowed: BTreeSet<&str> = ALL_PUBLISHED_ASSETS.into_iter().collect();
    let non_apple: BTreeSet<&str> = by_name
        .keys()
        .copied()
        .filter(|n| *n != APPLE_ARCHIVE)
        .collect();
    if non_apple != allowed {
        return Err(CiOpsError::new(
            "refused",
            "unexpected or missing release assets",
        ));
    }
    if let Some(apple) = by_name.get(APPLE_ARCHIVE)
        && (apple
            .get("uploader")
            .and_then(|u| u.get("id"))
            .and_then(Value::as_i64)
            != Some(APPLE_PUBLISHER_ID)
            || apple.get("state").and_then(Value::as_str) != Some("uploaded")
            || apple
                .get("size")
                .and_then(Value::as_u64)
                .is_none_or(|s| s == 0)
            || !apple
                .get("digest")
                .and_then(Value::as_str)
                .is_some_and(is_sha256_digest))
    {
        return Err(CiOpsError::new("refused", "invalid Apple archive asset"));
    }

    let tmp = tempfile::tempdir()?;
    let dl_assets = tmp.path().join("assets");
    let dl_stmt = tmp.path().join("statement");
    fs::create_dir(&dl_assets)?;
    fs::create_dir(&dl_stmt)?;
    let mut downloaded_digests = serde_json::Map::new();
    for name in ALL_PUBLISHED_ASSETS {
        let item = by_name[name];
        if item.get("state").and_then(Value::as_str) != Some("uploaded") {
            return Err(CiOpsError::new(
                "refused",
                format!("asset {name} not uploaded"),
            ));
        }
        let asset_id = item["id"]
            .as_i64()
            .ok_or_else(|| CiOpsError::new("refused", "asset missing id"))?;
        let dest = if name == STATEMENT_ASSET {
            dl_stmt.join(name)
        } else {
            dl_assets.join(name)
        };
        client.download_asset(asset_id, &dest)?;
        let actual_size = fs::metadata(&dest)?.len();
        let actual_digest = format!("sha256:{}", sha256_file(&dest)?);
        if item.get("size").and_then(Value::as_u64) != Some(actual_size)
            || item.get("digest").and_then(Value::as_str) != Some(actual_digest.as_str())
        {
            return Err(CiOpsError::new(
                "refused",
                format!("downloaded {name} mismatch"),
            ));
        }
        downloaded_digests.insert(name.to_owned(), Value::String(actual_digest));
    }

    verify_statement_dir(
        p.tag,
        p.commit,
        &canonical_repo,
        &dl_assets,
        p.pin_path,
        &dl_stmt,
        p.repo_dir,
    )?;
    let stmt_bytes = fs::read(dl_stmt.join(STATEMENT_ASSET))?;
    let stmt_env = parse_unique_json(
        std::str::from_utf8(&stmt_bytes)
            .map_err(|_| CiOpsError::new("refused", "statement.json not UTF-8"))?,
    )?;
    let stmt_obj = &stmt_env["statement"];
    if stmt_obj["repository"].as_str() != Some(canonical_repo.as_str())
        || stmt_obj["tag"].as_str() != Some(p.tag)
        || stmt_obj["commit"].as_str() != Some(p.commit)
    {
        return Err(CiOpsError::new("refused", "statement coordinates mismatch"));
    }
    for name in BUILD_ASSETS {
        let stmt_digest = format!("sha256:{}", stmt_obj["sha256"][name].as_str().unwrap_or(""));
        if downloaded_digests.get(name).and_then(Value::as_str) != Some(stmt_digest.as_str()) {
            return Err(CiOpsError::new(
                "refused",
                "statement asset digest mismatch",
            ));
        }
    }

    let mut cross_checked = false;
    if let Some(archive_dir) = p.tix_archive_dir {
        ensure_private_dir(archive_dir)?;
        let original_raw = read_regular(&archive_dir.join("original"), MAX_ASSET_BYTES, true)?;
        let audit_raw = read_regular(&archive_dir.join(format!("{}.audit", p.tag)), 4096, true)?;
        let original_sha = sha256_hex(&original_raw);
        let stmt_sha = sha256_hex(&stmt_bytes);
        let audit = parse_unique_json(
            std::str::from_utf8(&audit_raw)
                .map_err(|_| CiOpsError::new("refused", "audit not UTF-8"))?,
        )?;
        if audit["authorization"]["original_sha256"].as_str() != Some(original_sha.as_str())
            || audit["public_sha256"].as_str() != Some(stmt_sha.as_str())
            || audit["authorization"]["statement"] != *stmt_obj
        {
            return Err(CiOpsError::new("refused", "audit cross-check mismatch"));
        }
        let original = parse_unique_json(
            std::str::from_utf8(&original_raw)
                .map_err(|_| CiOpsError::new("refused", "original not UTF-8"))?,
        )?;
        if original["repository"].as_str() != Some(canonical_repo.as_str())
            || original["tag"].as_str() != Some(p.tag)
            || original["commit"].as_str() != Some(p.commit)
        {
            return Err(CiOpsError::new("refused", "original coordinates mismatch"));
        }
        for name in BUILD_ASSETS {
            let orig_digest = format!("sha256:{}", original["assets"][name].as_str().unwrap_or(""));
            if downloaded_digests.get(name).and_then(Value::as_str) != Some(orig_digest.as_str()) {
                return Err(CiOpsError::new("refused", "original asset digest mismatch"));
            }
        }
        cross_checked = true;
    }

    Ok(json!({
        "status": "verified",
        "repository": canonical_repo,
        "tag": p.tag,
        "tag_sha": tag_sha,
        "commit": p.commit,
        "digests": Value::Object(downloaded_digests),
        "cross_checked_private_archive": cross_checked,
    }))
}

/// Real offline self-check for release `select` and `publish` modes.
pub fn publish_self_check(repo_root: &Path, mode: &str) -> CiResult<Value> {
    if mode == "select" {
        let fixtures = repo_root.join(".github/scripts/fixtures");
        let bundle = fixtures.join("phase-v1.36.0.bundle");
        let evidence_path = fixtures.join("phase-v1.36.0.json");
        let head_path = fixtures.join("phase-v1.36.0-head.txt");
        if !bundle.is_file() || !evidence_path.is_file() || !head_path.is_file() {
            return Err(CiOpsError::new("refused", "missing phase-v1.36.0 fixtures"));
        }
        let evidence = parse_unique_json(&fs::read_to_string(&evidence_path)?)?;
        let prev_tag = evidence["previous"]["tag"].as_str().unwrap_or("");
        let prev_commit = evidence["previous"]["commit"].as_str().unwrap_or("");
        let head_text = fs::read_to_string(&head_path)?;
        let expected_tree = evidence["pull"]["head"]["tree"].as_str().unwrap_or("");
        if !head_text.contains(expected_tree) {
            return Err(CiOpsError::new("refused", "head fixture tree mismatch"));
        }
        let tmp = tempfile::tempdir()?;
        let clone_dir = tmp.path().join("repo");
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".into(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        );
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
        env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
        let clone = run_with_deadline(
            "git",
            &[
                "clone".into(),
                "--quiet".into(),
                bundle.to_string_lossy().into_owned(),
                clone_dir.to_string_lossy().into_owned(),
            ],
            &ProcessOptions {
                env: Some(&env),
                clear_env: true,
                timeout: Duration::from_secs(60),
                ..Default::default()
            },
            None,
        )?;
        if clone.status != 0 {
            return Err(CiOpsError::new("refused", "fixture bundle clone failed"));
        }
        let rev = run_with_deadline(
            "git",
            &[
                "-C".into(),
                clone_dir.to_string_lossy().into_owned(),
                "rev-parse".into(),
                format!("refs/tags/{prev_tag}^{{commit}}"),
            ],
            &ProcessOptions {
                env: Some(&env),
                clear_env: true,
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            None,
        )?;
        if rev.status != 0 || String::from_utf8_lossy(&rev.stdout).trim() != prev_commit {
            return Err(CiOpsError::new("refused", "fixture tag commit mismatch"));
        }
        return Ok(json!({
            "ok": true,
            "mode": "select",
            "status": "passed",
            "previous_tag": prev_tag,
            "previous_commit": prev_commit,
        }));
    }

    if mode == "publish" {
        if assert_publication_target("Epiphytic/tixology", PRODUCTION_REPOSITORY_ID, "shadow")
            .is_ok()
        {
            return Err(CiOpsError::new(
                "refused",
                "shadow production guard failed to refuse",
            ));
        }
        if assert_publication_target("evil/tixology", 99, "production").is_ok()
            || assert_publication_target("epiphytic/tixology", 99, "production").is_ok()
            || assert_publication_target(
                "epiphytic/tixology",
                PRODUCTION_REPOSITORY_ID,
                "production",
            )
            .is_err()
        {
            return Err(CiOpsError::new(
                "refused",
                "production positive allowlist guard failed",
            ));
        }
        let commit = "a".repeat(40);
        let tag = "v1.52.0";
        let payload = build_tag_payload(
            tag,
            &commit,
            "Self Check",
            "self@example.invalid",
            1_798_000_000,
            &format!("Release {tag}"),
        )?;
        let tmp = tempfile::tempdir()?;
        let tmp_dir = tmp.path().canonicalize()?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))?;
        let key_path = tmp_dir.join("tag_key");
        let kg = run_with_deadline(
            "ssh-keygen",
            &[
                "-q".into(),
                "-t".into(),
                "ed25519".into(),
                "-N".into(),
                String::new(),
                "-C".into(),
                "self-check".into(),
                "-f".into(),
                key_path.to_string_lossy().into_owned(),
            ],
            &ProcessOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            None,
        )?;
        if kg.status != 0 {
            return Err(CiOpsError::new("refused", "ssh-keygen keygen failed"));
        }
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        let pub_key = fs::read_to_string(tmp_dir.join("tag_key.pub"))?;
        let allowed = format!("self-check {}\n", pub_key.trim());
        let sig = sign_tag_payload(&payload, &key_path)?;
        verify_tag_signature(&payload, &sig, &allowed, tag, &commit, "self-check")?;
        if verify_tag_signature(&payload, &sig, &allowed, tag, &"b".repeat(40), "self-check")
            .is_ok()
        {
            return Err(CiOpsError::new("refused", "tampered tag commit accepted"));
        }
        let inv: Vec<Value> = ALL_PUBLISHED_ASSETS
            .iter()
            .map(
                |n| json!({ "digest": format!("sha256:{}", "0".repeat(64)), "name": n, "size": 1 }),
            )
            .collect();
        let body = build_release_body("# Notes\n", 1, &"1".repeat(64), &inv)?;
        if !body.contains(APPLE_MARKER) || !body.contains(INTENT_MARKER) {
            return Err(CiOpsError::new("refused", "release body markers missing"));
        }
        return Ok(json!({
            "ok": true,
            "mode": "publish",
            "status": "passed",
            "production_guard": true,
            "ssh_tag_roundtrip": true,
        }));
    }

    Err(CiOpsError::new("refused", "unknown self-check mode"))
}

pub fn now_ms() -> i64 {
    now_unix_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_rejects_empty_file() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty.md");
        fs::write(&empty, b"").unwrap();
        let err = read_regular(&empty, 1024, false).expect_err("empty file must be refused");
        assert_eq!(err.code, "refused");

        let nonempty = tmp.path().join("notes.md");
        fs::write(&nonempty, b"hello").unwrap();
        assert_eq!(read_regular(&nonempty, 1024, false).unwrap(), b"hello");
    }
}
