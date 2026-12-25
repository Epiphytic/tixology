//! Native Rust offline release approval statement export and verification.
//! Replaces `.devcontainer/tix-ci/release/statement.py` (AAF-04).

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        current_uid, flock_dir_exclusive, fsync_dir, is_safe_repo_name, is_sha1_hex,
        parse_unique_json, python_compact_ascii_json, sha256_hex,
    },
    release_publish::{BUILD_ASSETS, MAX_ASSET_BYTES, STATEMENT_ASSET},
};

pub const STATEMENT_TYPE: &str = "tix-release-approval-v1";
pub const PRIVATE_EXPORT_TYPE: &str = "tix-private-export-v1";
pub const PRIVATE_EXPORT_ROLE: &str = "organization-release";
pub const MAX_STATEMENT_BYTES: u64 = 4096;

fn withheld() -> CiOpsError {
    CiOpsError::new("refused", "Release statement withheld.")
}

fn validate_strict_statement_tag(tag: &str) -> CiResult<()> {
    let Some(rest) = tag.strip_prefix('v') else {
        return Err(withheld());
    };
    let mut parts = rest.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(withheld());
    };
    for part in [maj, min, pat] {
        let bytes = part.as_bytes();
        let valid = match bytes {
            [b'0'] => true,
            [b'1'..=b'9', rest @ ..] => rest.len() <= 8 && rest.iter().all(|b| b.is_ascii_digit()),
            _ => false,
        };
        if !valid {
            return Err(withheld());
        }
    }
    Ok(())
}

fn encode_ascii(value: &Value) -> CiResult<Vec<u8>> {
    python_compact_ascii_json(value)
        .map(String::into_bytes)
        .map_err(|_| withheld())
}

fn restricted_metadata(meta: &fs::Metadata) -> CiResult<()> {
    if meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(withheld());
    }
    Ok(())
}

pub fn trusted_parents(path: &Path) -> CiResult<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(|_| withheld())?.join(path)
    };
    let uid = current_uid();
    for (index, parent) in abs.ancestors().skip(1).enumerate() {
        let meta = fs::symlink_metadata(parent).map_err(|_| withheld())?;
        if !meta.file_type().is_dir() || (meta.uid() != 0 && meta.uid() != uid) {
            return Err(withheld());
        }
        if meta.mode() & 0o022 != 0
            && !(index > 0 && meta.uid() == 0 && (meta.mode() & 0o1000 != 0))
        {
            return Err(withheld());
        }
    }
    Ok(())
}

fn read_regular(path: &Path, limit: u64, private: bool) -> CiResult<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| withheld())?;
    let info = file.metadata().map_err(|_| withheld())?;
    if !info.file_type().is_file() || info.nlink() != 1 || info.len() == 0 || info.len() > limit {
        return Err(withheld());
    }
    if private {
        restricted_metadata(&info)?;
    }
    let mut data = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| withheld())?;
    if data.len() as u64 != info.len() {
        return Err(withheld());
    }
    let after = file.metadata().map_err(|_| withheld())?;
    if (after.len(), after.ctime(), after.ctime_nsec())
        != (info.len(), info.ctime(), info.ctime_nsec())
    {
        return Err(withheld());
    }
    Ok(data)
}

fn sha256_regular_streaming(path: &Path, limit: u64, private: bool) -> CiResult<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| withheld())?;
    let info = file.metadata().map_err(|_| withheld())?;
    if !info.file_type().is_file() || info.nlink() != 1 || info.len() == 0 || info.len() > limit {
        return Err(withheld());
    }
    if private {
        restricted_metadata(&info)?;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| withheld())?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(withheld());
        }
        hasher.update(&buf[..n]);
    }
    if total != info.len() {
        return Err(withheld());
    }
    let after = file.metadata().map_err(|_| withheld())?;
    if (after.len(), after.ctime(), after.ctime_nsec())
        != (info.len(), info.ctime(), info.ctime_nsec())
    {
        return Err(withheld());
    }
    Ok(hex::encode(hasher.finalize()))
}

fn trust_key(path: &Path) -> CiResult<[u8; 32]> {
    trusted_parents(path)?;
    let info = fs::symlink_metadata(path).map_err(|_| withheld())?;
    if (info.uid() != 0 && info.uid() != current_uid()) || info.mode() & 0o022 != 0 {
        return Err(withheld());
    }
    let raw = read_regular(path, 32, false)?;
    raw.try_into().map_err(|_| withheld())
}

fn write_new_synced(path: &Path, data: &[u8]) -> CiResult<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| withheld())?;
    file.write_all(data).map_err(|_| withheld())?;
    file.flush().map_err(|_| withheld())?;
    file.sync_all().map_err(|_| withheld())?;
    Ok(())
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn resolve_path_for_overlap(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    if let Ok(canon) = abs.canonicalize() {
        return canon;
    }
    // Walk up to the nearest existing ancestor, canonicalize it, and re-append
    // the non-existing tail components (normalizing `.` and `..`).
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        cur = parent;
        if let Ok(canon) = cur.canonicalize() {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                if seg == "." {
                    continue;
                } else if seg == ".." {
                    out.pop();
                } else {
                    out.push(seg);
                }
            }
            return out;
        }
    }
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let ca = resolve_path_for_overlap(a);
    let cb = resolve_path_for_overlap(b);
    ca.starts_with(&cb) || cb.starts_with(&ca)
}

/// Build the canonical `tix-release-approval-v1` statement object from exact assets.
pub fn build_expected_statement(
    tag: &str,
    commit: &str,
    assets_dir: &Path,
    repository: &str,
) -> CiResult<Value> {
    validate_strict_statement_tag(tag)?;
    if !is_sha1_hex(commit) || !is_safe_repo_name(repository) {
        return Err(withheld());
    }
    let dir_meta = fs::symlink_metadata(assets_dir).map_err(|_| withheld())?;
    if !dir_meta.file_type().is_dir() {
        return Err(withheld());
    }
    let expected_names: BTreeSet<&str> = BUILD_ASSETS.into_iter().collect();
    let mut actual_names = BTreeSet::new();
    for entry in fs::read_dir(assets_dir).map_err(|_| withheld())? {
        let entry = entry.map_err(|_| withheld())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        actual_names.insert(name);
    }
    if actual_names.len() != expected_names.len()
        || !expected_names.iter().all(|n| actual_names.contains(*n))
    {
        return Err(withheld());
    }
    let mut digests = Map::new();
    for name in BUILD_ASSETS {
        let digest = sha256_regular_streaming(&assets_dir.join(name), MAX_ASSET_BYTES, false)?;
        digests.insert(name.to_owned(), Value::String(digest));
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "repository": repository,
        "tag": tag,
        "commit": commit,
        "sha256": Value::Object(digests),
    }))
}

/// Verify canonical byte equality and Ed25519 signature of a public `statement.json` envelope.
pub fn verify_statement_envelope(data: &[u8], expected: &Value, pin: &[u8; 32]) -> CiResult<()> {
    let text = std::str::from_utf8(data).map_err(|_| withheld())?;
    let parsed = parse_unique_json(text).map_err(|_| withheld())?;
    let sig_hex = parsed
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(withheld)?;
    if !is_lower_hex(sig_hex, 128) {
        return Err(withheld());
    }
    let rebuilt = encode_ascii(&json!({
        "statement": expected,
        "signature": sig_hex,
    }))?;
    if data != rebuilt.as_slice() {
        return Err(withheld());
    }
    let sig_bytes: [u8; 64] = hex::decode(sig_hex)
        .map_err(|_| withheld())?
        .try_into()
        .map_err(|_| withheld())?;
    let sig = Signature::from_bytes(&sig_bytes);
    let vk = VerifyingKey::from_bytes(pin).map_err(|_| withheld())?;
    let msg = encode_ascii(expected)?;
    vk.verify_strict(&msg, &sig).map_err(|_| withheld())?;
    Ok(())
}

/// Verify an exported directory contains only a valid canonical `statement.json`.
pub fn inspect_statement_dir(
    out_dir: &Path,
    tag: &str,
    commit: &str,
    repository: &str,
    assets_dir: &Path,
    pin_path: &Path,
) -> CiResult<Vec<u8>> {
    let expected = build_expected_statement(tag, commit, assets_dir, repository)?;
    let pin = trust_key(pin_path)?;
    inspect_with_expected(out_dir, &expected, &pin)
}

fn inspect_with_expected(out_dir: &Path, expected: &Value, pin: &[u8; 32]) -> CiResult<Vec<u8>> {
    let dir_meta = fs::symlink_metadata(out_dir).map_err(|_| withheld())?;
    if !dir_meta.file_type().is_dir() {
        return Err(withheld());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(out_dir).map_err(|_| withheld())? {
        let entry = entry.map_err(|_| withheld())?;
        entries.push(entry.file_name().to_string_lossy().into_owned());
    }
    if entries != [STATEMENT_ASSET] {
        return Err(withheld());
    }
    let data = read_regular(&out_dir.join(STATEMENT_ASSET), MAX_STATEMENT_BYTES, false)?;
    verify_statement_envelope(&data, expected, pin)?;
    Ok(data)
}

fn record_audit(archive_dir: &Path, tag: &str, data: &[u8]) -> CiResult<()> {
    let path = archive_dir.join(format!("{tag}.audit"));
    let _lock = flock_dir_exclusive(archive_dir).map_err(|_| withheld())?;
    if fs::symlink_metadata(&path).is_err() {
        let tmp = tempfile::tempdir_in(archive_dir).map_err(|_| withheld())?;
        let staged = tmp.path().join("audit");
        write_new_synced(&staged, data)?;
        fs::rename(&staged, &path).map_err(|_| withheld())?;
    }
    let existing = read_regular(&path, MAX_STATEMENT_BYTES, true)?;
    if existing != data {
        return Err(withheld());
    }
    fsync_dir(archive_dir).map_err(|_| withheld())?;
    Ok(())
}

/// Export canonical `statement.json` natively in Rust and verify as consumer.
#[allow(clippy::too_many_arguments)]
pub fn export_statement(
    tag: &str,
    commit: &str,
    repository: &str,
    assets_dir: &Path,
    pin_path: &Path,
    out_dir: &Path,
    archive_dir: &Path,
    issuer_path: &Path,
    key_path: &Path,
) -> CiResult<Value> {
    let expected = build_expected_statement(tag, commit, assets_dir, repository)?;
    let pin = trust_key(pin_path)?;
    if let Ok(meta) = fs::symlink_metadata(out_dir)
        && meta.file_type().is_symlink()
    {
        return Err(withheld());
    }
    if paths_overlap(out_dir, archive_dir) || paths_overlap(out_dir, assets_dir) {
        return Err(withheld());
    }
    let archive_meta = fs::symlink_metadata(archive_dir).map_err(|_| withheld())?;
    if !archive_meta.file_type().is_dir() {
        return Err(withheld());
    }
    restricted_metadata(&archive_meta)?;
    trusted_parents(archive_dir)?;
    trusted_parents(key_path)?;
    trusted_parents(out_dir)?;

    let issuer = trust_key(issuer_path)?;
    if pin == issuer {
        return Err(withheld());
    }
    let approval_raw = read_regular(&archive_dir.join("approval.sig"), 64, true)?;
    let approval_bytes: [u8; 64] = approval_raw.try_into().map_err(|_| withheld())?;
    let approval_sig = Signature::from_bytes(&approval_bytes);
    let original_sha =
        sha256_regular_streaming(&archive_dir.join("original"), MAX_ASSET_BYTES, true)?;
    let attested = json!({
        "type": PRIVATE_EXPORT_TYPE,
        "role": PRIVATE_EXPORT_ROLE,
        "original_sha256": original_sha,
        "release_key_sha256": sha256_hex(&pin),
        "statement": expected,
    });
    let attested_bytes = encode_ascii(&attested)?;
    let issuer_vk = VerifyingKey::from_bytes(&issuer).map_err(|_| withheld())?;
    issuer_vk
        .verify_strict(&attested_bytes, &approval_sig)
        .map_err(|_| withheld())?;

    let key_raw = Zeroizing::new(read_regular(key_path, 32, true)?);
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    if key_raw.len() != 32 {
        return Err(withheld());
    }
    key_bytes.copy_from_slice(&key_raw);
    let signing_key = SigningKey::from_bytes(&key_bytes);
    if signing_key.verifying_key().to_bytes() != pin {
        return Err(withheld());
    }

    let expected_bytes = encode_ascii(&expected)?;
    let sig = signing_key.sign(&expected_bytes);
    let env_bytes = encode_ascii(&json!({
        "statement": expected,
        "signature": hex::encode(sig.to_bytes()),
    }))?;
    verify_statement_envelope(&env_bytes, &expected, &pin)?;

    let audit_bytes = encode_ascii(&json!({
        "authorization": attested,
        "approval_sha256": sha256_hex(&approval_bytes),
        "issuer_sha256": sha256_hex(&issuer),
        "public_sha256": sha256_hex(&env_bytes),
    }))?;
    record_audit(archive_dir, tag, &audit_bytes)?;

    let out_parent = out_dir.parent().ok_or_else(withheld)?;
    let out_parent_dir = if out_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        out_parent
    };
    let should_stage = match fs::symlink_metadata(out_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Ok(meta) if meta.file_type().is_dir() => fs::read_dir(out_dir)
            .map_err(|_| withheld())?
            .next()
            .is_none(),
        _ => return Err(withheld()),
    };
    if should_stage {
        let tmp = tempfile::tempdir_in(out_parent_dir).map_err(|_| withheld())?;
        let stage = tmp.path().join("public");
        fs::create_dir(&stage).map_err(|_| withheld())?;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).map_err(|_| withheld())?;
        write_new_synced(&stage.join(STATEMENT_ASSET), &env_bytes)?;
        let staged_data = inspect_with_expected(&stage, &expected, &pin)?;
        if staged_data != env_bytes {
            return Err(withheld());
        }
        fsync_dir(&stage).map_err(|_| withheld())?;
        fs::rename(&stage, out_dir).map_err(|_| withheld())?;
    }
    let final_data = inspect_with_expected(out_dir, &expected, &pin)?;
    if final_data != env_bytes {
        return Err(withheld());
    }
    fsync_dir(out_parent_dir).map_err(|_| withheld())?;
    let statement_path = out_dir.join(STATEMENT_ASSET);
    Ok(json!({
        "statement_path": statement_path.to_string_lossy(),
        "statement_sha256": sha256_hex(&final_data),
        "size": final_data.len() as u64,
    }))
}
