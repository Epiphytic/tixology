//! Deterministic native Rust bundler for `tix-agent-turn.zip`.
//! Replaces `.github/scripts/bundle_codex_release.py` (AAF-04).

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        ProcessOptions, is_sha1_hex, parse_unique_json, python_compact_ascii_json,
        run_with_deadline, sha256_hex,
    },
    release::parse_release_tag,
};

pub const PLUGIN_PREFIX: &str = "integrations/agent-turn/";
pub const STAGER_PATH: &str = ".github/scripts/stage_codex_release.py";
pub const CODEX_VERSIONS: [&str; 4] = ["0.177.1", "0.177.4", "0.178.0", "0.179.0"];

const ZIP_METHOD_STORED: u16 = 0;
const ZIP_VERSION: u16 = 20;
const ZIP_VERSION_MADE_BY_UNIX: u16 = (3 << 8) | ZIP_VERSION;
const ZIP_DOS_TIME: u16 = 0x0000; // 00:00:00
const ZIP_DOS_DATE: u16 = 0x0021; // 1980-01-01
const ZIP_EXTERNAL_ATTR: u32 = 0o600 << 16;

fn approved_path(value: &str) -> bool {
    if value.is_empty() || value.starts_with('/') || value.ends_with('/') {
        return false;
    }
    value.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    })
}

fn validate_strict_semver(value: &str) -> CiResult<()> {
    parse_release_tag(&format!("v{value}"))
        .map(|_| ())
        .ok_or_else(|| CiOpsError::new("refused", "invalid release version"))
}

fn git_bytes(repo_abs: &Path, args: &[&str]) -> CiResult<Vec<u8>> {
    let mut full_args = vec!["-C".to_owned(), repo_abs.to_string_lossy().into_owned()];
    full_args.extend(args.iter().map(|s| (*s).to_owned()));
    let res = run_with_deadline(
        "git",
        &full_args,
        &ProcessOptions {
            timeout: Duration::from_secs(60),
            ..Default::default()
        },
        None,
    )?;
    if res.status != 0 || res.timed_out {
        return Err(CiOpsError::new(
            "refused",
            format!("git {} failed", args.first().copied().unwrap_or("command")),
        ));
    }
    Ok(res.stdout)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Write a deterministic uncompressed (`ZIP_STORED`) archive with fixed
/// `1980-01-01 00:00:00` timestamps matching Python's `ZipInfo(name)`.
pub fn write_deterministic_zip(target: &Path, entries: &[(&str, &[u8])]) -> CiResult<()> {
    if entries.len() > u16::MAX as usize {
        return Err(CiOpsError::new("refused", "too many zip entries"));
    }
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| CiOpsError::new("refused", "zip entry name too long"))?;
        let data_len = u32::try_from(data.len())
            .map_err(|_| CiOpsError::new("refused", "zip entry exceeds 4 GiB"))?;
        let local_offset = u32::try_from(out.len())
            .map_err(|_| CiOpsError::new("refused", "zip archive exceeds 4 GiB"))?;
        let crc = crc32_ieee(data);

        // Local file header (30 bytes + name + data).
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&ZIP_VERSION.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        out.extend_from_slice(&ZIP_DOS_TIME.to_le_bytes());
        out.extend_from_slice(&ZIP_DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header (46 bytes + name).
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&ZIP_VERSION_MADE_BY_UNIX.to_le_bytes()); // version made by (Unix)
        central.extend_from_slice(&ZIP_VERSION.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        central.extend_from_slice(&ZIP_DOS_TIME.to_le_bytes());
        central.extend_from_slice(&ZIP_DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        central.extend_from_slice(&ZIP_EXTERNAL_ATTR.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| CiOpsError::new("refused", "zip archive exceeds 4 GiB"))?;
    let cd_size = u32::try_from(central.len())
        .map_err(|_| CiOpsError::new("refused", "zip central directory exceeds 4 GiB"))?;
    let entry_count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of central directory record (22 bytes).
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(target)?;
    file.write_all(&out)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

/// Build the deterministic `tix-agent-turn.zip` release asset from the exact
/// release Git commit without invoking Python.
pub fn build_plugin_bundle(
    tag: &str,
    commit: &str,
    repo_dir: &Path,
    target_zip: &Path,
) -> CiResult<Value> {
    let Some(version_str) = tag.strip_prefix('v') else {
        return Err(CiOpsError::new("refused", "invalid stable release tag"));
    };
    validate_strict_semver(version_str)?;
    if !is_sha1_hex(commit) {
        return Err(CiOpsError::new("refused", "invalid release commit SHA"));
    }
    if fs::symlink_metadata(target_zip).is_ok() {
        return Err(CiOpsError::new(
            "refused",
            "refusing to overwrite existing plugin archive",
        ));
    }
    let repo_abs = repo_dir.canonicalize()?;
    let head = String::from_utf8(git_bytes(&repo_abs, &["rev-parse", "HEAD"])?)
        .map_err(|_| CiOpsError::new("refused", "HEAD output not UTF-8"))?;
    if head.trim() != commit {
        return Err(CiOpsError::new(
            "refused",
            "checkout differs from release commit",
        ));
    }

    let tree_raw = git_bytes(&repo_abs, &["ls-tree", "-rz", commit, "--", PLUGIN_PREFIX])?;
    let mut contents: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut modes: BTreeMap<String, u32> = BTreeMap::new();

    for entry in tree_raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let entry_str = std::str::from_utf8(entry)
            .map_err(|_| CiOpsError::new("refused", "ls-tree entry not UTF-8"))?;
        let Some((metadata, source)) = entry_str.split_once('\t') else {
            return Err(CiOpsError::new("refused", "malformed ls-tree entry"));
        };
        let mut parts = metadata.split_ascii_whitespace();
        let (Some(mode), Some(kind), Some(blob), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CiOpsError::new("refused", "malformed ls-tree metadata"));
        };
        let Some(rel_path) = source.strip_prefix(PLUGIN_PREFIX) else {
            return Err(CiOpsError::new(
                "refused",
                "unexpected path outside agent-turn prefix",
            ));
        };
        if kind != "blob"
            || !matches!(mode, "100644" | "100755")
            || !is_sha1_hex(blob)
            || !approved_path(rel_path)
        {
            return Err(CiOpsError::new(
                "refused",
                "unsupported path or mode in agent-turn release tree",
            ));
        }
        let mode_octal = u32::from_str_radix(&mode[3..], 8)
            .map_err(|_| CiOpsError::new("refused", "invalid git file mode"))?;
        let bytes = git_bytes(&repo_abs, &["cat-file", "blob", blob])?;
        modes.insert(rel_path.to_owned(), mode_octal);
        contents.insert(rel_path.to_owned(), bytes);
    }

    let plugin_bytes = contents.get("plugin.json").ok_or_else(|| {
        CiOpsError::new(
            "refused",
            "release does not contain the expected agent-turn plugin",
        )
    })?;
    if !contents.contains_key("hooks/hooks.json") {
        return Err(CiOpsError::new(
            "refused",
            "release does not contain the expected agent-turn plugin",
        ));
    }
    let plugin_text = std::str::from_utf8(plugin_bytes)
        .map_err(|_| CiOpsError::new("refused", "plugin.json not UTF-8"))?;
    let plugin_json = parse_unique_json(plugin_text)?;
    if plugin_json.get("name").and_then(Value::as_str) != Some("agent-turn") {
        return Err(CiOpsError::new(
            "refused",
            "release does not contain the expected agent-turn plugin",
        ));
    }
    let plugin_version = plugin_json
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "plugin.json missing version"))?;
    validate_strict_semver(plugin_version)?;

    let mut files_map = Map::new();
    for (name, data) in &contents {
        files_map.insert(
            name.clone(),
            json!({
                "sha256": sha256_hex(data),
                "mode": modes[name],
            }),
        );
    }
    let manifest = json!({
        "format": 1,
        "tag": tag,
        "commit": commit,
        "plugin_version": plugin_version,
        "codex_versions": CODEX_VERSIONS,
        "files": Value::Object(files_map),
    });
    let mut manifest_bytes = python_compact_ascii_json(&manifest)?.into_bytes();
    manifest_bytes.push(b'\n');

    let stager_spec = format!("{commit}:{STAGER_PATH}");
    let stager_bytes = git_bytes(&repo_abs, &["show", &stager_spec])?;

    let mut zip_names: Vec<String> = Vec::with_capacity(contents.len() + 2);
    zip_names.push("manifest.json".to_owned());
    zip_names.push("stage.py".to_owned());
    for path in contents.keys() {
        zip_names.push(format!("plugin/{path}"));
    }
    let mut entries: Vec<(&str, &[u8])> = Vec::with_capacity(zip_names.len());
    entries.push((&zip_names[0], &manifest_bytes));
    entries.push((&zip_names[1], &stager_bytes));
    for (idx, data) in contents.values().enumerate() {
        entries.push((&zip_names[idx + 2], data));
    }

    write_deterministic_zip(target_zip, &entries)?;
    let bytes = fs::read(target_zip)?;
    let digest = sha256_hex(&bytes);
    Ok(json!({
        "name": "tix-agent-turn.zip",
        "size": bytes.len() as u64,
        "sha256": format!("sha256:{digest}"),
    }))
}
