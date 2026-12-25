//! Release version selection, Angular commit severity parsing, `RELEASE_INPUTS`
//! dep-info verification, phase helpers, Apple release checks, and offline
//! prepare/publish self-checks. Mirrors `.github/scripts/{release,phase,apple_release,tix_release_prepare,tix_release_publish}.py`.

use std::{collections::BTreeSet, fs, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{ProcessOptions, is_sha256_hex, run_with_deadline},
    schemas::{load_prepare_profile, load_publish_profile},
};

pub const SEED_VERSION: (u64, u64, u64) = (0, 1, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parse a strict `vMAJOR.MINOR.PATCH` release tag without leading zeros.
pub fn parse_release_tag(tag: &str) -> Option<SemVer> {
    let rest = tag.strip_prefix('v')?;
    let mut parts = rest.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let parse_num = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if s.len() > 1 && s.starts_with('0') {
            return None;
        }
        s.parse().ok()
    };
    Some(SemVer {
        major: parse_num(maj)?,
        minor: parse_num(min)?,
        patch: parse_num(pat)?,
    })
}

/// Match Python `ANGULAR_HEADER = re.compile(r"([a-z]+)(?:\([^()\n]+\))?(!)?: .+")`
/// and `BREAKING_FOOTER = re.compile(r"(?m)^BREAKING[ -]CHANGE: \S")`.
pub fn severity(message: &str) -> u8 {
    let first_line = message.split('\n').next().unwrap_or("");
    let parsed_header = parse_angular_header(first_line);
    let has_breaking_footer = message.lines().any(|line| {
        if let Some(rest) = line
            .strip_prefix("BREAKING CHANGE: ")
            .or_else(|| line.strip_prefix("BREAKING-CHANGE: "))
        {
            rest.chars().next().is_some_and(|c| !c.is_whitespace())
        } else {
            false
        }
    });
    if has_breaking_footer || parsed_header.is_some_and(|(_, bang)| bang) {
        2
    } else if parsed_header.is_some_and(|(kind, _)| kind == "feat") {
        1
    } else {
        0
    }
}

fn parse_angular_header(line: &str) -> Option<(&str, bool)> {
    let mut idx = 0usize;
    let bytes = line.as_bytes();
    while idx < bytes.len() && bytes[idx].is_ascii_lowercase() {
        idx += 1;
    }
    if idx == 0 {
        return None;
    }
    let kind = &line[..idx];
    let mut pos = idx;
    if pos < bytes.len() && bytes[pos] == b'(' {
        let close = line[pos + 1..].find(')')?;
        if close == 0 || line[pos + 1..pos + 1 + close].contains('(') {
            return None;
        }
        pos += close + 2;
    }
    let bang = if pos < bytes.len() && bytes[pos] == b'!' {
        pos += 1;
        true
    } else {
        false
    };
    let rest = line.get(pos..)?.strip_prefix(": ")?;
    if rest.is_empty() {
        return None;
    }
    Some((kind, bang))
}

/// Compute the next semantic version from `version` and commit `messages`.
pub fn bump(version: SemVer, messages: &[String]) -> SemVer {
    let change = messages.iter().map(|m| severity(m)).max().unwrap_or(0);
    match change {
        2 => SemVer {
            major: version.major + 1,
            minor: 0,
            patch: 0,
        },
        1 => SemVer {
            major: version.major,
            minor: version.minor + 1,
            patch: 0,
        },
        _ => SemVer {
            major: version.major,
            minor: version.minor,
            patch: version.patch + 1,
        },
    }
}

/// Find the most recent tagged commit at or before `before` in `history`.
pub fn checkpoint<'a>(
    history: &'a [String],
    tagged: &std::collections::BTreeMap<String, String>,
    before: &str,
) -> CiResult<(Option<&'a str>, SemVer)> {
    let pos = history
        .iter()
        .position(|h| h == before)
        .ok_or_else(|| CiOpsError::new("invalid_input", "before commit not found in history"))?;
    for sha in history[..=pos].iter().rev() {
        if let Some(tag) = tagged.get(sha)
            && let Some(ver) = parse_release_tag(tag)
        {
            return Ok((Some(sha.as_str()), ver));
        }
    }
    Ok((
        None,
        SemVer {
            major: SEED_VERSION.0,
            minor: SEED_VERSION.1,
            patch: SEED_VERSION.2,
        },
    ))
}

/// Validate a Makefile-style `.d` dep-info file against covered git paths.
pub fn verify_dep_info_paths(
    repo_root: &Path,
    dep_file: &Path,
    covered: &BTreeSet<String>,
) -> CiResult<()> {
    let content = fs::read_to_string(dep_file)?;
    let Some((_, rhs)) = content.split_once(": ") else {
        return Err(CiOpsError::new("invalid_input", "malformed dep-info file"));
    };
    let root = repo_root.canonicalize()?;
    let tokens = parse_dep_tokens(rhs);
    let mut local = BTreeSet::new();
    for name in tokens {
        let p = Path::new(&name);
        let resolved = if p.is_absolute() {
            p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
        } else {
            root.join(p)
        };
        if let Ok(rel) = resolved.strip_prefix(&root) {
            local.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    if local.is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            "no local inputs found in dep-info",
        ));
    }
    let uncovered: Vec<String> = local.difference(covered).cloned().collect();
    if !uncovered.is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            format!("uncovered CLI release inputs: {}", uncovered.join(", ")),
        ));
    }
    Ok(())
}

fn parse_dep_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next()
                && next != '\n'
            {
                cur.push(next);
            }
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Offline self-check for release prepare/preview profiles.
pub fn prepare_self_check(mode: &str, phase_release_label: bool) -> CiResult<Value> {
    if !matches!(mode, "prepare" | "preview") {
        return Err(CiOpsError::new(
            "invalid_input",
            "mode must be prepare or preview",
        ));
    }
    let profile = load_prepare_profile()?;
    let key = if mode == "prepare" {
        "prepare-release"
    } else {
        "release-preview"
    };
    let check = profile
        .checks
        .get(key)
        .ok_or_else(|| CiOpsError::new("invalid_config", "missing prepare profile check"))?;
    Ok(json!({
        "ok": true,
        "mode": mode,
        "check_id": check.check_id,
        "image": profile.image,
        "platform": profile.platform,
        "timeout": check.timeout,
        "phase_release_label": phase_release_label,
        "input_count": profile.inputs.len(),
    }))
}

/// Offline self-check for release select/publish profiles.
pub fn publish_self_check(mode: &str) -> CiResult<Value> {
    if !matches!(mode, "select" | "publish") {
        return Err(CiOpsError::new(
            "invalid_input",
            "mode must be select or publish",
        ));
    }
    let profile = load_publish_profile()?;
    let inputs = if mode == "select" {
        &profile.select_inputs
    } else {
        &profile.publish_inputs
    };
    Ok(json!({
        "ok": true,
        "mode": mode,
        "workflow_path": profile.workflow_path,
        "expected_release_digest": profile.expected_release_digest,
        "image": profile.image_amd64,
        "platform": profile.platform_amd64,
        "input_count": inputs.len(),
        "build_target_count": profile.build_targets.len(),
    }))
}

/// Validate a release asset checksum table (SHA-256 hex -> filename).
pub fn verify_apple_release_manifest(manifest: &Value) -> CiResult<usize> {
    let assets = manifest
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("invalid_input", "manifest missing assets array"))?;
    if assets.is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            "manifest assets must not be empty",
        ));
    }
    for asset in assets {
        let name = asset
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_input", "asset missing name"))?;
        let digest = asset
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_input", "asset missing sha256"))?;
        if name.is_empty() || name.contains('/') || !is_sha256_hex(digest) {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid release asset entry",
            ));
        }
    }
    Ok(assets.len())
}

/// Run `git ls-files` for `release_inputs` and verify `dep_file` coverage.
pub fn verify_repo_dep_info(repo_root: &Path, dep_file: &Path, inputs: &[&str]) -> CiResult<()> {
    let mut args = vec![
        "-C".into(),
        repo_root.to_string_lossy().into_owned(),
        "ls-files".into(),
        "-z".into(),
        "--".into(),
    ];
    args.extend(inputs.iter().map(|s| (*s).to_owned()));
    let out = run_with_deadline(
        "git",
        &args,
        &ProcessOptions {
            timeout: std::time::Duration::from_secs(30),
            ..Default::default()
        },
        None,
    )?;
    if out.status != 0 || out.timed_out {
        return Err(CiOpsError::new("subprocess_failed", "git ls-files failed"));
    }
    let covered: BTreeSet<String> = String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    verify_dep_info_paths(repo_root, dep_file, &covered)
}
