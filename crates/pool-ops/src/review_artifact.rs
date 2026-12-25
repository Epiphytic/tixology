//! Implementation artifact branch and PR resolver matching
//! `integrations/native-pool/review_artifact.py`.

use std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt, path::Path};

use serde_json::Value;

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::current_uid,
};

pub const SLUG: &str = "Epiphytic/tixology";
const PREFIXES: &[&str] = &[
    "feat/",
    "fix/",
    "docs/",
    "test/",
    "refactor/",
    "chore/",
    "repair/",
    "recover/",
];

pub fn is_feature_branch(branch: &str) -> bool {
    let Some(rest) = PREFIXES.iter().find_map(|p| branch.strip_prefix(p)) else {
        return false;
    };
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'+' | b'-'))
}

pub fn permitted_branches(ticket: &str, reviewer_dir: &Path) -> PoolResult<BTreeSet<String>> {
    let mut branches = BTreeSet::new();
    branches.insert(format!("fix/native-build-pool/{ticket}"));
    let policy = reviewer_dir.join("implementation-branches.json");
    let meta = match fs::symlink_metadata(&policy) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(branches),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o022 != 0 {
        return Err(PoolOpsError::new(
            "insecure_path",
            "implementation branch policy must be a reviewer-owned file",
        ));
    }
    let rows: Value = serde_json::from_str(&fs::read_to_string(&policy)?)?;
    let Some(obj) = rows.as_object() else {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid implementation branch policy",
        ));
    };
    if let Some(selected_val) = obj.get(ticket) {
        let Some(selected) = selected_val.as_array() else {
            return Err(PoolOpsError::new(
                "invalid_input",
                "invalid implementation branch policy",
            ));
        };
        for item in selected {
            let Some(branch) = item.as_str() else {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "invalid implementation branch policy",
                ));
            };
            if !is_feature_branch(branch) {
                return Err(PoolOpsError::new(
                    "invalid_input",
                    "invalid implementation branch policy",
                ));
            }
            branches.insert(branch.to_owned());
        }
    }
    Ok(branches)
}

pub fn same_repository_pr(
    head: &str,
    branches: &BTreeSet<String>,
    pulls: &[Value],
) -> PoolResult<Option<(u64, String, bool)>> {
    let mut matches = Vec::new();
    for row in pulls {
        let Some(source) = row.get("head") else {
            continue;
        };
        let Some(target) = row.get("base") else {
            continue;
        };
        let src_sha = source.get("sha").and_then(Value::as_str);
        let src_repo = source
            .get("repo")
            .and_then(|r| r.get("full_name"))
            .and_then(Value::as_str);
        let tgt_repo = target
            .get("repo")
            .and_then(|r| r.get("full_name"))
            .and_then(Value::as_str);
        let tgt_ref = target.get("ref").and_then(Value::as_str);
        let state = row.get("state").and_then(Value::as_str);
        let merged_at = row.get("merged_at").is_some_and(|v| !v.is_null());
        let number = row
            .get("number")
            .filter(|v| !v.is_boolean())
            .and_then(Value::as_u64);
        let src_ref = source.get("ref").and_then(Value::as_str);

        if src_sha == Some(head)
            && src_repo == Some(SLUG)
            && tgt_repo == Some(SLUG)
            && tgt_ref == Some("main")
            && (state == Some("open") || merged_at)
            && let Some(num) = number.filter(|&n| n > 0)
            && let Some(branch) = src_ref.filter(|b| branches.contains(*b))
        {
            matches.push((num, branch.to_owned(), state == Some("open")));
        }
    }
    Ok(if matches.len() == 1 {
        matches.into_iter().next()
    } else {
        None
    })
}
