//! Release preparation and preview validation with full parity to
//! `.github/scripts/tix_release_prepare.py`.
//!
//! Offline helpers compute release notes, virtual tree SHAs (without mutating
//! `repo_dir`), preview diffs, and fixture-backed self-checks. Host-side
//! adapter operations enforce private state, stale-base guards, idempotent
//! reservation markers, and a structural POST allowlist that forbids creating
//! tags or releases.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{Value, json};
use url::form_urlencoded;

use crate::{
    error::{CiOpsError, CiResult},
    event::{TixCiClient, check_pull, inspect_dispatch},
    process::{
        MAX_PRIVATE_JSON_BYTES, ProcessOptions, canonical_json_sha256, ensure_private_dir,
        fsync_dir, is_safe_ci_id, is_safe_repo_name, is_sha1_hex, parse_unique_json,
        run_with_deadline, sha256_hex, verify_webhook_signature,
    },
    release::{bump, checkpoint, parse_release_tag},
};

pub const PHASE_RELEASE_LABEL: &str = "phase-release";
pub const BOT_NAME: &str = "github-actions[bot]";
pub const BOT_EMAIL: &str = "41898282+github-actions[bot]@users.noreply.github.com";

const MISSING_OBJECT_MARKERS: [&str; 5] = [
    "promisor",
    "unable to read",
    "could not read",
    "missing object",
    "bad object",
];

const POST_ALLOWLIST: [&str; 6] = [
    "git/blobs",
    "git/trees",
    "git/commits",
    "git/refs",
    "pulls",
    "check-runs",
];

const PREVIEW_ACTIONS: [&str; 6] = [
    "opened",
    "reopened",
    "synchronize",
    "labeled",
    "unlabeled",
    "ready_for_review",
];

/// GitHub REST client trait for prepare/preview adapters. Implementations must
/// enforce `validate_prepare_post_allowlist` before issuing any HTTP POST.
pub trait PrepareGithubApi {
    fn call(
        &mut self,
        path: &str,
        body: Option<&Value>,
        method: &str,
        allow_404: bool,
        allow_422: bool,
    ) -> CiResult<Option<Value>>;
}

pub fn is_release_branch_ref(r: &str) -> bool {
    let Some(tag) = r.strip_prefix("refs/heads/release/") else {
        return false;
    };
    parse_release_tag(tag).is_some()
}

pub fn is_pr_labels_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("issues/") else {
        return false;
    };
    let Some(num) = rest.strip_suffix("/labels") else {
        return false;
    };
    !num.is_empty() && !num.starts_with('0') && num.bytes().all(|b| b.is_ascii_digit())
}

/// Enforce the structural POST allowlist preventing tag or release creation.
pub fn validate_prepare_request(method: &str, path: &str, body: Option<&Value>) -> CiResult<()> {
    match method {
        "GET" => Ok(()),
        "POST" => {
            if path == "git/refs" {
                let ref_name = body
                    .and_then(|b| b.get("ref"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| CiOpsError::new("refused", "git/refs POST missing ref"))?;
                if !is_release_branch_ref(ref_name) {
                    return Err(CiOpsError::new(
                        "refused",
                        "only release/vX.Y.Z branch refs may be created",
                    ));
                }
                Ok(())
            } else if POST_ALLOWLIST.contains(&path) || is_pr_labels_path(path) {
                Ok(())
            } else {
                Err(CiOpsError::new(
                    "refused",
                    format!("POST {path} is not allowed in prepare/preview adapter"),
                ))
            }
        }
        other => Err(CiOpsError::new(
            "refused",
            format!("unsupported HTTP method {other}"),
        )),
    }
}

pub fn git_env(
    repo_dir: &Path,
    extra: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    env.insert("PATH".into(), path);
    env.insert("LANG".into(), "C".into());
    env.insert("LC_ALL".into(), "C".into());
    env.insert("TZ".into(), "UTC".into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    env.insert("GIT_CONFIG_COUNT".into(), "1".into());
    env.insert("GIT_CONFIG_KEY_0".into(), "safe.directory".into());
    let resolved = repo_dir
        .canonicalize()
        .unwrap_or_else(|_| repo_dir.to_path_buf());
    env.insert(
        "GIT_CONFIG_VALUE_0".into(),
        resolved.to_string_lossy().into_owned(),
    );
    for key in [
        "GIT_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE",
    ] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.into(), val);
        }
    }
    if let Some(ex) = extra {
        for (k, v) in ex {
            env.insert(k.clone(), v.clone());
        }
    }
    env
}

fn map_git_err(op: &str, stderr: &[u8]) -> CiOpsError {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if MISSING_OBJECT_MARKERS.iter().any(|m| text.contains(m)) {
        CiOpsError::new(
            "local_repo_incomplete",
            format!("local repo object error during git {op}"),
        )
    } else {
        CiOpsError::new("refused", format!("git {op} failed"))
    }
}

pub fn git_output(
    repo_dir: &Path,
    args: &[&str],
    input_bytes: Option<&[u8]>,
    extra_env: Option<&BTreeMap<String, String>>,
) -> CiResult<String> {
    let bytes = git_bytes_with(repo_dir, args, input_bytes, extra_env)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CiOpsError::new("refused", "git output is not valid UTF-8"))?;
    Ok(text.trim_end_matches('\n').to_owned())
}

pub fn git_bytes(repo_dir: &Path, args: &[&str]) -> CiResult<Vec<u8>> {
    git_bytes_with(repo_dir, args, None, None)
}

fn git_bytes_with(
    repo_dir: &Path,
    args: &[&str],
    input_bytes: Option<&[u8]>,
    extra_env: Option<&BTreeMap<String, String>>,
) -> CiResult<Vec<u8>> {
    let env = git_env(repo_dir, extra_env);
    let mut full_args = vec!["-C".to_owned(), repo_dir.to_string_lossy().into_owned()];
    full_args.extend(args.iter().map(|s| (*s).to_owned()));
    let out = run_with_deadline(
        "git",
        &full_args,
        &ProcessOptions {
            env: Some(&env),
            clear_env: true,
            stdin: input_bytes,
            timeout: Duration::from_secs(60),
            ..Default::default()
        },
        None,
    )?;
    if out.timed_out {
        return Err(CiOpsError::new("refused", "git command timed out"));
    }
    if out.status != 0 {
        return Err(map_git_err(
            args.first().copied().unwrap_or("cmd"),
            &out.stderr,
        ));
    }
    Ok(out.stdout)
}

fn git_status(repo_dir: &Path, args: &[&str]) -> CiResult<(i32, String)> {
    let env = git_env(repo_dir, None);
    let mut full_args = vec!["-C".to_owned(), repo_dir.to_string_lossy().into_owned()];
    full_args.extend(args.iter().map(|s| (*s).to_owned()));
    let out = run_with_deadline(
        "git",
        &full_args,
        &ProcessOptions {
            env: Some(&env),
            clear_env: true,
            timeout: Duration::from_secs(30),
            ..Default::default()
        },
        None,
    )?;
    Ok((
        out.status,
        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    ))
}

pub fn matches_release_notes_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("releases/v") else {
        return false;
    };
    !rest.contains('/') && rest.ends_with(".md")
}

pub fn has_phase_release_label(pull: &Value) -> CiResult<bool> {
    let labels = match pull.get("labels") {
        None => return Ok(false),
        Some(v) => v
            .as_array()
            .ok_or_else(|| CiOpsError::new("refused", "pull labels must be an array"))?,
    };
    Ok(labels
        .iter()
        .any(|item| item.get("name").and_then(Value::as_str) == Some(PHASE_RELEASE_LABEL)))
}

/// Confirm `repo_dir` is a full clone containing `base`, `tip`, their trees,
/// and all published stable release tags.
pub fn verify_local_repo_objects(
    repo_dir: &Path,
    base: &str,
    tip: &str,
    releases: &[Value],
) -> CiResult<()> {
    if !repo_dir.is_dir() {
        return Err(CiOpsError::new(
            "local_repo_incomplete",
            "local repo is missing or shallow",
        ));
    }
    let (rc, shallow_out) = git_status(repo_dir, &["rev-parse", "--is-shallow-repository"])?;
    if rc != 0 || shallow_out != "false" {
        return Err(CiOpsError::new(
            "local_repo_incomplete",
            "local repo is missing or shallow",
        ));
    }
    let (prc, partial_out) = git_status(repo_dir, &["config", "--get", "extensions.partialclone"])?;
    if prc == 0 && !partial_out.is_empty() {
        return Err(CiOpsError::new(
            "local_repo_incomplete",
            "local repo is a partial clone",
        ));
    }
    let (rrc, promisor_out) = git_status(
        repo_dir,
        &["config", "--get-regexp", r"^remote\..*\.promisor$"],
    )?;
    if rrc == 0
        && promisor_out
            .lines()
            .any(|l| l.trim().to_ascii_lowercase().ends_with("true"))
    {
        return Err(CiOpsError::new(
            "local_repo_incomplete",
            "local repo has a promisor remote",
        ));
    }
    for (label, oid) in [("base", base), ("PR head", tip)] {
        let commit_spec = format!("{oid}^{{commit}}");
        let (crc, _) = git_status(repo_dir, &["cat-file", "-e", &commit_spec])?;
        if crc != 0 {
            return Err(CiOpsError::new(
                "local_repo_incomplete",
                format!("local repo lacks {label} commit {oid}"),
            ));
        }
        let tree_spec = format!("{oid}^{{tree}}");
        let (trc, _) = git_status(repo_dir, &["cat-file", "-e", &tree_spec])?;
        if trc != 0 {
            return Err(CiOpsError::new(
                "local_repo_incomplete",
                format!("local repo lacks {label} tree {oid}"),
            ));
        }
    }
    for rel in releases {
        let tag = rel
            .get("tag_name")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "release missing tag_name"))?;
        let draft = rel.get("draft").and_then(Value::as_bool).unwrap_or(false);
        let pre = rel
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if draft || pre || parse_release_tag(tag).is_none() {
            continue;
        }
        let ref_spec = format!("refs/tags/{tag}^{{commit}}");
        let (trc, _) = git_status(repo_dir, &["rev-parse", "--verify", "--quiet", &ref_spec])?;
        if trc != 0 {
            return Err(CiOpsError::new(
                "local_repo_incomplete",
                format!("local repo lacks published release tag refs/tags/{tag}"),
            ));
        }
    }
    Ok(())
}

pub type PublishedTags = (BTreeMap<String, String>, BTreeSet<String>, BTreeSet<String>);

pub fn compute_published_tags(repo_dir: &Path, releases: &[Value]) -> CiResult<PublishedTags> {
    let mut tagged_by_sha = BTreeMap::new();
    let mut published_names = BTreeSet::new();
    let mut all_names = BTreeSet::new();
    for rel in releases {
        let tag = rel
            .get("tag_name")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "release missing tag_name"))?;
        if !tag.is_empty() {
            all_names.insert(tag.to_owned());
        }
        let draft = rel.get("draft").and_then(Value::as_bool).unwrap_or(false);
        let pre = rel
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if draft || pre || parse_release_tag(tag).is_none() {
            continue;
        }
        if !published_names.insert(tag.to_owned()) {
            return Err(CiOpsError::new(
                "refused",
                format!("duplicate stable release entry for {tag}"),
            ));
        }
        let ref_name = format!("refs/tags/{tag}");
        let (rc, _) = git_status(repo_dir, &["show-ref", "--verify", "--quiet", &ref_name])?;
        if rc == 0 {
            let ref_commit = format!("{ref_name}^{{commit}}");
            let sha = git_output(repo_dir, &["rev-parse", &ref_commit], None, None)?;
            if tagged_by_sha.insert(sha.clone(), tag.to_owned()).is_some() {
                return Err(CiOpsError::new(
                    "refused",
                    format!("multiple stable releases tag commit {sha}"),
                ));
            }
        }
    }
    Ok((tagged_by_sha, published_names, all_names))
}

pub fn compute_notes(
    repo: &str,
    base: &str,
    releases: &[Value],
    repo_dir: &Path,
    reject_existing_tag: bool,
) -> CiResult<Value> {
    if !is_safe_repo_name(repo) || !is_sha1_hex(base) {
        return Err(CiOpsError::new("refused", "invalid repo or base SHA"));
    }
    let history_raw = git_output(
        repo_dir,
        &["rev-list", "--first-parent", "--reverse", base],
        None,
        None,
    )?;
    let history: Vec<String> = history_raw.lines().map(str::to_owned).collect();
    if !history.iter().any(|h| h == base) {
        return Err(CiOpsError::new("refused", "base not found in history"));
    }
    let (tagged_by_sha, _published, all_names) = compute_published_tags(repo_dir, releases)?;
    let (prior_opt, version) = checkpoint(&history, &tagged_by_sha, base)?;
    let Some(prior) = prior_opt else {
        return Err(CiOpsError::new(
            "refused",
            "expected work after a published stable release",
        ));
    };
    if prior == base {
        return Err(CiOpsError::new(
            "refused",
            "expected work after a published stable release",
        ));
    }
    let previous = format!("v{version}");
    let range = format!("{prior}..{base}");
    let log_raw = git_output(repo_dir, &["log", "--format=%B%x00", &range], None, None)?;
    let mut parts: Vec<&str> = log_raw.split('\0').collect();
    if !parts.is_empty() {
        parts.pop();
    }
    let messages: Vec<String> = parts
        .into_iter()
        .map(|m| m.trim_start_matches('\n').to_owned())
        .collect();
    let next_ver = bump(version, &messages);
    let tag = format!("v{next_ver}");
    if reject_existing_tag {
        if all_names.contains(&tag) {
            return Err(CiOpsError::new(
                "refused",
                format!("release {tag} already exists"),
            ));
        }
        let ref_name = format!("refs/tags/{tag}");
        let (rc, _) = git_status(repo_dir, &["show-ref", "--verify", "--quiet", &ref_name])?;
        if rc == 0 {
            return Err(CiOpsError::new(
                "refused",
                format!("tag refs/tags/{tag} already exists"),
            ));
        }
    }
    let url = format!("https://github.com/{repo}");
    let mut lines = vec![
        format!("# {tag}"),
        String::new(),
        format!("[Changes since {previous}]({url}/compare/{previous}...{base})"),
        String::new(),
    ];
    let commits_raw = git_output(
        repo_dir,
        &[
            "log",
            "--first-parent",
            "--reverse",
            "--format=%H %s",
            &range,
        ],
        None,
        None,
    )?;
    for row in commits_raw.lines() {
        if row.is_empty() {
            continue;
        }
        let (sha, title) = row.split_once(' ').unwrap_or((row, ""));
        let short = &sha[..sha.len().min(8)];
        lines.push(format!("- [{short}]({url}/commit/{sha}) {title}"));
    }
    let notes = format!("{}\n", lines.join("\n"));
    let branch = format!("release/{tag}");
    let commit_message = format!("chore(release): complete phase {tag}");
    let notes_path = format!("releases/{tag}.md");
    let tree_spec = format!("{base}^{{tree}}");
    let base_tree = git_output(repo_dir, &["rev-parse", &tree_spec], None, None)?;
    let notes_sha = sha256_hex(notes.as_bytes());
    Ok(json!({
        "tag": tag,
        "previous": previous,
        "prior": prior,
        "base": base,
        "base_tree": base_tree,
        "notes_path": notes_path,
        "notes": notes,
        "notes_sha256": notes_sha,
        "branch": branch,
        "commit_message": commit_message,
        "pr_metadata": {
            "base": "main",
            "head": branch,
            "label": PHASE_RELEASE_LABEL,
            "title": commit_message,
            "fill": true,
            "command": format!("gh pr create --base main --head {branch} --label {PHASE_RELEASE_LABEL} --fill"),
        },
    }))
}

/// Compute `(blob_sha, tree_sha)` in a temporary object/index dir without
/// mutating `repo_dir`.
pub fn compute_tree_sha(
    repo_dir: &Path,
    base: &str,
    notes_path: &str,
    notes_bytes: &[u8],
) -> CiResult<(String, String)> {
    if !is_sha1_hex(base) || !matches_release_notes_path(notes_path) {
        return Err(CiOpsError::new("refused", "invalid base SHA or notes path"));
    }
    let mut alt_objects = git_output(
        repo_dir,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
        None,
        None,
    )?;
    if let Ok(existing) = std::env::var("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        && !existing.is_empty()
    {
        alt_objects.push(':');
        alt_objects.push_str(&existing);
    }
    let scratch = tempfile::tempdir()?;
    let objects_dir = scratch.path().join("objects");
    fs::create_dir(&objects_dir)?;
    let index_file = scratch.path().join("index");
    let mut extra = BTreeMap::new();
    extra.insert(
        "GIT_OBJECT_DIRECTORY".into(),
        objects_dir.to_string_lossy().into_owned(),
    );
    extra.insert("GIT_ALTERNATE_OBJECT_DIRECTORIES".into(), alt_objects);
    extra.insert(
        "GIT_INDEX_FILE".into(),
        index_file.to_string_lossy().into_owned(),
    );
    let blob_sha = git_output(
        repo_dir,
        &["hash-object", "-w", "--stdin"],
        Some(notes_bytes),
        Some(&extra),
    )?;
    git_output(repo_dir, &["read-tree", base], None, Some(&extra))?;
    let cacheinfo = format!("100644,{blob_sha},{notes_path}");
    git_output(
        repo_dir,
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
        None,
        Some(&extra),
    )?;
    let tree_sha = git_output(repo_dir, &["write-tree"], None, Some(&extra))?;
    Ok((blob_sha, tree_sha))
}

#[allow(clippy::too_many_arguments)]
pub fn validate_preview_offline(
    repo: &str,
    base: &str,
    tip: &str,
    pull: &Value,
    releases: &[Value],
    repo_dir: &Path,
    live_main: Option<&str>,
    working_tree: Option<&Path>,
) -> CiResult<Value> {
    if !is_safe_repo_name(repo) || !is_sha1_hex(base) || !is_sha1_hex(tip) {
        return Err(CiOpsError::new("refused", "invalid preview coordinates"));
    }
    if pull.get("state").and_then(Value::as_str) != Some("open") {
        return Err(CiOpsError::new("refused", "pull request is not open"));
    }
    let pr_num = pull
        .get("number")
        .and_then(Value::as_i64)
        .filter(|n| *n > 0)
        .ok_or_else(|| CiOpsError::new("refused", "invalid pull request number"))?;
    let head = pull
        .get("head")
        .ok_or_else(|| CiOpsError::new("refused", "pull missing head"))?;
    let pr_base = pull
        .get("base")
        .ok_or_else(|| CiOpsError::new("refused", "pull missing base"))?;
    if head.get("sha").and_then(Value::as_str) != Some(tip)
        || pr_base.get("sha").and_then(Value::as_str) != Some(base)
        || pr_base.get("ref").and_then(Value::as_str) != Some("main")
    {
        return Err(CiOpsError::new(
            "refused",
            "pull refs mismatch base/tip/main",
        ));
    }
    let head_repo = head
        .get("repo")
        .ok_or_else(|| CiOpsError::new("refused", "pull head missing repo"))?;
    let base_repo = pr_base
        .get("repo")
        .ok_or_else(|| CiOpsError::new("refused", "pull base missing repo"))?;
    let head_repo_id = head_repo
        .get("id")
        .and_then(Value::as_i64)
        .filter(|n| *n > 0);
    if !head_repo
        .get("full_name")
        .and_then(Value::as_str)
        .is_some_and(|n| n.eq_ignore_ascii_case(repo))
        || !base_repo
            .get("full_name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(repo))
        || head_repo_id.is_none()
        || head_repo_id != base_repo.get("id").and_then(Value::as_i64)
    {
        return Err(CiOpsError::new("refused", "pull repo mismatch"));
    }
    if let Some(lm) = live_main
        && lm != base
    {
        return Err(CiOpsError::new(
            "refused",
            "stale base: live main does not match PR base",
        ));
    }

    let (anc_rc, _) = git_status(repo_dir, &["merge-base", "--is-ancestor", base, tip])?;
    if anc_rc == 1 {
        return Err(CiOpsError::new(
            "refused",
            "PR head does not descend from base",
        ));
    }
    if anc_rc != 0 {
        return Err(CiOpsError::new(
            "local_repo_incomplete",
            "local repo could not verify PR ancestry",
        ));
    }

    let info = compute_notes(repo, base, releases, repo_dir, false)?;
    let tag = info["tag"].as_str().unwrap();
    let notes_path = info["notes_path"].as_str().unwrap();
    let expected_bytes = info["notes"].as_str().unwrap().as_bytes();
    if head.get("ref").and_then(Value::as_str) != Some(&format!("release/{tag}")) {
        return Err(CiOpsError::new(
            "refused",
            format!("expected head ref release/{tag}"),
        ));
    }
    if !has_phase_release_label(pull)? {
        return Err(CiOpsError::new(
            "refused",
            "missing required phase-release label",
        ));
    }

    let diff_bytes = git_bytes(
        repo_dir,
        &["diff", "--no-renames", "--name-status", "-z", base, tip],
    )?;
    let tokens: Vec<String> = String::from_utf8(diff_bytes)
        .map_err(|_| CiOpsError::new("refused", "git diff output not UTF-8"))?
        .split('\0')
        .map(str::to_owned)
        .collect();
    let mut i = 0usize;
    let mut files = Vec::new();
    while i < tokens.len() && !tokens[i].is_empty() {
        let status = &tokens[i];
        if status.starts_with('R') || status.starts_with('C') {
            return Err(CiOpsError::new(
                "refused",
                "renamed or copied files are not allowed in release PR",
            ));
        }
        i += 1;
        if i >= tokens.len() {
            return Err(CiOpsError::new("refused", "truncated git diff output"));
        }
        files.push(tokens[i].clone());
        i += 1;
    }
    if !files.iter().any(|f| f == notes_path) {
        return Err(CiOpsError::new(
            "refused",
            format!("missing expected notes file {notes_path}"),
        ));
    }
    for path in &files {
        if path != notes_path && !(path.starts_with("docs/ontology/") && path.ends_with(".ttl")) {
            return Err(CiOpsError::new(
                "refused",
                format!("unexpected file changed in release PR: {path}"),
            ));
        }
    }

    let ls_bytes = git_bytes(repo_dir, &["ls-tree", "-z", tip, "--", notes_path])?;
    let entries: Vec<&str> = std::str::from_utf8(&ls_bytes)
        .map_err(|_| CiOpsError::new("refused", "ls-tree output not UTF-8"))?
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect();
    if entries.len() != 1
        || !entries[0].starts_with("100644 blob ")
        || !entries[0].ends_with(&format!("\t{notes_path}"))
    {
        return Err(CiOpsError::new(
            "refused",
            "release notes must be a regular 100644 file",
        ));
    }
    let spec = format!("{tip}:{notes_path}");
    let committed = git_bytes(repo_dir, &["cat-file", "blob", &spec])?;
    if committed != expected_bytes {
        return Err(CiOpsError::new(
            "refused",
            "release notes are stale or edited",
        ));
    }
    if let Some(wt) = working_tree {
        let wt_path = wt.join(notes_path);
        let meta = fs::symlink_metadata(&wt_path)?;
        if !meta.file_type().is_file() {
            return Err(CiOpsError::new(
                "refused",
                "working tree notes path must be a regular file",
            ));
        }
        if fs::read(&wt_path)? != expected_bytes {
            return Err(CiOpsError::new(
                "refused",
                "working tree release notes differ from expected bytes",
            ));
        }
    }
    Ok(json!({
        "tag": tag,
        "number": pr_num,
        "notes_path": notes_path,
        "notes_sha256": info["notes_sha256"],
    }))
}

fn reserve_marker(state: &Path, name: &str) -> CiResult<()> {
    let path = state.join(name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                CiOpsError::new("refused", format!("unresolved previous reservation {name}"))
            } else {
                CiOpsError::from(e)
            }
        })?;
    file.sync_all()?;
    drop(file);
    fsync_dir(state)
}

fn live_main(github: &mut dyn PrepareGithubApi, expected_base: &str) -> CiResult<()> {
    let tip = github
        .call("git/ref/heads/main", None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "main ref missing"))?;
    let obj = tip
        .get("object")
        .ok_or_else(|| CiOpsError::new("refused", "main ref missing object"))?;
    if obj.get("type").and_then(Value::as_str) != Some("commit")
        || obj.get("sha").and_then(Value::as_str) != Some(expected_base)
    {
        return Err(CiOpsError::new(
            "refused",
            "main branch moved past expected base",
        ));
    }
    Ok(())
}

pub fn github_paginated(
    github: &mut dyn PrepareGithubApi,
    endpoint: &str,
    per_page: usize,
    max_pages: usize,
) -> CiResult<Vec<Value>> {
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    let mut items = Vec::new();
    for page in 1..=max_pages {
        let path = format!("{endpoint}{sep}per_page={per_page}&page={page}");
        let resp = github
            .call(&path, None, "GET", false, false)?
            .ok_or_else(|| CiOpsError::new("refused", "paginated GET returned 404"))?;
        let batch = resp
            .as_array()
            .ok_or_else(|| CiOpsError::new("refused", "paginated response must be array"))?;
        items.extend(batch.iter().cloned());
        if batch.len() < per_page {
            return Ok(items);
        }
    }
    Err(CiOpsError::new("refused", "pagination limit exceeded"))
}

fn validate_prepare_pin(pin: &Value, now_secs: i64) -> CiResult<bool> {
    let obj = pin
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "prepare pin must be object"))?;
    let required: BTreeSet<&str> = ["repository", "repository_id", "base", "ref", "expires_at"]
        .into_iter()
        .collect();
    let allowed: BTreeSet<&str> = [
        "repository",
        "repository_id",
        "base",
        "ref",
        "expires_at",
        "create_pr",
    ]
    .into_iter()
    .collect();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    if !required.is_subset(&keys) || !keys.is_subset(&allowed) {
        return Err(CiOpsError::new("refused", "prepare pin fields mismatch"));
    }
    if !obj["repository"].as_str().is_some_and(is_safe_repo_name)
        || obj["repository_id"].as_i64().is_none_or(|v| v <= 0)
        || !obj["base"].as_str().is_some_and(is_sha1_hex)
        || obj["ref"].as_str() != Some("refs/heads/main")
        || obj["expires_at"].as_i64().is_none_or(|v| now_secs >= v)
    {
        return Err(CiOpsError::new("refused", "invalid or expired prepare pin"));
    }
    match obj.get("create_pr") {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CiOpsError::new("refused", "create_pr must be boolean")),
    }
}

fn verify_matching_branch_commit(
    github: &mut dyn PrepareGithubApi,
    branch_sha: &str,
    expected_base: &str,
    expected_tree: &str,
    expected_message: &str,
) -> CiResult<String> {
    let commit = github
        .call(
            &format!("git/commits/{branch_sha}"),
            None,
            "GET",
            true,
            false,
        )?
        .ok_or_else(|| CiOpsError::new("refused", "existing branch commit missing"))?;
    let parents = commit
        .get("parents")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "commit missing parents"))?;
    if parents.len() != 1
        || parents[0].get("sha").and_then(Value::as_str) != Some(expected_base)
        || commit
            .get("tree")
            .and_then(|t| t.get("sha"))
            .and_then(Value::as_str)
            != Some(expected_tree)
        || commit.get("message").and_then(Value::as_str) != Some(expected_message)
    {
        return Err(CiOpsError::new(
            "refused",
            "existing release branch commit does not match expected preparation",
        ));
    }
    Ok(branch_sha.to_owned())
}

fn ensure_pr_label(github: &mut dyn PrepareGithubApi, pr: Value) -> CiResult<Value> {
    if has_phase_release_label(&pr)? {
        return Ok(pr);
    }
    let num = pr["number"]
        .as_i64()
        .ok_or_else(|| CiOpsError::new("refused", "PR missing number"))?;
    let path = format!("issues/{num}/labels");
    let body = json!({ "labels": [PHASE_RELEASE_LABEL] });
    validate_prepare_request("POST", &path, Some(&body))?;
    let labels = github
        .call(&path, Some(&body), "POST", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "label update failed"))?;
    let mut updated = pr;
    updated["labels"] = labels;
    Ok(updated)
}

/// Prepare one `release/vX.Y.Z` branch (and optional labeled PR) idempotently.
pub fn prepare_release(
    pin: &Value,
    repo_dir: &Path,
    github: &mut dyn PrepareGithubApi,
    state: &Path,
    now_secs: i64,
) -> CiResult<Value> {
    prepare_release_with_clock(pin, repo_dir, github, state, &|| now_secs)
}

/// Prepare one `release/vX.Y.Z` branch, re-reading `clock` at every expiry check.
pub fn prepare_release_with_clock(
    pin: &Value,
    repo_dir: &Path,
    github: &mut dyn PrepareGithubApi,
    state: &Path,
    clock: &dyn Fn() -> i64,
) -> CiResult<Value> {
    ensure_private_dir(state)?;
    let create_pr = validate_prepare_pin(pin, clock())?;
    let repo = pin["repository"].as_str().unwrap();
    let repo_id = pin["repository_id"].as_i64().unwrap();
    let base = pin["base"].as_str().unwrap();
    let expires_at = pin["expires_at"].as_i64().unwrap();

    let repo_meta = github
        .call("", None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "repo metadata missing"))?;
    let canonical_repo = match (
        repo_meta.get("id").and_then(Value::as_i64),
        repo_meta.get("full_name").and_then(Value::as_str),
    ) {
        (Some(id), Some(name)) if id == repo_id && name.eq_ignore_ascii_case(repo) => {
            name.to_owned()
        }
        _ => {
            return Err(CiOpsError::new("refused", "repository metadata mismatch"));
        }
    };
    live_main(github, base)?;
    let releases = github_paginated(github, "releases", 100, 50)?;
    let info = compute_notes(&canonical_repo, base, &releases, repo_dir, true)?;
    let tag = info["tag"].as_str().unwrap();
    let branch = info["branch"].as_str().unwrap();
    let notes_path = info["notes_path"].as_str().unwrap();
    let notes_text = info["notes"].as_str().unwrap();
    let commit_msg = info["commit_message"].as_str().unwrap();
    let (_blob_sha, expected_tree) =
        compute_tree_sha(repo_dir, base, notes_path, notes_text.as_bytes())?;

    if github
        .call(&format!("git/ref/tags/{tag}"), None, "GET", true, false)?
        .is_some()
    {
        return Err(CiOpsError::new(
            "refused",
            format!("tag refs/tags/{tag} already exists on GitHub"),
        ));
    }

    let identity = canonical_json_sha256(&json!({
        "repository": repo,
        "repository_id": repo_id,
        "base": base,
        "tag": tag,
        "tree": expected_tree,
        "message": commit_msg,
    }))?;

    let ref_path = format!("git/ref/heads/{branch}");
    let commit_sha = if let Some(existing) = github.call(&ref_path, None, "GET", true, false)? {
        let sha = existing
            .get("object")
            .and_then(|o| o.get("sha"))
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "existing ref missing sha"))?;
        verify_matching_branch_commit(github, sha, base, &expected_tree, commit_msg)?
    } else {
        reserve_marker(state, &format!("branch-{identity}"))?;
        live_main(github, base)?;
        if clock() >= expires_at {
            return Err(CiOpsError::new("refused", "prepare pin expired"));
        }
        let blob_body = json!({ "content": notes_text, "encoding": "utf-8" });
        validate_prepare_request("POST", "git/blobs", Some(&blob_body))?;
        let blob = github
            .call("git/blobs", Some(&blob_body), "POST", false, false)?
            .ok_or_else(|| CiOpsError::new("refused", "blob creation failed"))?;
        let tree_body = json!({
            "base_tree": info["base_tree"],
            "tree": [{
                "path": notes_path,
                "mode": "100644",
                "type": "blob",
                "sha": blob["sha"],
            }],
        });
        validate_prepare_request("POST", "git/trees", Some(&tree_body))?;
        let tree = github
            .call("git/trees", Some(&tree_body), "POST", false, false)?
            .ok_or_else(|| CiOpsError::new("refused", "tree creation failed"))?;
        if tree.get("sha").and_then(Value::as_str) != Some(expected_tree.as_str()) {
            return Err(CiOpsError::new(
                "refused",
                "remote tree SHA disagrees with offline computation",
            ));
        }
        let base_date = git_output(repo_dir, &["show", "-s", "--format=%aI", base], None, None)?;
        let author = json!({ "name": BOT_NAME, "email": BOT_EMAIL, "date": base_date });
        let commit_body = json!({
            "message": commit_msg,
            "tree": expected_tree,
            "parents": [base],
            "author": author,
            "committer": author,
        });
        validate_prepare_request("POST", "git/commits", Some(&commit_body))?;
        let commit = github
            .call("git/commits", Some(&commit_body), "POST", false, false)?
            .ok_or_else(|| CiOpsError::new("refused", "commit creation failed"))?;
        let sha = commit["sha"]
            .as_str()
            .ok_or_else(|| CiOpsError::new("refused", "created commit missing sha"))?
            .to_owned();
        live_main(github, base)?;
        let ref_body = json!({ "ref": format!("refs/heads/{branch}"), "sha": sha });
        validate_prepare_request("POST", "git/refs", Some(&ref_body))?;
        if github
            .call("git/refs", Some(&ref_body), "POST", false, true)?
            .is_some()
        {
            sha
        } else {
            let raced = github
                .call(&ref_path, None, "GET", true, false)?
                .ok_or_else(|| CiOpsError::new("refused", "raced branch ref missing"))?;
            let rsha = raced["object"]["sha"]
                .as_str()
                .ok_or_else(|| CiOpsError::new("refused", "raced ref missing sha"))?;
            verify_matching_branch_commit(github, rsha, base, &expected_tree, commit_msg)?
        }
    };

    let (pull_number, pull_url) = if create_pr {
        let owner = repo.split('/').next().unwrap_or("");
        let query: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("state", "open")
            .append_pair("head", &format!("{owner}:{branch}"))
            .append_pair("base", "main")
            .finish();
        let open_pulls = github_paginated(github, &format!("pulls?{query}"), 100, 50)?;
        if open_pulls.len() > 1 {
            return Err(CiOpsError::new(
                "refused",
                format!("multiple open PRs exist for {branch}"),
            ));
        }
        let pr = if let Some(existing) = open_pulls.into_iter().next() {
            if existing["base"]["sha"].as_str() != Some(base)
                || existing["head"]["sha"].as_str() != Some(commit_sha.as_str())
            {
                return Err(CiOpsError::new(
                    "refused",
                    "existing open PR has stale base or head",
                ));
            }
            ensure_pr_label(github, existing)?
        } else {
            reserve_marker(state, &format!("pr-{identity}"))?;
            live_main(github, base)?;
            if clock() >= expires_at {
                return Err(CiOpsError::new("refused", "prepare pin expired before PR"));
            }
            let pr_body = json!({
                "title": commit_msg,
                "head": branch,
                "base": "main",
                "body": "",
            });
            validate_prepare_request("POST", "pulls", Some(&pr_body))?;
            let created = github
                .call("pulls", Some(&pr_body), "POST", false, false)?
                .ok_or_else(|| CiOpsError::new("refused", "PR creation failed"))?;
            ensure_pr_label(github, created)?
        };
        (
            pr.get("number").cloned().unwrap_or(Value::Null),
            pr.get("html_url").cloned().unwrap_or(Value::Null),
        )
    } else {
        (Value::Null, Value::Null)
    };

    Ok(json!({
        "tag": tag,
        "previous": info["previous"],
        "prior": info["prior"],
        "base": base,
        "branch": branch,
        "tree": expected_tree,
        "commit": commit_sha,
        "notes_path": notes_path,
        "notes_sha256": info["notes_sha256"],
        "pull_number": pull_number,
        "pull_url": pull_url,
        "pr_metadata": info["pr_metadata"],
    }))
}

fn approved_preview(pin: &Value, plan: &Value, now_secs: i64) -> CiResult<(Value, Vec<String>)> {
    let pin_obj = pin
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "preview pin must be object"))?;
    let expected_pin: BTreeSet<&str> = [
        "project",
        "ticket",
        "revision",
        "plan_sha256",
        "repository_id",
        "pr",
        "base",
        "has_phase_release_label",
        "expires_at",
    ]
    .into_iter()
    .collect();
    let actual_pin: BTreeSet<&str> = pin_obj.keys().map(String::as_str).collect();
    if actual_pin != expected_pin {
        return Err(CiOpsError::new("refused", "preview pin fields mismatch"));
    }
    for k in ["pr", "repository_id", "revision", "expires_at"] {
        if pin_obj[k].as_i64().is_none_or(|v| v <= 0) {
            return Err(CiOpsError::new(
                "refused",
                format!("invalid preview pin {k}"),
            ));
        }
    }
    let has_label = pin_obj["has_phase_release_label"]
        .as_bool()
        .ok_or_else(|| CiOpsError::new("refused", "has_phase_release_label must be bool"))?;
    if now_secs >= pin_obj["expires_at"].as_i64().unwrap() {
        return Err(CiOpsError::new("refused", "preview pin expired"));
    }
    let plan_obj = plan
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "preview plan must be object"))?;
    let base_plan: BTreeSet<&str> = [
        "repository",
        "head",
        "tree",
        "checks",
        "execution",
        "execution_sha256",
        "policy_sha256",
    ]
    .into_iter()
    .collect();
    let actual_plan: BTreeSet<&str> = plan_obj.keys().map(String::as_str).collect();
    let valid_keys = actual_plan == base_plan
        || (actual_plan.len() == base_plan.len() + 1
            && base_plan.is_subset(&actual_plan)
            && plan_obj
                .get("optional_checks")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty()));
    if !valid_keys {
        return Err(CiOpsError::new("refused", "preview plan fields mismatch"));
    }
    if canonical_json_sha256(plan)? != pin_obj["plan_sha256"].as_str().unwrap_or("") {
        return Err(CiOpsError::new("refused", "preview plan digest mismatch"));
    }
    let has_approval = plan_obj["execution"].get("approval").is_some_and(|v| {
        !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
    });
    if !has_approval || !is_safe_repo_name(plan_obj["repository"].as_str().unwrap_or("")) {
        return Err(CiOpsError::new(
            "refused",
            "preview plan approval/repo invalid",
        ));
    }
    for val in [
        pin_obj["base"].as_str().unwrap_or(""),
        plan_obj["head"].as_str().unwrap_or(""),
        plan_obj["tree"].as_str().unwrap_or(""),
    ] {
        if !is_sha1_hex(val) {
            return Err(CiOpsError::new("refused", "invalid preview SHA"));
        }
    }
    let checks = plan_obj["checks"]
        .as_array()
        .filter(|a| (1..=32).contains(&a.len()))
        .ok_or_else(|| CiOpsError::new("refused", "preview checks must have 1..=32 entries"))?;
    let expected_label_arg = if has_label { "true" } else { "false" };
    let mut ids = Vec::with_capacity(checks.len());
    let mut seen = BTreeSet::new();
    for check in checks {
        if check.get("kind").and_then(Value::as_str) != Some("command") {
            return Err(CiOpsError::new("refused", "only command checks supported"));
        }
        let cid = check
            .get("check_id")
            .and_then(Value::as_str)
            .filter(|s| is_safe_ci_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid preview check_id"))?;
        if !seen.insert(cid) {
            return Err(CiOpsError::new("refused", "duplicate preview check_id"));
        }
        let argv = check
            .get("argv")
            .and_then(Value::as_array)
            .ok_or_else(|| CiOpsError::new("refused", "preview check missing argv"))?;
        let args: Vec<&str> = argv
            .iter()
            .map(|a| {
                a.as_str()
                    .ok_or_else(|| CiOpsError::new("refused", "argv entry must be string"))
            })
            .collect::<CiResult<_>>()?;
        let positions: Vec<usize> = args
            .iter()
            .enumerate()
            .filter_map(|(idx, a)| (*a == "--phase-release-label").then_some(idx))
            .collect();
        if positions.len() != 1
            || positions[0] + 1 >= args.len()
            || args[positions[0] + 1] != expected_label_arg
        {
            return Err(CiOpsError::new(
                "refused",
                "preview check argv must bind exact --phase-release-label value",
            ));
        }
        ids.push(cid.to_owned());
    }
    if !is_safe_ci_id(pin_obj["project"].as_str().unwrap_or(""))
        || !is_safe_ci_id(pin_obj["ticket"].as_str().unwrap_or(""))
    {
        return Err(CiOpsError::new("refused", "invalid project or ticket"));
    }
    let mut target = pin_obj.clone();
    target.insert("head".into(), plan_obj["head"].clone());
    target.insert("repository".into(), plan_obj["repository"].clone());
    Ok((Value::Object(target), ids))
}

fn preview_snapshot(pin: &Value, plan: &Value) -> CiResult<Value> {
    let mut frozen = serde_json::Map::new();
    for k in ["project", "ticket", "revision", "plan_sha256"] {
        frozen.insert(k.into(), pin[k].clone());
    }
    for k in ["repository", "tree", "head", "checks", "policy_sha256"] {
        frozen.insert(k.into(), plan[k].clone());
    }
    frozen.insert("state".into(), Value::String("ready_for_ci".into()));
    frozen.insert("version".into(), json!(1));
    let req_id = canonical_json_sha256(&Value::Object(frozen.clone()))?;
    frozen.insert("request_id".into(), Value::String(req_id));
    Ok(Value::Object(frozen))
}

fn check_live_preview(
    target: &Value,
    expected_label: bool,
    github: &mut dyn PrepareGithubApi,
) -> CiResult<()> {
    live_main(github, target["base"].as_str().unwrap_or(""))?;
    let pr_num = target["pr"].as_i64().unwrap_or(0);
    let pr = github
        .call(&format!("pulls/{pr_num}"), None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "PR missing"))?;
    check_pull(target, &pr)?;
    if pr["base"]["ref"].as_str() != Some("main") || has_phase_release_label(&pr)? != expected_label
    {
        return Err(CiOpsError::new(
            "refused",
            "PR target branch or phase-release label changed",
        ));
    }
    Ok(())
}

pub fn preview_stale(
    target: &Value,
    expected_label: bool,
    github: &mut dyn PrepareGithubApi,
) -> CiResult<bool> {
    let pr_num = target["pr"].as_i64().unwrap_or(0);
    let pr = github
        .call(&format!("pulls/{pr_num}"), None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "PR missing"))?;
    let state = pr.get("state").and_then(Value::as_str).unwrap_or("");
    if pr.get("number").and_then(Value::as_i64) != Some(pr_num)
        || !matches!(state, "open" | "closed")
    {
        return Err(CiOpsError::new("refused", "invalid PR response"));
    }
    let expected_repo_id = target["repository_id"].as_i64();
    let expected_repo = target["repository"].as_str();
    for side in ["head", "base"] {
        let obj = &pr[side];
        let repo = &obj["repo"];
        if repo.get("id").and_then(Value::as_i64) != expected_repo_id
            || repo.get("full_name").and_then(Value::as_str) != expected_repo
            || !obj
                .get("sha")
                .and_then(Value::as_str)
                .is_some_and(is_sha1_hex)
        {
            return Err(CiOpsError::new("refused", "PR repo or SHA invalid"));
        }
    }
    let base_ref = pr["base"]["ref"].as_str().unwrap_or("");
    if base_ref.is_empty() {
        return Err(CiOpsError::new("refused", "PR base ref missing"));
    }
    Ok(state == "closed"
        || base_ref != "main"
        || pr["head"]["sha"] != target["head"]
        || pr["base"]["sha"] != target["base"]
        || has_phase_release_label(&pr)? != expected_label)
}

#[allow(clippy::too_many_arguments)]
pub fn admit_preview(
    pin: &Value,
    plan: &Value,
    secret: &[u8],
    signature: &str,
    raw: &[u8],
    github: &mut dyn PrepareGithubApi,
    tix: &mut dyn TixCiClient,
    now_secs: i64,
) -> CiResult<Value> {
    admit_preview_with_clock(pin, plan, secret, signature, raw, github, tix, &|| now_secs)
}

#[allow(clippy::too_many_arguments)]
pub fn admit_preview_with_clock(
    pin: &Value,
    plan: &Value,
    secret: &[u8],
    signature: &str,
    raw: &[u8],
    github: &mut dyn PrepareGithubApi,
    tix: &mut dyn TixCiClient,
    clock: &dyn Fn() -> i64,
) -> CiResult<Value> {
    if raw.is_empty() || raw.len() > MAX_PRIVATE_JSON_BYTES {
        return Err(CiOpsError::new("refused", "invalid webhook body size"));
    }
    if !verify_webhook_signature(secret, raw, signature) {
        return Err(CiOpsError::new("refused", "webhook signature mismatch"));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| CiOpsError::new("refused", "webhook body not UTF-8"))?;
    let event = parse_unique_json(text)?;
    let action = event.get("action").and_then(Value::as_str).unwrap_or("");
    if !PREVIEW_ACTIONS.contains(&action) {
        return Err(CiOpsError::new(
            "refused",
            "unsupported preview webhook action",
        ));
    }
    let (target, ids) = approved_preview(pin, plan, clock())?;
    let expected_label = pin["has_phase_release_label"].as_bool().unwrap();
    if event["repository"]["id"].as_i64() != pin["repository_id"].as_i64()
        || event["repository"]["full_name"].as_str() != plan["repository"].as_str()
        || event["number"].as_i64() != pin["pr"].as_i64()
    {
        return Err(CiOpsError::new("refused", "webhook repo or PR mismatch"));
    }
    let pr = event
        .get("pull_request")
        .ok_or_else(|| CiOpsError::new("refused", "webhook missing pull_request"))?;
    if pr["head"]["sha"] != plan["head"] {
        return Err(CiOpsError::new(
            "awaiting_plan",
            "Different head. Check the live PR and obtain approval for its current plan.",
        ));
    }
    check_pull(&target, pr)?;
    if pr["base"]["ref"].as_str() != Some("main") || has_phase_release_label(pr)? != expected_label
    {
        return Err(CiOpsError::new("refused", "PR base ref or label mismatch"));
    }
    let pr_num = pin["pr"].as_i64().unwrap();
    let files = github_paginated(github, &format!("pulls/{pr_num}/files"), 100, 50)?;
    if !files.iter().any(|item| {
        item.get("filename")
            .and_then(Value::as_str)
            .is_some_and(matches_release_notes_path)
    }) {
        return Ok(json!({ "status": "skipped", "reason": "no_release_notes_path" }));
    }
    let head = plan["head"].as_str().unwrap();
    let commit = github
        .call(&format!("git/commits/{head}"), None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "commit missing"))?;
    if commit["sha"].as_str() != Some(head) || commit["tree"]["sha"] != plan["tree"] {
        return Err(CiOpsError::new("refused", "commit tree mismatch"));
    }
    check_live_preview(&target, expected_label, github)?;

    let mut op_pin = pin.as_object().cloned().unwrap_or_default();
    op_pin.remove("expires_at");
    let operation = format!(
        "preview-v1-{}",
        canonical_json_sha256(&Value::Object(op_pin))?
    );
    let mut args = vec![
        "request".into(),
        pin["ticket"].as_str().unwrap().into(),
        "--revision".into(),
        pin["revision"].as_i64().unwrap().to_string(),
        "--plan-sha256".into(),
        pin["plan_sha256"].as_str().unwrap().into(),
        "--operation-key".into(),
        operation,
    ];
    for check in &ids {
        args.push("--check".into());
        args.push(check.clone());
    }
    if clock() >= pin["expires_at"].as_i64().unwrap() {
        return Err(CiOpsError::new(
            "refused",
            "preview pin expired before submit",
        ));
    }
    let req = tix.request_ci(&args)?;
    let frozen = preview_snapshot(pin, plan)?;
    if canonical_json_sha256(&req)? != canonical_json_sha256(&frozen)? {
        return Err(CiOpsError::new(
            "refused",
            "submitted preview request mismatch",
        ));
    }
    let req_id = frozen["request_id"].as_str().unwrap().to_owned();
    let confirm_res = (|| -> CiResult<()> {
        let obs = tix.request_ci(&[
            "inspect".into(),
            pin["ticket"].as_str().unwrap().into(),
            req_id.clone(),
        ])?;
        let dstate = obs["dispatch"]["state"].as_str().unwrap_or("");
        if dstate == "superseded" {
            return Err(CiOpsError::new(
                "superseded",
                "Superseded preview request. Check ticket revision and plan before resubmitting.",
            ));
        }
        if canonical_json_sha256(&obs["request"])? != canonical_json_sha256(&frozen)?
            || !matches!(dstate, "waiting_for_listener" | "blocked" | "passed")
        {
            return Err(CiOpsError::new("refused", "confirm preview mismatch"));
        }
        check_live_preview(&target, expected_label, github)
    })();
    match confirm_res {
        Ok(()) => Ok(json!({ "request_id": req_id })),
        Err(e) if e.code == "superseded" => Err(e),
        Err(_) => Err(CiOpsError::new(
            "unconfirmed",
            format!("Inspect preview request {req_id} and supersede if stale."),
        )),
    }
}

pub fn supersede_preview(
    pin: &Value,
    plan: &Value,
    key: &str,
    github: &mut dyn PrepareGithubApi,
    tix: &mut dyn TixCiClient,
    now_secs: i64,
) -> CiResult<Vec<String>> {
    supersede_preview_with_clock(pin, plan, key, github, tix, &|| now_secs)
}

pub fn supersede_preview_with_clock(
    pin: &Value,
    plan: &Value,
    key: &str,
    github: &mut dyn PrepareGithubApi,
    tix: &mut dyn TixCiClient,
    clock: &dyn Fn() -> i64,
) -> CiResult<Vec<String>> {
    let (target, ids) = approved_preview(pin, plan, clock())?;
    let frozen = preview_snapshot(pin, plan)?;
    if frozen["request_id"].as_str() != Some(key) {
        return Err(CiOpsError::new("refused", "request key mismatch"));
    }
    let expected_label = pin["has_phase_release_label"].as_bool().unwrap();
    let ticket = pin["ticket"].as_str().unwrap();
    let status_before = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
    if !preview_stale(&target, expected_label, github)? {
        return Err(CiOpsError::new("refused", "preview PR is not stale"));
    }
    let is_durable = |dispatch: &Value| {
        dispatch["state"].as_str() == Some("superseded")
            && dispatch["superseded_at"].as_i64().is_some_and(|v| v > 0)
    };
    let mut dispatch = status_before;
    if !is_durable(&dispatch) {
        if clock() + 60 >= pin["expires_at"].as_i64().unwrap() {
            return Err(CiOpsError::new("refused", "pin too close to expiry"));
        }
        let _ = tix.request_ci(&["supersede".into(), ticket.into(), key.into()]);
        dispatch = inspect_dispatch(&frozen, &ids, plan, ticket, key, tix)?;
    }
    if !is_durable(&dispatch) {
        return Err(CiOpsError::new(
            "unconfirmed",
            format!("Inspect {key}. Preview supersession unconfirmed."),
        ));
    }
    let checks = dispatch["checks"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "dispatch missing checks"))?;
    let pending: Vec<&str> = checks
        .iter()
        .filter(|c| {
            matches!(
                c.get("state").and_then(Value::as_str),
                Some("leased" | "running" | "expired")
            )
        })
        .filter_map(|c| c.get("check_id").and_then(Value::as_str))
        .collect();
    if !pending.is_empty() {
        return Err(CiOpsError::new(
            "unconfirmed",
            format!(
                "Inspect {key}. Reconcile active checks {}.",
                pending.join(", ")
            ),
        ));
    }
    Ok(checks
        .iter()
        .filter(|c| c.get("state").and_then(Value::as_str) == Some("cancelled"))
        .filter_map(|c| c.get("run_id").and_then(Value::as_str).map(str::to_owned))
        .collect())
}

pub fn report_preview(
    pin: &Value,
    verify: &mut dyn FnMut() -> CiResult<String>,
    github: &mut dyn PrepareGithubApi,
    state: &Path,
    repo_dir: &Path,
) -> CiResult<i64> {
    ensure_private_dir(state)?;
    crate::event::validate_shadow_pin(pin)?;
    let pr_num = pin["pr"].as_i64().unwrap();
    let pr = github
        .call(&format!("pulls/{pr_num}"), None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "PR missing"))?;
    check_pull(pin, &pr)?;
    let base = pin["base"].as_str().unwrap();
    live_main(github, base)?;
    let head = pin["head"].as_str().unwrap();
    let commit = github
        .call(&format!("git/commits/{head}"), None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "commit missing"))?;
    if commit["sha"].as_str() != Some(head) || commit["tree"]["sha"] != pin["tree"] {
        return Err(CiOpsError::new("refused", "commit tree mismatch"));
    }
    let releases = github_paginated(github, "releases", 100, 50)?;
    verify_local_repo_objects(repo_dir, base, head, &releases)?;

    let identity = canonical_json_sha256(pin)?;
    let name = format!("Tix shadow preview {}", &identity[..24]);
    let query: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("check_name", &name)
        .append_pair("filter", "all")
        .append_pair("per_page", "100")
        .finish();
    let listing = github
        .call(
            &format!("commits/{head}/check-runs?{query}"),
            None,
            "GET",
            false,
            false,
        )?
        .ok_or_else(|| CiOpsError::new("refused", "check-runs listing missing"))?;
    let rows = listing
        .get("check_runs")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "check_runs missing"))?;
    if listing.get("total_count").and_then(Value::as_u64) != Some(rows.len() as u64)
        || rows.len() > 1
    {
        return Err(CiOpsError::new("refused", "unexpected check_runs count"));
    }
    let mut outcome = verify()?;
    if !matches!(outcome.as_str(), "passed" | "failed") {
        return Err(CiOpsError::new("refused", "invalid verify outcome"));
    }
    let pr_valid = match validate_preview_offline(
        pin["repository"].as_str().unwrap(),
        base,
        head,
        &pr,
        &releases,
        repo_dir,
        Some(base),
        None,
    ) {
        Ok(_) => true,
        Err(e) if e.code == "refused" => false,
        Err(e) => return Err(e),
    };
    if !pr_valid {
        outcome = "failed".to_owned();
    }
    let summary = if pr_valid {
        "Informational Tix release-preview receipt for this commit."
    } else {
        "Informational Tix release-preview receipt for this commit; live PR validation failed."
    };
    let body = json!({
        "name": name,
        "external_id": identity,
        "head_sha": head,
        "status": "completed",
        "conclusion": "neutral",
        "output": {
            "title": format!("Shadow preview {outcome}"),
            "summary": summary,
        },
    });
    let pr_after = github
        .call(&format!("pulls/{pr_num}"), None, "GET", false, false)?
        .ok_or_else(|| CiOpsError::new("refused", "PR missing after verify"))?;
    check_pull(pin, &pr_after)?;
    live_main(github, base)?;
    if has_phase_release_label(&pr_after)? != has_phase_release_label(&pr)? {
        return Err(CiOpsError::new("refused", "PR label changed during report"));
    }
    let result = if let Some(existing) = rows.first() {
        existing.clone()
    } else {
        reserve_marker(state, &format!("preview-{identity}"))?;
        validate_prepare_request("POST", "check-runs", Some(&body))?;
        github
            .call("check-runs", Some(&body), "POST", false, false)?
            .ok_or_else(|| CiOpsError::new("refused", "check-run POST failed"))?
    };
    if result["app"]["id"].as_i64() != pin["app"].as_i64()
        || result["name"] != body["name"]
        || result["external_id"] != body["external_id"]
        || result["head_sha"] != body["head_sha"]
        || result["status"] != body["status"]
        || result["conclusion"] != body["conclusion"]
        || result["output"]["title"] != body["output"]["title"]
        || result["output"]["summary"] != body["output"]["summary"]
    {
        return Err(CiOpsError::new("refused", "check-run response mismatch"));
    }
    result["id"]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or_else(|| CiOpsError::new("refused", "invalid check-run id"))
}

pub fn default_repo_root() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd
        .join(".github/scripts/fixtures/phase-v1.36.0.bundle")
        .is_file()
    {
        return cwd;
    }
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent);
    if let Some(root) = manifest_root
        && root
            .join(".github/scripts/fixtures/phase-v1.36.0.bundle")
            .is_file()
    {
        return root.to_path_buf();
    }
    cwd
}

fn clone_fixture_bundle(bundle_path: &Path, dest_dir: &Path) -> CiResult<()> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".into(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
    );
    env.insert("LANG".into(), "C".into());
    env.insert("LC_ALL".into(), "C".into());
    env.insert("TZ".into(), "UTC".into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    let args = vec![
        "clone".to_owned(),
        "--quiet".to_owned(),
        bundle_path.to_string_lossy().into_owned(),
        dest_dir.to_string_lossy().into_owned(),
    ];
    let out = run_with_deadline(
        "git",
        &args,
        &ProcessOptions {
            env: Some(&env),
            clear_env: true,
            timeout: Duration::from_secs(60),
            ..Default::default()
        },
        None,
    )?;
    if out.status != 0 || out.timed_out {
        return Err(CiOpsError::new(
            "refused",
            "git clone fixture bundle failed",
        ));
    }
    Ok(())
}

/// Real offline self-check cloning `phase-v1.36.0.bundle` and verifying notes
/// computation or preview PR validation (replacing the echo stub).
pub fn prepare_self_check(
    repo_root: &Path,
    mode: &str,
    phase_release_label: Option<bool>,
) -> CiResult<Value> {
    if !matches!(mode, "prepare" | "preview") {
        return Err(CiOpsError::new("refused", "unknown self-check mode"));
    }
    let fixtures_dir = repo_root.join(".github/scripts/fixtures");
    let fixture_path = fixtures_dir.join("phase-v1.36.0.json");
    let bundle_path = fixtures_dir.join("phase-v1.36.0.bundle");
    let raw = fs::read_to_string(&fixture_path)
        .map_err(|_| CiOpsError::new("refused", "missing phase-v1.36.0.json fixture"))?;
    let evidence = parse_unique_json(&raw)?;
    if mode == "preview"
        && let Some(expected_label) = phase_release_label
        && expected_label != has_phase_release_label(&evidence["pull"])?
    {
        return Err(CiOpsError::new(
            "refused",
            "phase-release-label does not match fixture PR",
        ));
    }
    let scratch = tempfile::tempdir()?;
    let repo_dir = scratch.path().join("repo");
    clone_fixture_bundle(&bundle_path, &repo_dir)?;
    let repo = evidence["repository"].as_str().unwrap_or("");
    let base = evidence["pull"]["base"]["sha"].as_str().unwrap_or("");
    let prev_tag = evidence["previous"]["tag"].as_str().unwrap_or("");
    let releases = vec![json!({
        "tag_name": prev_tag,
        "draft": false,
        "prerelease": false,
    })];
    if mode == "prepare" {
        let info = compute_notes(repo, base, &releases, &repo_dir, false)?;
        let expected_tag = evidence["release"]["tag_name"].as_str().unwrap_or("");
        let expected_sha = evidence["notes_sha256"].as_str().unwrap_or("");
        if info["tag"].as_str() != Some(expected_tag)
            || info["notes_sha256"].as_str() != Some(expected_sha)
        {
            return Err(CiOpsError::new(
                "refused",
                "fixture prepare self-check digest or tag mismatch",
            ));
        }
        return Ok(json!({
            "ok": true,
            "mode": "prepare",
            "tag": info["tag"],
            "notes_sha256": info["notes_sha256"],
        }));
    }

    let expected_tag = evidence["release"]["tag_name"].as_str().unwrap_or("");
    if !matches_release_notes_path(&format!("releases/{expected_tag}.md"))
        || matches_release_notes_path("README.md")
    {
        return Err(CiOpsError::new(
            "refused",
            "notes path matcher self-check failed",
        ));
    }
    let head_bytes = fs::read(fixtures_dir.join("phase-v1.36.0-head.txt"))?;
    let objects = scratch.path().join("objects");
    fs::create_dir(&objects)?;
    let alt_objects = git_output(
        &repo_dir,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
        None,
        None,
    )?;
    let git_dir = git_output(&repo_dir, &["rev-parse", "--absolute-git-dir"], None, None)?;
    let mut extra = BTreeMap::new();
    extra.insert("GIT_DIR".into(), git_dir);
    extra.insert(
        "GIT_OBJECT_DIRECTORY".into(),
        objects.to_string_lossy().into_owned(),
    );
    extra.insert("GIT_ALTERNATE_OBJECT_DIRECTORIES".into(), alt_objects);
    let head = git_output(
        &repo_dir,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        Some(&head_bytes),
        Some(&extra),
    )?;
    if head != evidence["pull"]["head"]["sha"].as_str().unwrap_or("") {
        return Err(CiOpsError::new(
            "refused",
            "fixture head commit SHA mismatch",
        ));
    }
    let mut pull = evidence["pull"].clone();
    pull["state"] = Value::String("open".into());
    pull["head"]["repo"] = json!({ "id": 1481722192, "full_name": repo });
    pull["base"]["repo"] = json!({ "id": 1481722192, "full_name": repo });

    // Run validate_preview_offline with the temp object store visible via env.
    // Note: keep env scoped by calling validate_preview_offline inside a helper
    // that passes extra object dirs directly without mutating process globals.
    let checked = validate_preview_offline_with_env(
        repo,
        base,
        &head,
        &pull,
        &releases,
        &repo_dir,
        Some(base),
        &extra,
    )?;
    Ok(json!({
        "ok": true,
        "mode": "preview",
        "tag": checked["tag"],
        "number": checked["number"],
    }))
}

#[allow(clippy::too_many_arguments)]
fn validate_preview_offline_with_env(
    repo: &str,
    base: &str,
    tip: &str,
    pull: &Value,
    releases: &[Value],
    repo_dir: &Path,
    live_main: Option<&str>,
    extra: &BTreeMap<String, String>,
) -> CiResult<Value> {
    let run_out = |args: &[&str]| git_output(repo_dir, args, None, Some(extra));
    let run_bytes = |args: &[&str]| git_bytes_with(repo_dir, args, None, Some(extra));
    if pull.get("state").and_then(Value::as_str) != Some("open") {
        return Err(CiOpsError::new("refused", "pull request is not open"));
    }
    if live_main.is_some_and(|m| m != base) {
        return Err(CiOpsError::new("refused", "stale base"));
    }
    let _ = run_out(&["merge-base", "--is-ancestor", base, tip])?;
    let info = compute_notes(repo, base, releases, repo_dir, false)?;
    let tag = info["tag"].as_str().unwrap();
    let notes_path = info["notes_path"].as_str().unwrap();
    let expected_bytes = info["notes"].as_str().unwrap().as_bytes();
    if pull["head"]["ref"].as_str() != Some(&format!("release/{tag}"))
        || !has_phase_release_label(pull)?
    {
        return Err(CiOpsError::new("refused", "head ref or label mismatch"));
    }
    let diff = String::from_utf8(run_bytes(&[
        "diff",
        "--no-renames",
        "--name-status",
        "-z",
        base,
        tip,
    ])?)
    .map_err(|_| CiOpsError::new("refused", "diff not UTF-8"))?;
    let tokens: Vec<&str> = diff.split('\0').collect();
    let mut i = 0;
    let mut files = Vec::new();
    while i < tokens.len() && !tokens[i].is_empty() {
        if tokens[i].starts_with('R') || tokens[i].starts_with('C') {
            return Err(CiOpsError::new("refused", "rename/copy forbidden"));
        }
        i += 1;
        files.push(tokens[i]);
        i += 1;
    }
    if !files.contains(&notes_path)
        || files
            .iter()
            .any(|p| *p != notes_path && !(p.starts_with("docs/ontology/") && p.ends_with(".ttl")))
    {
        return Err(CiOpsError::new("refused", "unexpected files in preview PR"));
    }
    let ls = String::from_utf8(run_bytes(&["ls-tree", "-z", tip, "--", notes_path])?)
        .map_err(|_| CiOpsError::new("refused", "ls-tree not UTF-8"))?;
    let entries: Vec<&str> = ls.split('\0').filter(|s| !s.is_empty()).collect();
    if entries.len() != 1
        || !entries[0].starts_with("100644 blob ")
        || !entries[0].ends_with(&format!("\t{notes_path}"))
    {
        return Err(CiOpsError::new(
            "refused",
            "notes must be regular 100644 blob",
        ));
    }
    let spec = format!("{tip}:{notes_path}");
    if run_bytes(&["cat-file", "blob", &spec])? != expected_bytes {
        return Err(CiOpsError::new("refused", "notes content mismatch"));
    }
    Ok(json!({
        "tag": tag,
        "number": pull["number"],
        "notes_path": notes_path,
        "notes_sha256": info["notes_sha256"],
    }))
}
