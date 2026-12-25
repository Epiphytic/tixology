//! Incremental worktree-local cache and dirty-hint tracking for native hosts.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    extract::{Language, SearchRecord, attach_capability_links, extract_file},
    rank::{QueryOptions, SearchResponse, SearchStatus, search_records_detailed},
    tokenize::is_valid_repo_path,
};

const CACHE_VERSION: u8 = 3;
const CACHE_SCHEMA_VERSION: u8 = 4;
const CACHE_FILE: &str = "tix-code-search-live-v1.cache";
const DIRTY_DIR: &str = "tix-code-index";
const DIRTY_FILE: &str = "dirty";
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EXCERPT_LINES: usize = 8;
const MAX_EXCERPT_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatus {
    pub present: bool,
    pub indexed_files: usize,
    pub indexed_records: usize,
    pub dirty_hints: Vec<String>,
    pub cache_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileStamp {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedFile {
    stamp: FileStamp,
    records: Vec<SearchRecord>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LiveCache {
    version: u8,
    files: BTreeMap<String, CachedFile>,
}

impl LiveCache {
    fn load(path: &Path) -> Option<Self> {
        let bytes = fs::read(path).ok()?;
        let cache: Self = serde_json::from_slice(&bytes).ok()?;
        (cache.version == CACHE_SCHEMA_VERSION).then_some(cache)
    }

    fn save(&self, git_dir: &Path, target: &Path) -> io::Result<()> {
        let data = serde_json::to_vec(self).map_err(io::Error::other)?;
        let temp_name = format!("{CACHE_FILE}.tmp.{}", std::process::id());
        let temp_path = git_dir.join(temp_name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temp_path)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, target)?;
        Ok(())
    }
}

fn git_output(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .args([
            "--no-optional-locks",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
        ])
        .args(args);
    for (k, _) in std::env::vars_os() {
        if k.as_encoded_bytes().starts_with(b"GIT_") {
            cmd.env_remove(k);
        }
    }
    let output = cmd.output().map_err(|e| format!("git error: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

pub(crate) fn git_root_and_dir(checkout: &Path) -> Result<(PathBuf, PathBuf), String> {
    let raw = git_output(
        checkout,
        &[
            "rev-parse",
            "--show-toplevel",
            "--path-format=absolute",
            "--git-dir",
        ],
    )?;
    let text = String::from_utf8(raw).map_err(|e| format!("invalid git path: {e}"))?;
    let mut lines = text.lines();
    let root = lines
        .next()
        .ok_or_else(|| "missing git toplevel".to_owned())?;
    let git_dir = lines.next().ok_or_else(|| "missing git dir".to_owned())?;
    Ok((PathBuf::from(root), PathBuf::from(git_dir)))
}

fn stat_key(meta: &fs::Metadata) -> (u64, i64, i64, i64, i64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
            .unwrap_or((0, 0));
        (meta.len(), mtime.0, mtime.1, 0, 0)
    }
}

fn tracked_files(root: &Path) -> Result<BTreeSet<String>, String> {
    let raw = git_output(root, &["ls-files", "-z"])?;
    let mut files = BTreeSet::new();
    for entry in raw.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let Ok(path) = std::str::from_utf8(entry) else {
            continue;
        };
        if path.starts_with("docs/ontology/code/") || !is_valid_repo_path(path) {
            continue;
        }
        if Language::from_path(path).is_some() {
            files.insert(path.to_owned());
        }
    }
    Ok(files)
}

fn same_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && before.mtime_nsec() == after.mtime_nsec()
    }
    #[cfg(not(unix))]
    {
        before.len() == after.len() && before.modified().ok() == after.modified().ok()
    }
}

fn safe_path(root: &Path, rel: &str) -> Option<(PathBuf, fs::Metadata)> {
    if !is_valid_repo_path(rel) {
        return None;
    }
    let mut cur = root.to_path_buf();
    let mut components = rel.split('/').peekable();
    while let Some(part) = components.next() {
        cur.push(part);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if components.peek().is_none() {
            if !meta.is_file() {
                return None;
            }
            return Some((cur, meta));
        } else if !meta.is_dir() {
            return None;
        }
    }
    None
}

fn safe_read_file(root: &Path, rel: &str, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let (full, expected_meta) = safe_path(root, rel)?;
    if expected_meta.len() > max_bytes {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&full).ok()?;
    let before = file.metadata().ok()?;
    if !before.is_file() || !same_file(&expected_meta, &before) {
        return None;
    }
    let mut bytes = Vec::new();
    let mut capped = Read::take(&file, max_bytes.saturating_add(1));
    capped.read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    let after = file.metadata().ok()?;
    let actual = fs::symlink_metadata(&full).ok()?;
    if !same_file(&before, &after) || !same_file(&before, &actual) {
        return None;
    }
    Some(bytes)
}

fn read_excerpt(root: &Path, path: &str, line: usize, end_line: usize) -> Option<String> {
    let bytes = safe_read_file(root, path, MAX_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let start_idx = line.saturating_sub(1);
    let count = end_line
        .saturating_sub(line)
        .saturating_add(1)
        .clamp(1, MAX_EXCERPT_LINES);
    let snippet = text
        .lines()
        .skip(start_idx)
        .take(count)
        .collect::<Vec<_>>()
        .join("\n");
    if snippet.len() <= MAX_EXCERPT_BYTES {
        Some(snippet)
    } else {
        let end = snippet.floor_char_boundary(MAX_EXCERPT_BYTES);
        Some(format!("{}…", &snippet[..end]))
    }
}

/// Search a Git checkout live, indexing dirty/staged working-tree bytes incrementally.
pub fn search_workspace(checkout: &Path, options: &QueryOptions) -> SearchResponse {
    search_workspace_detailed(checkout, options).0
}

/// Search a Git checkout live and also report whether soft-AND fallback was used.
pub fn search_workspace_detailed(
    checkout: &Path,
    options: &QueryOptions,
) -> (SearchResponse, bool) {
    let started = Instant::now();
    let (root, git_dir) = match git_root_and_dir(checkout) {
        Ok(pair) => pair,
        Err(reason) => {
            return (
                SearchResponse {
                    version: CACHE_VERSION,
                    status: SearchStatus::Unavailable,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    indexed_files: 0,
                    reparsed_files: 0,
                    total_matches: 0,
                    results: Vec::new(),
                    reason: Some(reason),
                },
                false,
            );
        }
    };
    let paths = match tracked_files(&root) {
        Ok(paths) => paths,
        Err(reason) => {
            return (
                SearchResponse {
                    version: CACHE_VERSION,
                    status: SearchStatus::Unavailable,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    indexed_files: 0,
                    reparsed_files: 0,
                    total_matches: 0,
                    results: Vec::new(),
                    reason: Some(reason),
                },
                false,
            );
        }
    };
    let cache_path = git_dir.join(CACHE_FILE);
    let mut cache = LiveCache::load(&cache_path).unwrap_or(LiveCache {
        version: CACHE_SCHEMA_VERSION,
        files: BTreeMap::new(),
    });
    let prev_count = cache.files.len();
    cache.files.retain(|k, _| paths.contains(k));
    let mut changed = cache.files.len() != prev_count;
    let mut reparsed_files = 0usize;

    for rel in &paths {
        let Some((_full, meta)) = safe_path(&root, rel) else {
            if cache.files.remove(rel).is_some() {
                changed = true;
            }
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            if cache.files.remove(rel).is_some() {
                changed = true;
            }
            continue;
        }
        let (len, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) = stat_key(&meta);
        let reusable = cache.files.get(rel).is_some_and(|entry| {
            entry.stamp.len == len
                && entry.stamp.mtime_sec == mtime_sec
                && entry.stamp.mtime_nsec == mtime_nsec
                && entry.stamp.ctime_sec == ctime_sec
                && entry.stamp.ctime_nsec == ctime_nsec
                && ctime_nsec != 0
        });
        if reusable {
            continue;
        }
        let Some(bytes) = safe_read_file(&root, rel, MAX_FILE_BYTES) else {
            if cache.files.remove(rel).is_some() {
                changed = true;
            }
            continue;
        };
        let digest = hex::encode(Sha256::digest(&bytes));
        if cache
            .files
            .get(rel)
            .is_some_and(|entry| entry.stamp.sha256 == digest)
        {
            if let Some(entry) = cache.files.get_mut(rel) {
                entry.stamp = FileStamp {
                    len,
                    mtime_sec,
                    mtime_nsec,
                    ctime_sec,
                    ctime_nsec,
                    sha256: digest,
                };
                changed = true;
            }
            continue;
        }
        let Ok(content) = std::str::from_utf8(&bytes) else {
            if cache.files.remove(rel).is_some() {
                changed = true;
            }
            continue;
        };
        let records = extract_file(rel, content);
        cache.files.insert(
            rel.clone(),
            CachedFile {
                stamp: FileStamp {
                    len,
                    mtime_sec,
                    mtime_nsec,
                    ctime_sec,
                    ctime_nsec,
                    sha256: digest,
                },
                records,
            },
        );
        reparsed_files += 1;
        changed = true;
    }

    let indexed_files = cache.files.len();
    let mut all_records: Vec<SearchRecord> = cache
        .files
        .values()
        .flat_map(|entry| entry.records.iter().cloned())
        .collect();
    attach_capability_links(&mut all_records);

    let detailed = search_records_detailed(&all_records, options);
    let mut results = detailed.hits;
    let total_matches = detailed.total_matches;
    if options.excerpt {
        for hit in &mut results {
            hit.excerpt = read_excerpt(&root, &hit.path, hit.line, hit.end_line);
        }
    }
    let saved = !changed || cache.save(&git_dir, &cache_path).is_ok();
    if saved {
        let _ = fs::remove_file(git_dir.join(DIRTY_DIR).join(DIRTY_FILE));
    }

    (
        SearchResponse {
            version: CACHE_VERSION,
            status: SearchStatus::Current,
            elapsed_ms: started.elapsed().as_millis() as u64,
            indexed_files,
            reparsed_files,
            total_matches,
            results,
            reason: None,
        },
        detailed.used_soft_fallback,
    )
}

/// Record advisory edited paths into the private per-worktree dirty log.
pub fn record_dirty_paths(checkout: &Path, paths: &[String]) -> Result<usize, String> {
    let (_root, git_dir) = git_root_and_dir(checkout)?;
    let dir = git_dir.join(DIRTY_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("create dirty dir: {e}"))?;
    let dirty_path = dir.join(DIRTY_FILE);
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&dirty_path)
        .map_err(|e| format!("open dirty log: {e}"))?;
    let mut written = 0usize;
    for path in paths {
        let rel = path.strip_prefix("./").unwrap_or(path);
        if is_valid_repo_path(rel) && Language::from_path(rel).is_some() {
            let line = serde_json::to_string(rel).map_err(|e| e.to_string())?;
            writeln!(file, "{line}").map_err(|e| format!("write dirty log: {e}"))?;
            written += 1;
        }
    }
    Ok(written)
}

/// Inspect the local incremental search cache without rebuilding it.
pub fn cache_status(checkout: &Path) -> Result<CacheStatus, String> {
    let (_root, git_dir) = git_root_and_dir(checkout)?;
    let cache_path = git_dir.join(CACHE_FILE);
    let cache = LiveCache::load(&cache_path);
    let (present, indexed_files, indexed_records) = match &cache {
        Some(c) => (
            true,
            c.files.len(),
            c.files.values().map(|f| f.records.len()).sum(),
        ),
        None => (false, 0, 0),
    };
    let dirty_path = git_dir.join(DIRTY_DIR).join(DIRTY_FILE);
    let dirty_hints = fs::read_to_string(dirty_path)
        .ok()
        .map(|text| {
            text.lines()
                .filter_map(|line| serde_json::from_str::<String>(line).ok())
                .collect()
        })
        .unwrap_or_default();
    Ok(CacheStatus {
        present,
        indexed_files,
        indexed_records,
        dirty_hints,
        cache_path: cache_path.display().to_string(),
    })
}
