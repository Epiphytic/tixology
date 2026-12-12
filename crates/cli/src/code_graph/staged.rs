//! Read the effective index at the caller's cwd, without checkout filters.

use super::{
    Files, Mode, OUTPUT, Path, REVIEWED_LINKS, Result, bounds, contextual, index_rows, links,
    manifest, source_path, symbols, turtle_path,
};
use std::{
    collections::BTreeSet,
    fs,
    io::{Seek, Write},
    process::{Command, Stdio},
};

const SOURCE_BYTES: usize = 16 * 1024 * 1024;
const TOTAL_BYTES: usize = 256 * 1024 * 1024;
const SPEC: &str = "docs/ontology/specification";

struct Index<'a>(&'a Path);

impl Index<'_> {
    fn git(&self, args: &[&str], input: Stdio) -> Result<Vec<u8>> {
        let mut cmd = Command::new("git");
        // Git can change directories internally before it opens the index.
        // Resolve hook-relative paths at the caller's cwd first.
        cmd.current_dir(self.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .args(["-c", "core.fsmonitor=false", "-c", "protocol.allow=never"])
            .args(args)
            .stdin(input);
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
        ] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, self.0.join(value));
            }
        }
        if let Some(alternates) = std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES") {
            cmd.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alternates);
        }
        super::command(&mut cmd, "staged Git").map(|output| output.stdout)
    }

    fn snapshot(&self, empty_tree: &str) -> Result<Snapshot> {
        let rows = self.git(
            &["ls-files", "--stage", "--full-name", "-z", "--", ":/"],
            Stdio::null(),
        )?;
        let diff = |flag| {
            self.git(
                &[
                    "diff-index",
                    "--cached",
                    "--raw",
                    "-z",
                    "--no-renames",
                    "--no-ext-diff",
                    "--no-textconv",
                    flag,
                    empty_tree,
                    "--",
                    ":/",
                ],
                Stdio::null(),
            )
        };
        // Against the empty tree each raw record is a header and one path.
        // Git emits the same stage row for intent-to-add and a staged empty blob.
        let visible = diff("--ita-visible-in-index")?;
        let invisible = diff("--ita-invisible-in-index")?;
        let paths = |bytes: Vec<u8>| {
            bytes
                .split(|b| *b == 0)
                .skip(1)
                .step_by(2)
                .filter(|path| !path.is_empty())
                .map(<[u8]>::to_vec)
                .collect::<BTreeSet<_>>()
        };
        let visible = paths(visible);
        let invisible = paths(invisible);
        let intent = visible.difference(&invisible).cloned().collect();
        Ok(Snapshot { rows, intent })
    }

    fn batch(&self, flag: &str, entries: &[Entry<'_>]) -> Result<Vec<u8>> {
        // A file-backed stdin avoids deadlocking on a large response while writing requests.
        let mut requests = tempfile::tempfile().map_err(|e| contextual(e, "batch request file"))?;
        for record in entries {
            writeln!(requests, "{}", record.oid).map_err(|e| contextual(e, record.path))?;
        }
        requests
            .rewind()
            .map_err(|e| contextual(e, "batch request file"))?;
        self.git(&["cat-file", flag], requests.into())
    }
}

#[derive(PartialEq, Eq)]
struct Snapshot {
    rows: Vec<u8>,
    intent: BTreeSet<Vec<u8>>,
}

struct Entry<'a> {
    path: &'a str,
    oid: &'a str,
    source: bool,
    limit: usize,
    size: usize,
}

fn limit(path: &str, source: bool, limits: bounds::Limits) -> Option<usize> {
    if source && path != REVIEWED_LINKS {
        Some(SOURCE_BYTES)
    } else if let Some(relative) = path.strip_prefix(OUTPUT).and_then(|p| p.strip_prefix('/')) {
        if manifest::manifest_path(relative) {
            Some(manifest::NODE_BYTES)
        } else if turtle_path(relative) {
            Some(limits.bytes)
        } else {
            None // Rejected as foreign when enumerating staged output below.
        }
    } else {
        (path == REVIEWED_LINKS
            || path
                .strip_prefix(SPEC)
                .is_some_and(|p| p == ".ttl" || p.starts_with('/') && p.ends_with(".ttl")))
        .then_some(links::INPUT_BYTES)
    }
}

impl Snapshot {
    fn entries(&self, limits: bounds::Limits) -> Result<Vec<Entry<'_>>> {
        let mut entries = Vec::new();
        for row in index_rows(&self.rows) {
            let (header, raw) = row?;
            let source = source_path(raw);
            if !source
                && !raw.starts_with(b"docs/ontology/code/")
                && !raw.starts_with(b"docs/ontology/specification")
            {
                continue;
            }
            let path = std::str::from_utf8(raw).map_err(|e| contextual(e, "staged path"))?;
            let Some(limit) = limit(path, source, limits) else {
                if path.starts_with("docs/ontology/code/") {
                    return Err(format!("foreign staged output {path}"));
                }
                continue;
            };
            if path
                .split('/')
                .any(|part| part.eq_ignore_ascii_case(".git"))
            {
                return Err(format!("unsafe staged path {path}"));
            }
            symbols::SourceFile::new(path, Some(b"")).map_err(|e| format!("{path}: {e:?}"))?;
            let header = std::str::from_utf8(header).map_err(|e| contextual(e, path))?;
            let (mode, tail) = header.split_once(' ').ok_or("invalid staged mode")?;
            let (oid, stage) = tail
                .split_once(' ')
                .ok_or("invalid staged object or stage")?;
            if stage != "0" {
                return Err(format!("conflicted staged entry {path}"));
            }
            if !matches!(mode, "100644" | "100755") {
                return Err(format!("non-regular staged entry {path}: {mode}"));
            }
            if self.intent.contains(raw) {
                return Err(format!("intent-to-add staged entry {path}"));
            }
            if !matches!(oid.len(), 40 | 64)
                || !oid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(format!("invalid staged blob ID for {path}"));
            }
            entries.push(Entry {
                path,
                oid,
                source,
                limit,
                size: 0,
            });
        }
        Ok(entries)
    }
}

fn blob_size(header: &[u8], entry: &Entry<'_>) -> Result<usize> {
    let mut fields = std::str::from_utf8(header)
        .map_err(|e| contextual(e, entry.path))?
        .split(' ');
    if fields.next() != Some(entry.oid) || fields.next() != Some("blob") {
        return Err(format!(
            "missing or non-blob staged object for {}",
            entry.path
        ));
    }
    fields
        .next()
        .and_then(|n| n.parse().ok())
        .filter(|_| fields.next().is_none())
        .ok_or_else(|| format!("invalid staged blob size for {}", entry.path))
}

fn load(index: &Index<'_>, mut entries: &mut [Entry<'_>], tree: &Path) -> Result<Files> {
    let metadata = index.batch("--batch-check", entries)?;
    let mut headers = metadata.split(|b| *b == b'\n');
    let mut total = 0usize;
    for entry in &mut *entries {
        entry.size = blob_size(headers.next().ok_or("missing staged blob metadata")?, entry)?;
        if entry.size > entry.limit {
            return Err(format!("staged blob byte limit exceeded: {}", entry.path));
        }
        total = total
            .checked_add(entry.size)
            .filter(|n| *n <= TOTAL_BYTES)
            .ok_or("total staged blob byte limit exceeded")?;
    }
    if headers.next() != Some(b"") || headers.next().is_some() {
        return Err("extra staged blob metadata".into());
    }
    let mut files = Files::new();
    while !entries.is_empty() {
        let mut remaining = SOURCE_BYTES;
        let count = entries
            .iter()
            .take(128)
            .take_while(|e| {
                if e.size > remaining {
                    return false;
                }
                remaining -= e.size;
                true
            })
            .count();
        let (batch, rest) = entries.split_at_mut(count);
        let raw = index.batch("--batch", batch)?;
        let mut input = raw.as_slice();
        for entry in batch {
            let end = input
                .iter()
                .position(|b| *b == b'\n')
                .ok_or("missing staged blob header")?;
            if blob_size(&input[..end], entry)? != entry.size {
                return Err(format!("staged blob size changed: {}", entry.path));
            }
            let body = &input[end + 1..];
            if body.get(entry.size) != Some(&b'\n') {
                return Err(format!("truncated staged blob: {}", entry.path));
            }
            let data = &body[..entry.size];
            input = &body[entry.size + 1..];
            if entry.source {
                symbols::SourceFile::new(entry.path, Some(data))
                    .map_err(|e| format!("{}: {e:?}", entry.path))?;
                if files.insert(entry.path.to_owned(), data.to_vec()).is_some() {
                    return Err(format!("duplicate staged source {}", entry.path));
                }
            } else {
                materialize(tree, entry.path, data).map_err(|e| contextual(e, entry.path))?;
            }
        }
        if !input.is_empty() {
            return Err("unexpected staged blob data".into());
        }
        entries = rest;
    }
    Ok(files)
}

fn materialize(tree: &Path, relative: &str, data: &[u8]) -> std::io::Result<()> {
    let path = tree.join(relative);
    fs::create_dir_all(path.parent().unwrap())?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}

pub(super) fn check(cwd: &Path, analyzer: &Path, limits: bounds::Limits) -> Result<String> {
    let index = Index(cwd);
    let raw = index.git(&["hash-object", "-t", "tree", "--stdin"], Stdio::null())?;
    let empty = std::str::from_utf8(&raw)
        .map_err(|e| contextual(e, "Git empty tree ID"))?
        .trim();
    let captured = index.snapshot(empty)?;
    let result = (|| {
        let tree = tempfile::tempdir().map_err(|e| contextual(e, "staged code index scratch"))?;
        let files = load(&index, &mut captured.entries(limits)?, tree.path())?;
        super::compare(tree.path(), Mode::Check, analyzer, limits, &files)
    })();
    if index.snapshot(empty)? != captured {
        return Err("Git index changed during staged code check; retry".into());
    }
    result
}
