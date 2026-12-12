//! Publish one complete generation with a same-filesystem directory exchange.

use super::{
    Mode, Modules, Path, Result, STAMP, bounds, contextual, git, links, manifest, render, tracked,
    turtle_path,
};
use rustix::fs::{self as at, AtFlags, Dir, Mode as Perm, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

const CAPSULE: &str = ".tix-code-refresh";
const NEW: &str = "generation";
const JOURNAL: &str = "receipt.json";
const DIR: OFlags = OFlags::DIRECTORY.union(OFlags::RDONLY);
const SAFE: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

fn err(e: impl std::fmt::Display) -> String {
    contextual(e, "atomic code output")
}

fn open(dir: &File, name: &str, flags: OFlags) -> Result<File> {
    at::openat(dir, name, flags | SAFE, Perm::empty())
        .map(File::from)
        .map_err(|e| contextual(e, name))
}

fn optional_dir(dir: &File, name: &str) -> Result<Option<File>> {
    match at::openat(dir, name, DIR | SAFE, Perm::empty()) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(contextual(e, name)),
    }
}

fn ensure_dir(dir: &File, name: &str) -> Result<File> {
    match at::mkdirat(dir, name, Perm::from_bits_truncate(0o755)) {
        Ok(()) => dir.sync_all().map_err(err)?,
        Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(contextual(e, name)),
    }
    open(dir, name, DIR)
}

fn names(dir: &File) -> Result<Vec<String>> {
    Dir::read_from(dir)
        .map_err(err)?
        .filter_map(|item| match item {
            Ok(entry) if matches!(entry.file_name().to_bytes(), b"." | b"..") => None,
            Ok(entry) => Some(entry.file_name().to_str().map(str::to_owned).map_err(err)),
            Err(e) => Some(Err(err(e))),
        })
        .collect()
}

fn id(file: &File) -> Result<(u64, u64)> {
    let meta = file.metadata().map_err(err)?;
    Ok((meta.dev(), meta.ino()))
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
struct Tree {
    id: (u64, u64),
    entries: BTreeMap<String, String>,
}

fn scan(parent: &File, name: &str) -> Result<Option<Tree>> {
    let Some(root) = optional_dir(parent, name)? else {
        return Ok(None);
    };
    let mut entries = BTreeMap::new();
    for leaf in names(&root)? {
        if super::LANGUAGES.contains(&leaf.as_str()) || leaf == manifest::DIR || leaf == links::DIR
        {
            let child = open(&root, &leaf, DIR)?;
            entries.insert(leaf.clone(), String::new());
            for file in names(&child)? {
                let relative = format!("{leaf}/{file}");
                entries.insert(relative.clone(), fingerprint(&child, &file, &relative)?);
            }
        } else {
            entries.insert(leaf.clone(), fingerprint(&root, &leaf, &leaf)?);
        }
    }
    Ok(Some(Tree {
        id: id(&root)?,
        entries,
    }))
}

fn fingerprint(dir: &File, name: &str, relative: &str) -> Result<String> {
    let stamp = if turtle_path(relative) {
        STAMP
    } else if manifest::manifest_path(relative) {
        manifest::STAMP
    } else {
        return Err(format!("foreign code output {relative}"));
    };
    let mut file = open(dir, name, OFlags::RDONLY)?;
    let before = file.metadata().map_err(err)?;
    let mut raw = vec![0; stamp.len()];
    if !before.is_file() || file.read_exact(&mut raw).is_err() || raw != stamp.as_bytes() {
        return Err(format!("foreign code output {relative}"));
    }
    let mut hash = Sha256::new();
    hash.update(&raw);
    io::copy(&mut file, &mut hash).map_err(err)?;
    let after = open(dir, name, OFlags::RDONLY)?.metadata().map_err(err)?;
    if !super::same_file(&before, &after) {
        return Err(format!("code output changed while reading {relative}"));
    }
    Ok(hex::encode(hash.finalize()))
}

fn expected(modules: &Modules) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    for (path, text) in modules {
        if let Some((directory, _)) = path.split_once('/') {
            entries.entry(directory.into()).or_default();
        }
        entries.insert(path.clone(), hex::encode(Sha256::digest(text)));
    }
    entries
}

#[derive(Serialize, Deserialize)]
struct Journal {
    version: u8,
    previous: Option<Tree>,
    staged: Tree,
}

fn write_file(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | SAFE;
    let mut file =
        File::from(at::openat(dir, name, flags, Perm::from_bits_truncate(0o600)).map_err(err)?);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(err)
}

fn prepare(
    parent: &File,
    old: Option<Tree>,
    entries: BTreeMap<String, String>,
    modules: &Modules,
) -> Result<Journal> {
    at::mkdirat(parent, CAPSULE, Perm::from_bits_truncate(0o700)).map_err(err)?;
    let capsule = open(parent, CAPSULE, DIR)?;
    let stage = ensure_dir(&capsule, NEW)?;
    let journal = Journal {
        version: 1,
        previous: old,
        staged: Tree {
            id: id(&stage)?,
            entries,
        },
    };
    write_file(
        &capsule,
        JOURNAL,
        &serde_json::to_vec(&journal).map_err(err)?,
    )?;
    capsule
        .sync_all()
        .and_then(|()| parent.sync_all())
        .map_err(err)?;
    for (path, text) in modules {
        if let Some((directory, file)) = path.split_once('/') {
            let child = ensure_dir(&stage, directory)?;
            write_file(&child, file, text.as_bytes())?;
            child.sync_all().map_err(err)?;
        } else {
            write_file(&stage, path, text.as_bytes())?;
        }
    }
    stage.sync_all().map_err(err)?;
    if scan(&capsule, NEW)?.as_ref() != Some(&journal.staged) {
        return Err("staged output changed".into());
    }
    Ok(journal)
}

fn clean(parent: &File) -> Result<()> {
    let Some(capsule) = optional_dir(parent, CAPSULE)? else {
        return Ok(());
    };
    let meta = capsule.metadata().map_err(err)?;
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || names(&capsule)?.iter().any(|p| p != JOURNAL && p != NEW)
    {
        return Err("unrecognized refresh directory".into());
    }
    let raw = open(&capsule, JOURNAL, OFlags::RDONLY)?;
    if !raw.metadata().map_err(err)?.is_file() {
        return Err("unrecognized refresh receipt".into());
    }
    let journal: Journal = serde_json::from_reader(raw).map_err(err)?;
    if journal.version != 1 {
        return Err("unrecognized refresh receipt".into());
    }
    if let Some(tree) = scan(&capsule, NEW)? {
        let owned = journal.previous.as_ref() == Some(&tree)
            || (tree.id == journal.staged.id
                && tree
                    .entries
                    .iter()
                    .all(|(path, sha)| journal.staged.entries.get(path) == Some(sha)));
        if !owned {
            return Err("retired or staging generation changed".into());
        }
        let generation = open(&capsule, NEW, DIR)?;
        for (path, hash) in &tree.entries {
            if hash.is_empty() {
                continue;
            }
            if let Some((directory, name)) = path.split_once('/') {
                at::unlinkat(&open(&generation, directory, DIR)?, name, AtFlags::empty())
                    .map_err(err)?;
            } else {
                at::unlinkat(&generation, path.as_str(), AtFlags::empty()).map_err(err)?;
            }
        }
        for (path, hash) in &tree.entries {
            if hash.is_empty() {
                at::unlinkat(&generation, path.as_str(), AtFlags::REMOVEDIR).map_err(err)?;
            }
        }
        at::unlinkat(&capsule, NEW, AtFlags::REMOVEDIR).map_err(err)?;
    }
    at::unlinkat(&capsule, JOURNAL, AtFlags::empty()).map_err(err)?;
    at::unlinkat(parent, CAPSULE, AtFlags::REMOVEDIR).map_err(err)?;
    parent.sync_all().map_err(err)
}

fn exchange(capsule: &File, parent: &File, replacing: bool) -> Result<()> {
    let staging = c"generation";
    let output = c"code";
    // Both descriptors name verified directories on the same filesystem.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            capsule.as_raw_fd(),
            staging.as_ptr(),
            parent.as_raw_fd(),
            output.as_ptr(),
            if replacing {
                libc::RENAME_EXCHANGE
            } else {
                libc::RENAME_NOREPLACE
            },
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            capsule.as_raw_fd(),
            staging.as_ptr(),
            parent.as_raw_fd(),
            output.as_ptr(),
            if replacing {
                libc::RENAME_SWAP
            } else {
                libc::RENAME_EXCL
            },
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(contextual(
            io::Error::last_os_error(),
            "atomic code directory publish",
        ))
    }
}

fn lock(root: &Path) -> Result<File> {
    let git_dir = git(root, &["rev-parse", "--absolute-git-dir"])?;
    let path = std::str::from_utf8(&git_dir)
        .map_err(err)?
        .trim_end_matches('\n');
    let dir = at::open(path, DIR | SAFE, Perm::empty()).map_err(err)?;
    let flags = OFlags::RDWR | OFlags::CREATE | SAFE;
    let lock = File::from(
        at::openat(
            dir,
            "tix-code-index-refresh.lock",
            flags,
            Perm::from_bits_truncate(0o600),
        )
        .map_err(err)?,
    );
    if !lock.metadata().map_err(err)?.is_file() {
        return Err("unsafe refresh lock".into());
    }
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => "refresh already in progress".into(),
        error => contextual(error, "refresh lock"),
    })?;
    Ok(lock)
}

fn parent(root: &File) -> Result<Option<File>> {
    optional_dir(root, "docs")?.map_or(Ok(None), |docs| optional_dir(&docs, "ontology"))
}

pub(super) fn refresh(
    root: &Path,
    analyzer: &Path,
    limits: bounds::Limits,
    before_exchange: impl FnOnce(),
) -> Result<String> {
    let _lock = lock(root)?;
    let dir = File::from(at::open(root, DIR | SAFE, Perm::empty()).map_err(err)?);
    let initial_parent = parent(&dir)?;
    let stage_path = root.join("docs/ontology").join(CAPSULE);
    let retain = |err| format!("{err}; inspect {}", stage_path.display());
    let old = if let Some(parent) = &initial_parent {
        clean(parent).map_err(retain)?;
        scan(parent, "code")?
    } else {
        None
    };
    if old
        .as_ref()
        .is_some_and(|tree| tree.entries.values().all(String::is_empty))
    {
        return Err("unowned empty code output directory".into());
    }
    let files = tracked(root)?;
    let spec = links::inputs(root, &files)?;
    let (modules, digest, partial) = render(&files, &spec, analyzer, limits, Mode::Refresh)?;
    let latest = expected(&modules);
    let parent_dir =
        initial_parent.map_or_else(|| ensure_dir(&ensure_dir(&dir, "docs")?, "ontology"), Ok)?;
    let validate = |old: Option<&Tree>| {
        if id(&dir)?
            != id(&File::from(
                at::open(root, DIR | SAFE, Perm::empty()).map_err(err)?,
            ))?
            || parent(&dir)?.as_ref().map(id).transpose()? != Some(id(&parent_dir)?)
            || scan(&parent_dir, "code")?.as_ref() != old
        {
            return Err("code output changed during refresh".into());
        }
        let fresh = tracked(root)?;
        if fresh != files || links::inputs(root, &fresh)? != spec {
            return Err("code index inputs changed during refresh".into());
        }
        Ok(())
    };
    if old.as_ref().is_some_and(|tree| tree.entries == latest) {
        validate(old.as_ref())?;
    } else {
        let journal = prepare(&parent_dir, old, latest, &modules).map_err(retain)?;
        let capsule = open(&parent_dir, CAPSULE, DIR).map_err(retain)?;
        if let Err(error) = validate(journal.previous.as_ref()) {
            clean(&parent_dir).map_err(retain)?;
            return Err(error);
        }
        before_exchange();
        exchange(&capsule, &parent_dir, journal.previous.is_some()).map_err(retain)?;
        capsule
            .sync_all()
            .and_then(|()| parent_dir.sync_all())
            .map_err(err)
            .map_err(retain)?;
        if scan(&parent_dir, "code").map_err(retain)?.as_ref() != Some(&journal.staged) {
            return Err(retain("published code output changed".into()));
        }
        clean(&parent_dir).map_err(retain)?;
    }
    if partial > 0 {
        eprintln!("partial Rust code coverage: {partial} issues");
    }
    Ok(digest)
}
