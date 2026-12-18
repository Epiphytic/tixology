use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path},
    process::Command,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result, process};

const FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Worktree {
    pub device: u64,
    pub inode: u64,
    pub head: String,
    pub dirty_digest: [u8; 32],
}

impl Worktree {
    pub fn capture(path: &Path) -> Result<Self> {
        if !path.is_absolute() || fs::canonicalize(path)?.as_os_str() != path.as_os_str() {
            return Err(Error::Recovery);
        }
        let metadata = fs::metadata(path)?;
        let head = git(path, &["rev-parse", "--verify", "HEAD"])?;
        let top = git(path, &["rev-parse", "--show-toplevel"])?;
        if top.strip_suffix(b"\n") != Some(path.as_os_str().as_bytes()) {
            return Err(Error::Recovery);
        }
        let head = std::str::from_utf8(&head)
            .map_err(|_| Error::Recovery)?
            .trim()
            .to_owned();
        if !matches!(head.len(), 40 | 64) || !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::Recovery);
        }
        let names = git(
            path,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-per-directory=.gitignore",
            ],
        )?;
        // Always include ignore files themselves, even when one of their
        // own patterns hides them from the non-ignored file listing.
        let ignores = git(
            path,
            &["ls-files", "-z", "--others", "--", ":(glob)**/.gitignore"],
        )?;
        let index = git(path, &["ls-files", "-z", "--stage"])?;
        let mut digest = Sha256::new();
        digest.update(b"tix-agent-worktree-v1\0");
        digest.update((index.len() as u64).to_le_bytes());
        digest.update(index);
        let mut remaining = FILE_BYTES;
        let mut seen = BTreeSet::new();
        for name in [&names, &ignores]
            .into_iter()
            .flat_map(|part| part.split(|byte| *byte == 0))
            .filter(|name| !name.is_empty() && seen.insert(*name))
        {
            digest.update((name.len() as u64).to_le_bytes());
            digest.update(name);
            let relative = Path::new(std::ffi::OsStr::from_bytes(name));
            if !relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
            {
                return Err(Error::Recovery);
            }
            let candidate = path.join(relative);
            if candidate.parent().is_none_or(|parent| {
                // Absent tracked directories are allowed if no existing parent
                // component redirects the lookup through a symlink.
                parent
                    .ancestors()
                    .take_while(|parent| *parent != path)
                    .any(|parent| fs::symlink_metadata(parent).is_ok_and(|info| !info.is_dir()))
            }) {
                return Err(Error::Recovery);
            }
            match fs::symlink_metadata(&candidate) {
                Ok(info) if info.is_file() => {
                    if info.len() > remaining {
                        return Err(Error::Recovery);
                    }
                    let file = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(&candidate)?;
                    let opened = file.metadata()?;
                    if !opened.is_file() || opened.dev() != info.dev() || opened.ino() != info.ino()
                    {
                        return Err(Error::Recovery);
                    }
                    let mut content = Vec::new();
                    file.take(info.len() + 1).read_to_end(&mut content)?;
                    if content.len() as u64 != info.len() {
                        return Err(Error::Recovery);
                    }
                    remaining -= info.len();
                    digest.update(b"file\0");
                    digest.update((info.mode() & 0o111).to_le_bytes());
                    digest.update(info.len().to_le_bytes());
                    digest.update(content);
                }
                Ok(info) if info.file_type().is_symlink() => {
                    let destination = fs::read_link(&candidate)?;
                    let destination = destination.as_os_str().as_bytes();
                    digest.update(b"link\0");
                    digest.update((destination.len() as u64).to_le_bytes());
                    digest.update(destination);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    digest.update(b"absent\0")
                }
                _ => return Err(Error::Recovery),
            }
        }
        if git(path, &["rev-parse", "--verify", "HEAD"])? != format!("{head}\n").as_bytes() {
            return Err(Error::Recovery);
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            head,
            dirty_digest: digest.finalize().into(),
        })
    }
}

fn git(path: &Path, args: &[&str]) -> Result<Vec<u8>> {
    process::call(
        Command::new("/usr/bin/git")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_TERMINAL_PROMPT", "0")
            .current_dir(path)
            .args([
                "--no-optional-locks",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.excludesFile=/dev/null",
            ])
            .args(args),
    )
    .map_err(|_| Error::Recovery)
}
