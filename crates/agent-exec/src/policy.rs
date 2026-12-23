use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub(crate) const MAX_FRAME: usize = 16 * 1024;
const MAX_DEFINITION: u64 = 64 * 1024;
const MAX_TEXT: usize = 2048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub command: String,
    pub operation: String,
    pub digest: String,
    pub payload: String,
}

impl Request {
    pub(crate) fn parse(frame: &[u8]) -> Result<Self> {
        let request: Self =
            serde_json::from_slice(frame).map_err(|_| Error("invalid request JSON"))?;
        if !identifier(&request.command)
            || !identifier(&request.operation)
            || request.payload.len() > MAX_TEXT
            || request.digest != format!("{:x}", Sha256::digest(&request.payload))
        {
            return Err(Error("invalid command envelope or payload digest"));
        }
        Ok(request)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    choice: String,
    #[serde(default)]
    definition_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Definition {
    #[serde(skip)]
    digest: String,
    commands: BTreeMap<String, Command>,
    pub timeout_seconds: u32,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub memory_mib: u32,
    pub cpus: u8,
    pub pids: u16,
    pub tmpfs_mib: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub image: String,
    pub workdir: String,
    pub argv: Vec<String>,
    choices: BTreeMap<String, Vec<String>>,
    pub env: BTreeMap<String, String>,
}

pub(crate) struct Selection<'a> {
    pub command: &'a Command,
    pub extra: &'a [String],
}

impl Definition {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        trusted_path(path, true)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || !matches!(metadata.mode() & 0o7777, 0o600 | 0o644)
        {
            return Err(Error(
                "definition must be a root-owned regular file with mode 0600 or 0644",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_DEFINITION + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_DEFINITION {
            return Err(Error("trusted definition exceeds size limit"));
        }
        Self::parse(&bytes)
    }

    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let mut definition: Self =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid trusted definition JSON"))?;
        if !(1..=32).contains(&definition.commands.len())
            || !(1..=300).contains(&definition.timeout_seconds)
            || !(1..=1_048_576).contains(&definition.stdout_bytes)
            || !(1..=1_048_576).contains(&definition.stderr_bytes)
            || !(32..=4096).contains(&definition.memory_mib)
            || !(1..=8).contains(&definition.cpus)
            || !(1..=512).contains(&definition.pids)
            || !(1..=256).contains(&definition.tmpfs_mib)
            || definition.tmpfs_mib > definition.memory_mib / 2
            || !(1..=65_535).contains(&definition.uid)
            || !(1..=65_535).contains(&definition.gid)
        {
            return Err(Error("invalid trusted definition limits"));
        }
        for (name, command) in &definition.commands {
            if !identifier(name) || !command.valid() {
                return Err(Error("invalid trusted command definition"));
            }
        }
        definition.digest = format!("{:x}", Sha256::digest(bytes));
        Ok(definition)
    }

    fn choice(&self, request: &Request) -> Result<Choice> {
        let choice: Choice = serde_json::from_str(&request.payload)
            .map_err(|_| Error("invalid command choice payload"))?;
        if choice
            .definition_sha256
            .as_deref()
            .is_some_and(|digest| digest != self.digest)
        {
            return Err(Error(
                "trusted definition does not match the signed build choice",
            ));
        }
        Ok(choice)
    }

    pub(crate) fn check_recovery_binding(&self, request: &Request) -> Result<()> {
        self.choice(request).map(drop)
    }

    pub(crate) fn select(&self, request: &Request) -> Result<Selection<'_>> {
        let choice = self.choice(request)?;
        let command = self
            .commands
            .get(&request.command)
            .ok_or(Error("command is not allowed"))?;
        if choice.definition_sha256.is_some()
            && !matches!(
                command
                    .argv
                    .iter()
                    .take(2)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice(),
                [
                    "/usr/bin/cargo" | "/usr/local/cargo/bin/cargo",
                    "build" | "check" | "test"
                ]
            )
        {
            return Err(Error(
                "signed build requires an approved Cargo build entrypoint",
            ));
        }
        let extra = command
            .choices
            .get(&choice.choice)
            .ok_or(Error("command choice is not allowed"))?;
        Ok(Selection { command, extra })
    }
}

impl Command {
    fn valid(&self) -> bool {
        self.image.strip_prefix("sha256:").is_some_and(hex_id)
            && in_image_path(&self.workdir)
            && (1..=32).contains(&self.argv.len())
            && self.argv.first().is_some_and(|arg| {
                in_image_path(arg)
                    && !arg.rsplit('/').next().is_some_and(|leaf| {
                        matches!(
                            leaf,
                            "sh" | "bash"
                                | "dash"
                                | "ash"
                                | "zsh"
                                | "ksh"
                                | "fish"
                                | "csh"
                                | "tcsh"
                        )
                    })
            })
            && self.argv.iter().all(|arg| argument(arg))
            && (1..=32).contains(&self.choices.len())
            && self.choices.iter().all(|(choice, args)| {
                identifier(choice) && args.len() <= 16 && args.iter().all(|arg| argument(arg))
            })
            && self.env.iter().all(|(name, value)| {
                matches!(name.as_str(), "LANG" | "LC_ALL" | "TZ")
                    && (1..=64).contains(&value.len())
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+')
                    })
            })
    }
}

fn argument(value: &str) -> bool {
    value.len() <= 256 && !value.chars().any(char::is_control)
}

fn in_image_path(value: &str) -> bool {
    value.len() <= 256
        && value.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'_' | b'-'))
            })
        })
}

pub(crate) fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub(crate) fn hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn trusted_path(path: &Path, regular_file: bool) -> Result<()> {
    if !path.is_absolute() || fs::canonicalize(path)?.as_os_str() != path.as_os_str() {
        return Err(Error("trusted path must be absolute and free of symlinks"));
    }
    for (depth, ancestor) in path.ancestors().enumerate() {
        let metadata = fs::symlink_metadata(ancestor)?;
        let expected_type = if depth == 0 && regular_file {
            metadata.is_file()
        } else {
            metadata.is_dir()
        };
        if !expected_type || metadata.uid() != 0 || metadata.mode() & 0o7022 != 0 {
            return Err(Error("unsafe trusted file or directory ancestry"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_and_traversing_in_image_paths() {
        assert!(in_image_path("/app/bin/tool"));
        for path in [
            "app/bin/tool",
            "/app/../tool",
            "/app//tool",
            "/app/./tool",
            "/app/\nfoo",
        ] {
            assert!(!in_image_path(path), "{path:?}");
        }
    }
}
