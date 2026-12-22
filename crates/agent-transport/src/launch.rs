use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};

use crate::{Engine, Error, Launch, Result};

const PRIVATE_DIRS: [&str; 7] = ["codex", "claude", "config", "state", "cache", "data", "tmp"];

pub(crate) fn prepare(launch: &Launch) -> Result<(Command, Vec<PathBuf>)> {
    let manifests = verify(launch, true)?;
    let executable = identity_path(&launch.executable, PathKind::Executable)?;
    let mut locked = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(launch.home.join(".tix-native-session"))
        .map_err(|_| Error::InvalidLaunch)?;
    locked.write_all(b"1\n").map_err(|_| Error::Io)?;
    init_home(&launch.home)?;
    let mut command = isolated_command(executable, launch);
    if let Some(address) = launch.loopback {
        let origin = format!("http://{address}");
        let proxy = "http://127.0.0.1:1";
        command
            .env("HTTP_PROXY", proxy)
            .env("HTTPS_PROXY", proxy)
            .env("ALL_PROXY", proxy)
            .env("NO_PROXY", address.ip().to_string());
        if launch.engine == Engine::Claude {
            command
                .env("ANTHROPIC_BASE_URL", origin)
                .env("ANTHROPIC_API_KEY", "tix-loopback-fixture");
        } else if launch.engine != Engine::OpenCode {
            let mut config = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(launch.home.join("codex/config.toml"))
                .map_err(|_| Error::Io)?;
            write!(config, "model_provider = \"tix_loopback\"\n[model_providers.tix_loopback]\nname = \"Tix loopback fixture\"\nbase_url = \"{origin}/v1\"\nwire_api = \"responses\"\nrequest_max_retries = 0\nstream_max_retries = 0\n")
                .map_err(|_| Error::Io)?;
        }
    }
    Ok((command, manifests))
}

pub(super) fn init_home(home: &Path) -> Result<()> {
    for directory in PRIVATE_DIRS {
        DirBuilder::new()
            .mode(0o700)
            .create(home.join(directory))
            .map_err(|_| Error::Io)?;
    }
    Ok(())
}

pub(super) fn persistent_command(launch: &Launch) -> Result<Command> {
    verify(launch, false)?;
    let executable = identity_path(&launch.executable, PathKind::Executable)?;
    Ok(isolated_command(executable, launch))
}

fn isolated_command(executable: PathBuf, launch: &Launch) -> Command {
    let mut command = Command::new(executable);
    command
        .env_clear()
        .current_dir(&launch.worktree)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env(
            "LANG",
            if cfg!(target_os = "linux") {
                "C.UTF-8"
            } else {
                "en_US.UTF-8"
            },
        )
        .env("HOME", &launch.home)
        .env("CODEX_HOME", launch.home.join("codex"))
        .env("CLAUDE_CONFIG_DIR", launch.home.join("claude"))
        .env("XDG_CONFIG_HOME", launch.home.join("config"))
        .env("XDG_STATE_HOME", launch.home.join("state"))
        .env("XDG_CACHE_HOME", launch.home.join("cache"))
        .env("XDG_DATA_HOME", launch.home.join("data"))
        .env("TMPDIR", launch.home.join("tmp"))
        .env("DISABLE_AUTOUPDATER", "1")
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1");
    // SAFETY: Just set the child-only creation mask before exec.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        })
    };
    command
}

fn verify(launch: &Launch, fresh: bool) -> Result<Vec<PathBuf>> {
    if launch.engine == Engine::OpenCode
        && (launch.loopback.is_none() || !launch.plugins.is_empty())
    {
        return Err(Error::InvalidLaunch);
    }
    if !identifier(&launch.model)
        || launch.model.contains('@')
        || (launch.engine == Engine::Sol && launch.model != "gpt-6.2-sol")
        || !((Duration::from_millis(1)..=Duration::from_secs(120))
            .contains(&launch.startup_timeout))
        || !((Duration::from_millis(1)..=Duration::from_secs(1800)).contains(&launch.turn_timeout))
        || launch.plugins.len() > 64
        || launch
            .loopback
            .is_some_and(|address| !address.ip().is_loopback() || address.port() == 0)
    {
        return Err(Error::InvalidLaunch);
    }
    let home = identity_path(&launch.home, PathKind::Directory)?;
    let worktree = identity_path(&launch.worktree, PathKind::Directory)?;
    if !separate(&home, &worktree)
        || !separate(&home, &launch.executable)
        || launch.executable.starts_with(&worktree)
    {
        return Err(Error::InvalidLaunch);
    }
    let metadata = fs::metadata(&home).map_err(|_| Error::InvalidLaunch)?;
    if metadata.uid() != uid()
        || metadata.mode() & 0o7777 != 0o700
        || (fresh
            && fs::read_dir(&home)
                .map_err(|_| Error::InvalidLaunch)?
                .next()
                .is_some())
    {
        return Err(Error::InvalidLaunch);
    }
    let mut ids = BTreeSet::new();
    let mut manifests = Vec::new();
    for plugin in &launch.plugins {
        let (name, origin) = plugin.id.split_once('@').ok_or(Error::InvalidLaunch)?;
        if !identifier(name)
            || !identifier(origin)
            || origin.contains('@')
            || !ids.insert(&plugin.id)
        {
            return Err(Error::InvalidLaunch);
        }
        match &plugin.source {
            Some(path) => {
                let source = identity_path(path, PathKind::Directory)?;
                if !separate(&source, &home) || source.starts_with(&worktree) {
                    return Err(Error::InvalidLaunch);
                }
                if launch.engine == Engine::Claude {
                    if origin != "inline" || !separate(&source, &worktree) {
                        return Err(Error::InvalidLaunch);
                    }
                } else {
                    manifests.push(local_marketplace(&source, name, origin, &worktree)?);
                }
            }
            None if launch.engine == Engine::Claude && origin == "builtin" => {}
            None => return Err(Error::InvalidLaunch),
        }
    }
    Ok(manifests)
}

fn separate(left: &Path, right: &Path) -> bool {
    !left.starts_with(right) && !right.starts_with(left)
}

#[derive(Clone, Copy)]
enum PathKind {
    Directory,
    File,
    Executable,
}

fn identity_path(path: &Path, kind: PathKind) -> Result<PathBuf> {
    if !path.is_absolute() || path.to_str().is_none() {
        return Err(Error::InvalidLaunch);
    }
    let canonical = path.canonicalize().map_err(|_| Error::InvalidLaunch)?;
    if canonical.as_os_str() != path.as_os_str() {
        return Err(Error::InvalidLaunch);
    }
    let uid = uid();
    for ancestor in canonical.ancestors().skip(1) {
        let info = fs::symlink_metadata(ancestor).map_err(|_| Error::InvalidLaunch)?;
        if !info.is_dir()
            || (info.uid() != 0 && info.uid() != uid)
            || (info.mode() & 0o022 != 0 && (info.uid() != 0 || info.mode() & 0o1000 == 0))
        {
            return Err(Error::InvalidLaunch);
        }
    }
    let info = fs::symlink_metadata(&canonical).map_err(|_| Error::InvalidLaunch)?;
    if (info.uid() != uid && info.uid() != 0)
        || info.mode() & 0o7022 != 0
        || match kind {
            PathKind::Directory => !info.is_dir(),
            PathKind::File => !info.is_file(),
            PathKind::Executable => !info.is_file() || info.mode() & 0o111 == 0,
        }
    {
        return Err(Error::InvalidLaunch);
    }
    Ok(canonical)
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

pub(crate) fn identifier(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte))
}

/// Require a selected marketplace entry to refer to a trusted local directory.
fn local_marketplace(
    root: &Path,
    plugin: &str,
    marketplace: &str,
    worktree: &Path,
) -> Result<PathBuf> {
    let manifest = identity_path(
        &root.join(".agents/plugins/marketplace.json"),
        PathKind::File,
    )?;
    if manifest.starts_with(worktree) {
        return Err(Error::InvalidLaunch);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&manifest)
        .map_err(|_| Error::InvalidLaunch)?;
    let info = file.metadata().map_err(|_| Error::InvalidLaunch)?;
    if !info.is_file() || (info.uid() != uid() && info.uid() != 0) || info.mode() & 0o7022 != 0 {
        return Err(Error::InvalidLaunch);
    }
    let mut bytes = Vec::new();
    file.take(256 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::InvalidLaunch)?;
    if bytes.len() > 256 * 1024 {
        return Err(Error::InvalidLaunch);
    }
    let market: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Error::InvalidLaunch)?;
    if market["name"].as_str() != Some(marketplace) {
        return Err(Error::IdentityMismatch);
    }
    let mut items = market["plugins"]
        .as_array()
        .ok_or(Error::InvalidLaunch)?
        .iter()
        .filter(|item| item["name"].as_str() == Some(plugin));
    let entry = items.next().ok_or(Error::IdentityMismatch)?;
    if items.next().is_some() || entry["source"]["source"] != "local" {
        return Err(Error::InvalidLaunch);
    }
    let relative = entry["source"]["path"]
        .as_str()
        .ok_or(Error::InvalidLaunch)?;
    let relative = Path::new(relative);
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(Error::InvalidLaunch);
    }
    let normalized: PathBuf = relative
        .components()
        .filter(|part| matches!(part, Component::Normal(_)))
        .collect();
    if normalized.as_os_str().is_empty() {
        return Err(Error::InvalidLaunch);
    }
    let source = identity_path(&root.join(normalized), PathKind::Directory)?;
    if !separate(&source, worktree) {
        return Err(Error::InvalidLaunch);
    }
    Ok(manifest)
}
