use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};

use crate::{Engine, Error, Launch, Result, launch};

pub(crate) const PROVIDER: &str = "openai_chatgpt_plan";

pub(crate) struct ChatGpt {
    lock: File,
    home: PathBuf,
    binding: Binding,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    account: String,
    worktree: PathBuf,
    model: String,
    thread: String,
}

impl ChatGpt {
    pub(crate) fn prepare(
        launch: &Launch,
        account: &str,
        access_token: &str,
    ) -> Result<(Command, Self)> {
        if launch.engine != Engine::Codex
            || launch.loopback.is_some()
            || !launch.plugins.is_empty()
            || !launch::identifier(account)
            || access_token.is_empty()
            || access_token.len() > 16384
            || !access_token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(Error::InvalidLaunch);
        }
        let mut command = launch::persistent_command(launch)?;
        let lock = private_file(&launch.home.join(".tix-chatgpt-lock"), true)?;
        // SAFETY: flock takes a live file descriptor held by this session.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Outstanding);
        }
        let mut mode = Self {
            lock,
            home: launch.home.clone(),
            binding: Binding {
                account: account.to_owned(),
                worktree: launch.worktree.clone(),
                model: launch.model.clone(),
                thread: String::new(),
            },
        };
        let state = mode.home.join("chatgpt-thread.json");
        if state.symlink_metadata().is_ok() {
            let mut bytes = Vec::new();
            private_file(&state, false)?
                .take(16 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Io)?;
            let saved: Binding =
                serde_json::from_slice(&bytes).map_err(|_| Error::InvalidLaunch)?;
            if bytes.len() > 16 * 1024
                || saved.account != account
                || saved.worktree != launch.worktree
                || saved.model != launch.model
                || !launch::identifier(&saved.thread)
            {
                return Err(Error::IdentityMismatch);
            }
            mode.binding = saved;
            match mode.pending().symlink_metadata() {
                Ok(_) => return Err(Error::Uncertain),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::Io),
            }
            let info = mode
                .home
                .join("codex")
                .symlink_metadata()
                .map_err(|_| Error::InvalidLaunch)?;
            if !info.is_dir()
                || info.uid() != mode.lock.metadata().map_err(|_| Error::Io)?.uid()
                || info.mode() & 0o7777 != 0o700
            {
                return Err(Error::InvalidLaunch);
            }
        } else {
            let mut entries = fs::read_dir(&launch.home).map_err(|_| Error::Io)?;
            if entries
                .any(|entry| !entry.is_ok_and(|entry| entry.file_name() == ".tix-chatgpt-lock"))
            {
                return Err(Error::InvalidLaunch);
            }
            launch::init_home(&launch.home)?;
            mode.sync_home()?;
        }
        let descriptor = mode.lock.as_raw_fd();
        // SAFETY: The session holds the descriptor through spawn. Clearing
        // CLOEXEC only in the child preserves the same lock if the client dies.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.env("ACCESS_TOKEN", access_token).args([
            "app-server",
            "--listen",
            "stdio://",
            "-c",
            "model_provider=\"openai_chatgpt_plan\"",
            "-c",
            "model_providers.openai_chatgpt_plan.name=\"ChatGPT plan\"",
            "-c",
            "model_providers.openai_chatgpt_plan.base_url=\"https://api.openai.com/v1\"",
            "-c",
            "model_providers.openai_chatgpt_plan.env_key=\"ACCESS_TOKEN\"",
            "-c",
            "model_providers.openai_chatgpt_plan.wire_api=\"responses\"",
            "-c",
            "model_providers.openai_chatgpt_plan.requires_openai_auth=false",
            "-c",
            "model_providers.openai_chatgpt_plan.supports_websockets=false",
            "-c",
            "model_providers.openai_chatgpt_plan.request_max_retries=0",
            "-c",
            "model_providers.openai_chatgpt_plan.stream_max_retries=0",
            "-c",
            "shell_environment_policy.inherit=\"none\"",
            "-c",
            "shell_environment_policy.exclude=[\"ACCESS_TOKEN\"]",
            "-c",
            "features.shell_tool=false",
            "-c",
            "features.view_image=false",
            "-c",
            "features.image_generation=false",
            "-c",
            "features.code_mode=false",
            "-c",
            "features.code_mode_host=false",
            "-c",
            "features.unified_exec=false",
            "-c",
            "features.shell_snapshot=false",
            "-c",
            "features.hooks=false",
            "-c",
            "features.plugins=false",
            "-c",
            "features.apps=false",
            "-c",
            "features.multi_agent=false",
            "-c",
            "features.goals=false",
            "-c",
            "mcp_servers={}",
            "-c",
            "plugins={}",
            "-c",
            "web_search=\"disabled\"",
        ]);
        // JSON quoting is a TOML basic string for a canonical UTF-8 path.
        let project = serde_json::to_string(&launch.worktree).map_err(|_| Error::InvalidLaunch)?;
        command.arg("-c").arg(format!(
            "projects={{{project}={{trust_level=\"untrusted\"}}}}"
        ));
        Ok((command, mode))
    }

    pub(crate) fn resume(&self) -> Option<&str> {
        (!self.binding.thread.is_empty()).then_some(self.binding.thread.as_str())
    }

    pub(crate) fn record_thread(&mut self, thread: &str) -> Result<()> {
        if let Some(saved) = self.resume() {
            return if saved == thread {
                Ok(())
            } else {
                Err(Error::IdentityMismatch)
            };
        }
        self.binding.thread = thread.to_owned();
        let bytes = serde_json::to_vec(&self.binding).map_err(|_| Error::Io)?;
        if bytes.len() > 16 * 1024 {
            return Err(Error::InvalidLaunch);
        }
        // No previously saved thread is overwritten. An interrupted write leaves
        // an invalid binding, which prevents a replacement thread on restart.
        let mut file = create_private(&self.home.join("chatgpt-thread.json"))?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Io)?;
        self.sync_home()
    }

    pub(crate) fn begin_turn(&self) -> Result<()> {
        create_private(&self.pending())?
            .sync_all()
            .map_err(|_| Error::Io)?;
        self.sync_home()
    }

    pub(crate) fn finish_turn(&self) -> Result<()> {
        fs::remove_file(self.pending()).map_err(|_| Error::Io)?;
        self.sync_home()
    }

    fn pending(&self) -> PathBuf {
        self.home.join(".tix-chatgpt-pending")
    }

    fn sync_home(&self) -> Result<()> {
        File::open(&self.home)
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::Io)
    }
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::InvalidLaunch)?;
    let metadata = file.metadata().map_err(|_| Error::Io)?;
    // SAFETY: geteuid takes no arguments.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Error::InvalidLaunch);
    }
    Ok(file)
}

fn create_private(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Io)
}
