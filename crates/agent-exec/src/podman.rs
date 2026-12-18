use std::{
    ffi::{CStr, OsStr, OsString},
    fs,
    mem::MaybeUninit,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    ptr,
    sync::atomic::AtomicBool,
    time::Duration,
};

#[cfg(target_os = "linux")]
use std::{io, os::unix::process::CommandExt};

use crate::{
    Error, Result,
    ledger::{Completed, Detail, Outcome, Record},
    policy::{Definition, Selection, hex_id, trusted_path},
    process::{self, Completion, Output},
    supervisor::Runtime,
};

const PODMAN: &str = "/usr/bin/podman";
const CONTROL_DEADLINE: Duration = Duration::from_secs(15);
const LABEL: &str = "io.tixology.exec-owner";

pub(crate) struct Podman {
    home: PathBuf,
    runtime: PathBuf,
    hooks: PathBuf,
}

struct Container {
    id: String,
    status: String,
    code: i32,
}

impl Podman {
    pub(crate) fn open(uid: u32, hooks: PathBuf) -> Result<Self> {
        if uid == 0 || uid != unsafe { libc::getuid() } || uid != unsafe { libc::geteuid() } {
            return Err(Error("executor requires a dedicated non-root account"));
        }
        trusted_path(Path::new(PODMAN), true)?;
        if hooks.as_os_str().as_bytes().contains(&b',') {
            return Err(Error("executor hook directory path contains a comma"));
        }
        let runtime = PathBuf::from(format!("/run/user/{uid}"));
        let metadata = fs::symlink_metadata(&runtime)?;
        if !metadata.is_dir() || metadata.uid() != uid || !runtime_mode(metadata.mode()) {
            return Err(Error("unsafe rootless runtime directory"));
        }
        let home = account_home(uid)?;
        if !home.is_absolute() || !home.is_dir() {
            return Err(Error("rootless account home is unavailable"));
        }
        Ok(Self {
            home,
            runtime,
            hooks,
        })
    }

    fn command(&self) -> Command {
        let mut command = Command::new(PODMAN);
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/bus", self.runtime.display()),
            )
            .env("CONTAINERS_CONF", "/dev/null")
            .current_dir("/")
            .args([
                "--remote=false",
                "--default-mounts-file=/dev/null",
                "--events-backend=none",
                "--hooks-dir",
            ])
            .arg(&self.hooks);
        #[cfg(target_os = "linux")]
        {
            let parent = unsafe { libc::getpid() };
            // Only async-signal-safe syscalls run between fork and exec. A
            // disappearing parent must not leave a new Podman operation alive.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    Ok(())
                });
            }
        }
        command
    }

    fn call(&self, args: &[&str]) -> Result<Output> {
        match process::run(
            self.command().args(args),
            CONTROL_DEADLINE,
            None,
            4096,
            4096,
            true,
        )? {
            Completion::Exited(output) => Ok(output),
            Completion::Interrupted(..) => Err(Error("container runtime metadata unavailable")),
        }
    }

    fn exists(&self, selector: &str) -> Result<bool> {
        match self.call(&["container", "exists", selector])?.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(Error("could not verify container presence")),
        }
    }

    fn inspect(&self, record: &Record) -> Result<Option<Container>> {
        if !self.exists(&record.name)? {
            if let Some(cid) = record.cid.as_deref()
                && self.exists(cid)?
            {
                return Err(Error("executor container name and CID disagree"));
            }
            return Ok(None);
        }
        let template = format!(
            "{{{{.Id}}}} {{{{.Name}}}} {{{{index .Config.Labels \"{LABEL}\"}}}} {{{{.State.Status}}}} {{{{.State.ExitCode}}}}"
        );
        let output = self.call(&["container", "inspect", "--format", &template, &record.name])?;
        if !output.status.success() {
            return Err(Error("cannot inspect container ownership"));
        }
        let text = std::str::from_utf8(&output.stdout)
            .map_err(|_| Error("invalid runtime ownership reply"))?;
        let fields: Vec<_> = text.split_ascii_whitespace().collect();
        let [id, name, nonce, status, code] = fields.as_slice() else {
            return Err(Error("invalid runtime ownership reply"));
        };
        if !hex_id(id)
            || name.strip_prefix('/').unwrap_or(name) != record.name
            || *nonce != record.nonce
            || record.cid.as_ref().is_some_and(|expected| expected != id)
        {
            return Err(Error("executor container ownership does not match"));
        }
        Ok(Some(Container {
            id: (*id).into(),
            status: (*status).into(),
            code: code
                .parse()
                .map_err(|_| Error("invalid runtime exit status"))?,
        }))
    }
}

impl Runtime for Podman {
    fn check(&self) -> Result<()> {
        let output = process::run(
            self.command().args(["info", "--format", "{{json .Host}}"]),
            CONTROL_DEADLINE,
            None,
            64 * 1024,
            4096,
            true,
        )?;
        let Completion::Exited(output) = output else {
            return Err(Error("container runtime metadata unavailable"));
        };
        if !output.status.success() || !safe_runtime(&output.stdout) {
            return Err(Error(
                "Podman must be rootless with cgroups v2, seccomp and CPU, memory and PID controllers",
            ));
        }
        Ok(())
    }

    fn create(
        &self,
        record: &Record,
        definition: &Definition,
        selection: Selection<'_>,
        cancelled: &AtomicBool,
    ) -> Result<String> {
        let image = &selection.command.image;
        let inspect = self.call(&["image", "inspect", "--format", "{{.Id}}", image])?;
        let id = std::str::from_utf8(&inspect.stdout)
            .map_err(|_| Error("invalid local image ID"))?
            .trim();
        let id = id.strip_prefix("sha256:").unwrap_or(id);
        if !inspect.status.success() || image.strip_prefix("sha256:") != Some(id) {
            return Err(Error("pinned local image ID is unavailable"));
        }
        let args = create_args(record, definition, selection)?;
        let output = match process::run(
            self.command().args(args),
            CONTROL_DEADLINE,
            Some(cancelled),
            4096,
            4096,
            true,
        )? {
            Completion::Exited(output) => output,
            Completion::Interrupted(..) => return Err(Error("container creation was interrupted")),
        };
        let cid = std::str::from_utf8(&output.stdout)
            .map_err(|_| Error("invalid container ID"))?
            .trim();
        if !output.status.success() || !hex_id(cid) {
            return Err(Error("container creation could not be verified"));
        }
        let created = self
            .inspect(record)?
            .ok_or(Error("new container is missing"))?;
        if created.id != cid || !matches!(created.status.as_str(), "created" | "configured") {
            return Err(Error("new container does not match its ownership record"));
        }
        Ok(cid.to_owned())
    }

    fn run(
        &self,
        record: &Record,
        definition: &Definition,
        cancelled: &AtomicBool,
    ) -> Result<Completed> {
        let cid = record
            .cid
            .as_deref()
            .ok_or(Error("container ID was not journaled"))?;
        let output = process::run(
            self.command().args(["start", "--attach", cid]),
            Duration::from_secs(u64::from(definition.timeout_seconds)),
            Some(cancelled),
            definition.stdout_bytes,
            definition.stderr_bytes,
            false,
        )?;
        match output {
            Completion::Interrupted(detail, summary) => Ok(Completed {
                capture: Some(summary),
                ..Completed::unknown(detail)
            }),
            Completion::Exited(output) => {
                let completed = self.inspect(record).ok().flatten().filter(|exit| {
                    matches!(exit.status.as_str(), "exited" | "stopped")
                        && output.status.code() == Some(exit.code)
                });
                let (outcome, detail) = completed
                    .map_or((Outcome::Unknown, Detail::RuntimeUncertain), |exit| {
                        container_exit(exit.code)
                    });
                Ok(Completed {
                    outcome,
                    detail,
                    capture: Some(output.summary),
                })
            }
        }
    }

    fn cleanup(&self, record: &Record) -> Result<()> {
        if let Some(container) = self.inspect(record)? {
            // Remove by full immutable ID after exact name and nonce verification.
            self.call(&["rm", "--force", "--time", "0", &container.id])?;
            if self.exists(&container.id)? || self.exists(&record.name)? {
                return Err(Error("container still present after cleanup"));
            }
        }
        Ok(())
    }
}

fn safe_runtime(output: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Host {
        security: Security,
        cgroup_version: String,
        cgroup_controllers: Vec<String>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Security {
        rootless: bool,
        seccomp_enabled: bool,
    }

    serde_json::from_slice::<Host>(output).is_ok_and(|host| {
        host.security.rootless
            && host.security.seccomp_enabled
            && host.cgroup_version == "v2"
            && ["cpu", "memory", "pids"].iter().all(|controller| {
                host.cgroup_controllers
                    .iter()
                    .any(|found| found == controller)
            })
    })
}

fn create_args(
    record: &Record,
    definition: &Definition,
    selection: Selection<'_>,
) -> Result<Vec<OsString>> {
    let mut args: Vec<OsString> = [
        "create",
        "--pull=never",
        "--unsetenv-all",
        "--http-proxy=false",
        "--network=none",
        "--no-hosts",
        "--image-volume=ignore",
        "--no-healthcheck",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--read-only-tmpfs=false",
        "--log-driver=none",
        "--pid=private",
        "--ipc=private",
        "--uts=private",
        "--userns=nomap",
        "--cgroupns=private",
        "--cgroups=enabled",
        "--systemd=false",
        "--restart=no",
        "--sdnotify=ignore",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let command = selection.command;
    let entrypoint =
        serde_json::to_string(&command.argv[..1]).map_err(|_| Error("invalid entrypoint"))?;
    args.extend(
        [
            format!("--name={}", record.name),
            format!("--label={LABEL}={}", record.nonce),
            format!("--entrypoint={entrypoint}"),
            format!("--workdir={}", command.workdir),
            format!("--user={}:{}", definition.uid, definition.gid),
            format!(
                "--tmpfs=/tmp:rw,mode=1777,size={}m,noexec,nosuid,nodev",
                definition.tmpfs_mib
            ),
            format!("--timeout={}", definition.timeout_seconds),
            format!("--cpus={}", definition.cpus),
            format!("--memory={}m", definition.memory_mib),
            format!("--memory-swap={}m", definition.memory_mib),
            format!("--pids-limit={}", definition.pids),
        ]
        .into_iter()
        .map(OsString::from),
    );
    args.extend(
        command
            .env
            .iter()
            .map(|(name, value)| OsString::from(format!("--env={name}={value}"))),
    );
    args.push("--".into());
    args.push(command.image.as_str().into());
    args.extend(
        command.argv[1..]
            .iter()
            .chain(selection.extra)
            .map(OsString::from),
    );
    Ok(args)
}

fn account_home(uid: u32) -> Result<PathBuf> {
    let mut bytes = vec![0; 65_536];
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut result = ptr::null_mut();
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            bytes.as_mut_ptr(),
            bytes.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(Error("cannot resolve rootless account"));
    }
    let home = unsafe { (*result).pw_dir };
    if home.is_null() {
        return Err(Error("cannot resolve rootless account home"));
    }
    Ok(PathBuf::from(OsStr::from_bytes(
        unsafe { CStr::from_ptr(home) }.to_bytes(),
    )))
}

fn container_exit(code: i32) -> (Outcome, Detail) {
    match code {
        0 => (Outcome::Succeeded, Detail::Completed),
        1..=124 => (Outcome::Failed, Detail::CommandFailed),
        _ => (Outcome::Unknown, Detail::RuntimeUncertain),
    }
}

fn runtime_mode(mode: u32) -> bool {
    matches!(mode & 0o7777, 0o700 | 0o711)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_and_signal_exit_codes_are_uncertain() {
        assert_eq!(container_exit(0).0, Outcome::Succeeded);
        assert_eq!(container_exit(124).0, Outcome::Failed);
        for code in [125, 126, 127, 137, 143] {
            assert_eq!(container_exit(code).0, Outcome::Unknown);
        }
    }

    #[test]
    fn accepts_podman_execute_only_runtime_directory_mode() {
        assert!(runtime_mode(0o040700));
        assert!(runtime_mode(0o040711));
        for mode in [0o0750, 0o0755, 0o0733, 0o1700] {
            assert!(!runtime_mode(mode));
        }
    }
}
