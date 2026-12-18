use std::{
    fs::{self, DirBuilder, File},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use clap::ValueEnum;

use crate::{
    Result,
    files::{Root, existing, read_private, uid},
};

const SYSTEMD_UNIT: &str = "tix-agentd.service";
const LAUNCHD_LABEL: &str = "org.epiphytic.tix-agentd";
const LAUNCHD_PLIST: &str = "org.epiphytic.tix-agentd.plist";

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Manager {
    Launchd,
    Systemd,
}

#[derive(Clone, Copy, Debug)]
pub enum Action {
    Install,
    Enable,
    Start,
    Stop,
    Disable,
    Status,
    Uninstall,
}

impl Manager {
    pub fn local() -> Self {
        if cfg!(target_os = "macos") {
            Self::Launchd
        } else {
            Self::Systemd
        }
    }

    fn executable(self) -> &'static str {
        match self {
            Self::Launchd => "/bin/launchctl",
            Self::Systemd => "/usr/bin/systemctl",
        }
    }

    fn definition(self) -> &'static str {
        match self {
            Self::Launchd => LAUNCHD_PLIST,
            Self::Systemd => SYSTEMD_UNIT,
        }
    }

    fn folders(self) -> &'static [&'static str] {
        match self {
            Self::Launchd => &["Library", "LaunchAgents"],
            Self::Systemd => &[".config", "systemd", "user"],
        }
    }
}

pub fn checked_executable() -> Result<PathBuf> {
    let executable = std::env::current_exe()?.canonicalize()?;
    let metadata = fs::symlink_metadata(&executable)?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.mode() & 0o6022 != 0
        || metadata.mode() & 0o100 == 0
    {
        return Err(
            "daemon executable must be user-owned, executable and write-protected from others"
                .into(),
        );
    }
    Ok(executable)
}

pub fn render(manager: Manager, root: &Path, executable: &Path) -> Result<String> {
    let root = path_text(root)?;
    let executable = path_text(executable)?;
    Ok(match manager {
        Manager::Systemd => {
            let exe = systemd_arg(executable);
            let root = systemd_arg(root);
            format!(
                "[Unit]\nDescription=Tix local agent listener\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n                [Service]\nType=simple\nExecStart={exe} --root {root} run\nRestart=always\nRestartSec=2\n                NoNewPrivileges=true\nUMask=0077\nLimitNOFILE=128\n\n[Install]\nWantedBy=default.target\n"
            )
        }
        Manager::Launchd => {
            let exe = xml(executable);
            let root = xml(root);
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n                <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n                <plist version=\"1.0\"><dict>\n                <key>Label</key><string>{LAUNCHD_LABEL}</string>\n                <key>ProgramArguments</key><array><string>{exe}</string><string>--root</string><string>{root}</string><string>run</string></array>\n                <key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>5</integer>\n                <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>128</integer></dict>\n                <key>HardResourceLimits</key><dict><key>NumberOfFiles</key><integer>128</integer></dict>\n</dict></plist>\n"
            )
        }
    })
}

fn path_text(path: &Path) -> Result<&str> {
    let value = path.to_str().ok_or("manager path must be UTF-8")?;
    if !path.is_absolute() || value.chars().any(char::is_control) {
        return Err("manager path must be an absolute path without control characters".into());
    }
    Ok(value)
}

fn systemd_arg(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    format!("\"{escaped}\"")
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn checked_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o022 != 0 {
        return Err(
            "service definition directory must be owned and write-protected from other users"
                .into(),
        );
    }
    Ok(())
}

fn definition_path(manager: Manager, home: &Path, install: bool) -> Result<PathBuf> {
    checked_directory(home)?;
    let mut dir = home.canonicalize()?;
    for part in manager.folders() {
        dir.push(part);
        if install && existing(&dir)?.is_none() {
            match DirBuilder::new().mode(0o700).create(&dir) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                result => result?,
            }
        }
        checked_directory(&dir)?;
    }
    Ok(dir.join(manager.definition()))
}

fn install_definition(path: &Path, expected: &str) -> Result<()> {
    if existing(path)?.is_some() {
        return check_definition(path, expected);
    }
    let parent = path.parent().ok_or("service definition has no directory")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(expected.as_bytes())?;
    temp.as_file().sync_all()?;
    match temp.persist_noclobber(path) {
        Ok(_) => File::open(parent)?.sync_all()?,
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            check_definition(path, expected)?
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn check_definition(path: &Path, expected: &str) -> Result<()> {
    if read_private(path)? != expected.as_bytes() {
        return Err("existing service definition differs from the expected definition".into());
    }
    Ok(())
}

trait Runner {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<Output>;
}

struct NativeRunner;

impl Runner for NativeRunner {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<Output> {
        Ok(Command::new(executable)
            .args(args)
            .env("LC_ALL", "C")
            .output()?)
    }
}

fn require_success(output: Output) -> Result<Output> {
    if output.status.success() {
        return Ok(output);
    }
    Err(format!(
        "service manager failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )
    .into())
}

fn manager_call(runner: &mut impl Runner, manager: Manager, args: &[&str]) -> Result<Output> {
    require_success(runner.run(manager.executable(), args)?)
}

fn systemd(runner: &mut impl Runner, action: Action) -> Result<()> {
    let args: &[&str] = match action {
        Action::Install => &["--user", "daemon-reload"],
        Action::Enable => &["--user", "enable", SYSTEMD_UNIT],
        Action::Start => &["--user", "start", SYSTEMD_UNIT],
        Action::Stop => &["--user", "stop", SYSTEMD_UNIT],
        Action::Disable | Action::Uninstall => &["--user", "disable", "--now", SYSTEMD_UNIT],
        Action::Status => &["--user", "status", "--no-pager", "--lines=0", SYSTEMD_UNIT],
    };
    let output = manager_call(runner, Manager::Systemd, args)?;
    if matches!(action, Action::Status) {
        io::stdout().write_all(&output.stdout)?;
    }
    Ok(())
}

fn launchd_loaded(runner: &mut impl Runner, target: &str) -> Result<bool> {
    let output = runner.run(Manager::Launchd.executable(), &["print", target])?;
    if output.status.success() {
        return Ok(true);
    }
    let message = String::from_utf8_lossy(&output.stderr);
    if message.contains("Could not find service") {
        return Ok(false);
    }
    require_success(output).map(|_| false)
}

fn launchd(runner: &mut impl Runner, action: Action, definition: &Path) -> Result<()> {
    let manager = Manager::Launchd;
    let domain = format!("gui/{}", uid());
    let target = format!("{domain}/{LAUNCHD_LABEL}");
    match action {
        Action::Install => {}
        Action::Enable => {
            manager_call(runner, manager, &["enable", &target])?;
        }
        Action::Start => {
            if launchd_loaded(runner, &target)? {
                manager_call(runner, manager, &["kickstart", &target])?;
            } else {
                manager_call(
                    runner,
                    manager,
                    &["bootstrap", &domain, path_text(definition)?],
                )?;
            }
        }
        Action::Stop | Action::Disable | Action::Uninstall => {
            if !matches!(action, Action::Stop) {
                manager_call(runner, manager, &["disable", &target])?;
            }
            if launchd_loaded(runner, &target)? {
                manager_call(runner, manager, &["bootout", &target])?;
            }
        }
        Action::Status => {
            let output = manager_call(runner, manager, &["print", &target])?;
            io::stdout().write_all(&output.stdout)?;
        }
    }
    Ok(())
}

fn manage(
    manager: Manager,
    action: Action,
    root: &Path,
    executable: &Path,
    home: &Path,
    runner: &mut impl Runner,
) -> Result<()> {
    let expected = render(manager, root, executable)?;
    let installing = matches!(action, Action::Install);
    let definition = definition_path(manager, home, installing)?;
    if installing {
        install_definition(&definition, &expected)?;
    } else {
        check_definition(&definition, &expected)?;
    }
    match manager {
        Manager::Systemd => systemd(runner, action)?,
        Manager::Launchd => launchd(runner, action, &definition)?,
    }
    if matches!(action, Action::Uninstall) {
        check_definition(&definition, &expected)?;
        fs::remove_file(&definition)?;
        File::open(
            definition
                .parent()
                .ok_or("missing service definition directory")?,
        )?
        .sync_all()?;
        if matches!(manager, Manager::Systemd) {
            systemd(runner, Action::Install)?;
        }
    }
    Ok(())
}

pub fn local_action(action: Action, root: &Root) -> Result<()> {
    if uid() == 0 {
        return Err("service manager actions require a non-root user".into());
    }
    let home = std::env::home_dir().ok_or("missing user home directory")?;
    manage(
        Manager::local(),
        action,
        root.path(),
        &checked_executable()?,
        &home,
        &mut NativeRunner,
    )
}

#[cfg(test)]
#[path = "manager_tests.rs"]
mod tests;
