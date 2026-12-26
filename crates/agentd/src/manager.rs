mod account;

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
const SYSTEMD_REMOVAL: &str = ".tix-agentd.service-removal";
const LAUNCH_AGENTS: &[&str] = &["Library", "LaunchAgents"];
const LAUNCHD_LABEL: &str = "org.epiphytic.tix-agentd";
const LAUNCHD_PLIST: &str = "org.epiphytic.tix-agentd.plist";
const DOCTOR_LAUNCHD_LABEL: &str = "org.epiphytic.tix-agent-doctor";

pub fn render_doctor_timer(
    manager: Manager,
    root: &Path,
    executable: &Path,
    interval_seconds: u64,
) -> Result<String> {
    if !(300..=86_400).contains(&interval_seconds) {
        return Err("agent-doctor timer interval_seconds must be within 300..=86400".into());
    }
    let root = path_text(root)?;
    let executable = path_text(executable)?;
    Ok(match manager {
        Manager::Systemd => {
            let exe = systemd_arg(executable);
            let root = systemd_arg(root);
            // N2: Persistent=true only has effect with OnCalendar=; emit
            // OnCalendar=hourly + Persistent=true for hourly intervals, and
            // omit Persistent=true for custom OnUnitActiveSec intervals.
            let timer_schedule = if interval_seconds == 3600 {
                "OnCalendar=hourly\nPersistent=true".to_owned()
            } else {
                format!("OnBootSec=5min\nOnUnitActiveSec={interval_seconds}s")
            };
            format!(
                "# tix-agent-doctor.service\n\
                [Unit]\nDescription=Tix Agent Doctor health-check backstop\n\n\
                [Service]\nType=oneshot\nExecStart={exe} --root {root} doctor-tick --trigger hourly\n\
                NoNewPrivileges=true\nUMask=0077\nLimitNOFILE=128\n\n\
                # tix-agent-doctor.timer\n\
                [Unit]\nDescription=Hourly Tix Agent Doctor backstop timer\n\n\
                [Timer]\n{timer_schedule}\n\n\
                [Install]\nWantedBy=timers.target\n"
            )
        }
        Manager::Launchd => {
            let exe = xml(executable);
            let root = xml(root);
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                <plist version=\"1.0\"><dict>\n\
                <key>Label</key><string>{DOCTOR_LAUNCHD_LABEL}</string>\n\
                <key>ProgramArguments</key><array><string>{exe}</string><string>--root</string><string>{root}</string><string>doctor-tick</string><string>--trigger</string><string>hourly</string></array>\n\
                <key>RunAtLoad</key><false/>\n\
                <key>StartInterval</key><integer>{interval_seconds}</integer>\n\
                <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>128</integer></dict>\n\
                <key>HardResourceLimits</key><dict><key>NumberOfFiles</key><integer>128</integer></dict>\n\
                </dict></plist>\n"
            )
        }
    })
}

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
            Self::Launchd => &["Library", "Application Support", "tix-agentd"],
            Self::Systemd => &[".config", "systemd", "user"],
        }
    }
}

pub fn checked_executable() -> Result<PathBuf> {
    validate_executable(&std::env::current_exe()?)
}

pub(crate) fn validate_executable(path: &Path) -> Result<PathBuf> {
    let executable = path.canonicalize()?;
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
    check_ancestors(executable.parent().ok_or("missing executable directory")?)?;
    Ok(executable)
}

fn check_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        let trusted_owner = metadata.uid() == 0 || metadata.uid() == uid();
        let protected = metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir() || !trusted_owner || !protected {
            return Err("managed path has an ancestor that another user can replace".into());
        }
    }
    Ok(())
}

pub fn render(manager: Manager, root: &Path, executable: &Path) -> Result<String> {
    let root = path_text(root)?;
    let executable = path_text(executable)?;
    Ok(match manager {
        Manager::Systemd => {
            let exe = systemd_arg(executable);
            let root = systemd_arg(root);
            format!(
                "[Unit]\nDescription=Tix local agent listener\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n\
                [Service]\nType=simple\nExecStart={exe} --root {root} run\nRestart=always\nRestartSec=2\n\
                NoNewPrivileges=true\nUMask=0077\nLimitNOFILE=128\n\n[Install]\nWantedBy=default.target\n"
            )
        }
        Manager::Launchd => {
            let exe = xml(executable);
            let root = xml(root);
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                <plist version=\"1.0\"><dict>\n\
                <key>Label</key><string>{LAUNCHD_LABEL}</string>\n\
                <key>ProgramArguments</key><array><string>{exe}</string><string>--root</string><string>{root}</string><string>run</string><string>--managed-launchd</string></array>\n\
                <key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>5</integer>\n\
                <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>128</integer></dict>\n\
                <key>HardResourceLimits</key><dict><key>NumberOfFiles</key><integer>128</integer></dict>\n</dict></plist>\n"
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

fn checked_subdirectory(home: &Path, parts: &[&str], create: bool) -> Result<Option<PathBuf>> {
    checked_directory(home)?;
    let mut dir = home.canonicalize()?;
    check_ancestors(&dir)?;
    for part in parts {
        dir.push(part);
        if existing(&dir)?.is_none() {
            if !create {
                return Ok(None);
            }
            match DirBuilder::new().mode(0o700).create(&dir) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                result => result?,
            }
        }
        checked_directory(&dir)?;
    }
    Ok(Some(dir))
}

fn definition_path(manager: Manager, home: &Path, install: bool) -> Result<PathBuf> {
    let dir = checked_subdirectory(home, manager.folders(), install)?
        .ok_or("service definition directory is missing")?;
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
    let output = runner.run(Manager::Systemd.executable(), args)?;
    if matches!(action, Action::Status) {
        let inactive = output.status.code() == Some(3);
        if inactive {
            return print_status(Some(output));
        }
        return print_status(Some(require_success(output)?));
    }
    require_success(output)?;
    Ok(())
}

fn print_status(output: Option<Output>) -> Result<()> {
    match output {
        Some(output) if !output.stdout.is_empty() => io::stdout().write_all(&output.stdout)?,
        _ => io::stdout().write_all(b"inactive\n")?,
    }
    Ok(())
}

fn launchd_probe(runner: &mut impl Runner, target: &str) -> Result<Option<Output>> {
    let output = runner.run(Manager::Launchd.executable(), &["print", target])?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        if message.contains("Could not find service") {
            return Ok(None);
        }
    }
    require_success(output).map(Some)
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
            if launchd_probe(runner, &target)?.is_some() {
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
            if launchd_probe(runner, &target)?.is_some() {
                manager_call(runner, manager, &["bootout", &target])?;
            }
        }
        Action::Status => {
            print_status(launchd_probe(runner, &target)?)?;
        }
    }
    Ok(())
}

fn remove_definition(path: &Path, expected: &str) -> Result<()> {
    check_definition(path, expected)?;
    fs::remove_file(path)?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<()> {
    File::open(
        path.parent()
            .ok_or("missing service definition directory")?,
    )?
    .sync_all()?;
    Ok(())
}

fn manage_systemd(
    runner: &mut impl Runner,
    action: Action,
    definition: &Path,
    expected: &str,
) -> Result<()> {
    let removal = definition.with_file_name(SYSTEMD_REMOVAL);
    let pending = existing(&removal)?.is_some();
    if matches!(action, Action::Uninstall) {
        if pending {
            check_definition(&removal, expected)?;
        }
        if existing(definition)?.is_some() {
            check_definition(definition, expected)?;
            systemd(runner, Action::Uninstall)?;
            install_definition(&removal, expected)?;
            remove_definition(definition, expected)?;
        } else if !pending {
            return Err("service definition is missing and there is no pending uninstall".into());
        }
        // If a prior attempt already removed the unit, do not disable a
        // same-named unit that systemd may find elsewhere in its search path.
        sync_parent(definition)?;
        systemd(runner, Action::Install)?;
        return remove_definition(&removal, expected);
    }
    if pending {
        return Err("retry the pending service uninstall first".into());
    }
    if matches!(action, Action::Install) {
        install_definition(definition, expected)?;
    } else {
        check_definition(definition, expected)?;
    }
    systemd(runner, action)
}

fn manage_launchd(
    runner: &mut impl Runner,
    action: Action,
    template: &Path,
    expected: &str,
    home: &Path,
) -> Result<()> {
    if matches!(action, Action::Install) {
        // This template is outside launchd's automatic search path.
        return install_definition(template, expected);
    }
    check_definition(template, expected)?;
    let publishing = matches!(action, Action::Enable);
    let active =
        checked_subdirectory(home, LAUNCH_AGENTS, publishing)?.map(|dir| dir.join(LAUNCHD_PLIST));
    let installed = if let Some(path) = &active {
        if existing(path)?.is_some() {
            check_definition(path, expected)?;
            Some(path)
        } else {
            None
        }
    } else {
        None
    };
    if publishing {
        let path = active
            .as_deref()
            .ok_or("LaunchAgents directory is missing")?;
        let target = format!("gui/{}/{LAUNCHD_LABEL}", uid());
        if installed.is_none() && launchd_probe(runner, &target)?.is_some() {
            return Err("launchd already has a service with this label".into());
        }
        launchd(runner, action, path)?;
        return install_definition(path, expected);
    }

    if let Some(path) = installed {
        launchd(runner, action, path)?;
        if matches!(action, Action::Disable | Action::Uninstall) {
            remove_definition(path, expected)?;
        }
    } else {
        match action {
            Action::Start => return Err("enable the service before starting it".into()),
            Action::Status => print_status(None)?,
            _ => {}
        }
    }
    if matches!(action, Action::Uninstall) {
        remove_definition(template, expected)?;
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
    let definition = definition_path(manager, home, matches!(action, Action::Install))?;
    match manager {
        Manager::Systemd => manage_systemd(runner, action, &definition, &expected),
        Manager::Launchd => manage_launchd(runner, action, &definition, &expected, home),
    }
}

/// A managed definition, if present, must belong to this exact installation.
pub(crate) fn verify_installed_binding(root: &Root, executable: &Path) -> Result<()> {
    // HOME selects the CLI's install destination, but it cannot hide a
    // persistent definition under the service account's normal home.
    let home = account::home(uid())?;
    verify_binding_in(&home, root, executable)?;
    if let Some(configured) = std::env::home_dir()
        && configured != home
    {
        verify_binding_in(&configured, root, executable)?;
    }
    Ok(())
}

pub(crate) fn require_installed_binding(root: &Root, executable: &Path) -> Result<()> {
    verify_installed_binding(root, executable)?;
    let manager = Manager::local();
    let home = std::env::home_dir().ok_or("missing user home directory")?;
    let expected = render(manager, root.path(), executable)?;
    let definition = definition_path(manager, &home, false)?;
    check_definition(&definition, &expected)?;
    match manager {
        Manager::Launchd => {
            let directory = checked_subdirectory(&home, LAUNCH_AGENTS, false)?
                .ok_or("enable the service before supervising its upgrade")?;
            check_definition(&directory.join(LAUNCHD_PLIST), &expected)?;
        }
        Manager::Systemd => {
            if existing(&definition.with_file_name(SYSTEMD_REMOVAL))?.is_some() {
                return Err("retry the pending service uninstall first".into());
            }
        }
    }
    Ok(())
}

fn verify_binding_in(home: &Path, root: &Root, executable: &Path) -> Result<()> {
    let manager = Manager::local();
    let expected = render(manager, root.path(), executable)?;
    let folders = [manager.folders(), LAUNCH_AGENTS];
    let count = if matches!(manager, Manager::Launchd) {
        2
    } else {
        1
    };
    for parts in &folders[..count] {
        if let Some(directory) = checked_subdirectory(home, parts, false)? {
            let definition = directory.join(manager.definition());
            if existing(&definition)?.is_some() {
                check_definition(&definition, &expected).map_err(
                    |_| "installed service definition has a different root or executable",
                )?;
            }
        }
    }
    Ok(())
}

pub fn local_action(action: Action, root: &Root) -> Result<()> {
    local_action_at(action, root, &checked_executable()?)
}

pub(crate) fn local_action_at(action: Action, root: &Root, executable: &Path) -> Result<()> {
    if uid() == 0 {
        return Err("service manager actions require a non-root user".into());
    }
    if validate_executable(executable)? != executable {
        return Err("service executable must match the exact installed sibling".into());
    }
    let home = std::env::home_dir().ok_or("missing user home directory")?;
    manage(
        Manager::local(),
        action,
        root.path(),
        executable,
        &home,
        &mut NativeRunner,
    )
}

#[cfg(test)]
#[path = "manager_tests.rs"]
mod tests;
