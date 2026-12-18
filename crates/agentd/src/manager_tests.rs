use super::*;
use std::os::unix::{
    fs::{PermissionsExt, symlink},
    process::ExitStatusExt,
};

#[derive(Default)]
struct FixtureManager {
    calls: Vec<Vec<String>>,
    launchd_loaded: bool,
    disabled: bool,
}

impl Runner for FixtureManager {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<Output> {
        self.calls.push(
            std::iter::once(executable)
                .chain(args.iter().copied())
                .map(str::to_owned)
                .collect(),
        );
        let mut stderr = Vec::new();
        let mut code = 0;
        if executable == "/bin/launchctl" {
            match args[0] {
                "bootstrap" => self.launchd_loaded = true,
                "bootout" => self.launchd_loaded = false,
                "enable" => self.disabled = false,
                "disable" => self.disabled = true,
                "print" if !self.launchd_loaded => {
                    code = 3;
                    stderr = b"Could not find service".to_vec();
                }
                "print" | "kickstart" => {}
                command => panic!("unexpected launchctl command: {command}"),
            }
        }
        Ok(Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr,
        })
    }
}

fn test_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    home
}

#[test]
fn systemd_uses_only_the_user_manager_and_removes_its_own_definition() {
    let home = test_home();
    let mut manager = FixtureManager::default();
    let root = Path::new("/private/tix");
    let executable = Path::new("/private/tix-agentd");
    for action in [
        Action::Install,
        Action::Enable,
        Action::Start,
        Action::Status,
        Action::Stop,
        Action::Disable,
        Action::Uninstall,
    ] {
        manage(
            Manager::Systemd,
            action,
            root,
            executable,
            home.path(),
            &mut manager,
        )
        .unwrap();
    }
    assert!(
        manager
            .calls
            .iter()
            .all(|args| args[0] == "/usr/bin/systemctl" && args[1] == "--user")
    );
    let actions: Vec<_> = manager.calls.iter().map(|args| args[2].as_str()).collect();
    assert_eq!(
        actions,
        [
            "daemon-reload",
            "enable",
            "start",
            "status",
            "stop",
            "disable",
            "disable",
            "daemon-reload"
        ]
    );
    assert!(
        !home
            .path()
            .join(".config/systemd/user")
            .join(SYSTEMD_UNIT)
            .exists()
    );
}

#[test]
fn launchd_bootstraps_and_stops_without_restarting_the_unloaded_job() {
    let home = test_home();
    let mut manager = FixtureManager::default();
    let root = Path::new("/private/tix");
    let executable = Path::new("/private/tix-agentd");
    for action in [
        Action::Install,
        Action::Enable,
        Action::Start,
        Action::Start,
        Action::Status,
        Action::Stop,
    ] {
        manage(
            Manager::Launchd,
            action,
            root,
            executable,
            home.path(),
            &mut manager,
        )
        .unwrap();
    }
    assert!(!manager.launchd_loaded);
    assert!(!manager.disabled);
    for action in [Action::Disable, Action::Uninstall] {
        manage(
            Manager::Launchd,
            action,
            root,
            executable,
            home.path(),
            &mut manager,
        )
        .unwrap();
    }
    assert!(manager.disabled);
    assert!(
        manager
            .calls
            .iter()
            .all(|args| args[0] == "/bin/launchctl" && args[2].starts_with("gui/"))
    );
    assert!(
        !manager
            .calls
            .iter()
            .any(|args| args.contains(&"-k".to_owned()))
    );
    let actions: Vec<_> = manager.calls.iter().map(|args| args[1].as_str()).collect();
    assert_eq!(
        actions,
        [
            "enable",
            "print",
            "bootstrap",
            "print",
            "kickstart",
            "print",
            "print",
            "bootout",
            "disable",
            "print",
            "disable",
            "print"
        ]
    );
    assert!(
        !home
            .path()
            .join("Library/LaunchAgents")
            .join(LAUNCHD_PLIST)
            .exists()
    );
}

#[test]
fn refuses_to_overwrite_or_remove_foreign_definition_or_follow_symlink() {
    let home = test_home();
    let mut manager = FixtureManager::default();
    let root = Path::new("/private/tix");
    let executable = Path::new("/private/tix-agentd");
    let definition = definition_path(Manager::Systemd, home.path(), true).unwrap();
    fs::write(&definition, "user maintained").unwrap();
    fs::set_permissions(&definition, fs::Permissions::from_mode(0o600)).unwrap();
    for action in [Action::Install, Action::Uninstall] {
        assert!(
            manage(
                Manager::Systemd,
                action,
                root,
                executable,
                home.path(),
                &mut manager
            )
            .is_err()
        );
    }
    assert_eq!(fs::read_to_string(&definition).unwrap(), "user maintained");
    fs::remove_file(&definition).unwrap();
    let foreign = home.path().join("foreign");
    symlink(&foreign, &definition).unwrap();
    assert!(
        manage(
            Manager::Systemd,
            Action::Install,
            root,
            executable,
            home.path(),
            &mut manager
        )
        .is_err()
    );
    assert!(
        fs::symlink_metadata(&definition)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!foreign.exists());
    assert!(manager.calls.is_empty());
}

#[test]
fn definitions_keep_paths_in_single_arguments_and_bound_restart() {
    let root = Path::new("/private/root & <test> %h $VALUE");
    let executable = Path::new("/private/quoted \"daemon\"");

    let systemd = render(Manager::Systemd, root, executable).unwrap();
    assert!(systemd.contains(
        r#"ExecStart="/private/quoted \"daemon\"" --root "/private/root & <test> %%h $$VALUE" run"#
    ));
    assert!(systemd.contains("RestartSec=2"));
    assert!(systemd.contains("LimitNOFILE=128"));

    let launchd = render(Manager::Launchd, root, executable).unwrap();
    assert!(launchd.contains("<string>/private/quoted &quot;daemon&quot;</string>"));
    assert!(launchd.contains("<string>/private/root &amp; &lt;test&gt; %h $VALUE</string>"));
    assert!(launchd.contains("<key>ThrottleInterval</key><integer>5</integer>"));
    assert!(launchd.contains("<key>NumberOfFiles</key><integer>128</integer>"));
    assert!(
        render(
            Manager::Systemd,
            Path::new("/private/root\nExecStart=bad"),
            executable
        )
        .is_err()
    );
}
