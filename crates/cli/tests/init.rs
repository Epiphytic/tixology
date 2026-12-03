use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("tix-init-{}-{nonce}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn cli(&self, alias: &str) -> Command {
        let binary = match alias {
            "tix" => env!("CARGO_BIN_EXE_tix"),
            "tixology" => env!("CARGO_BIN_EXE_tixology"),
            _ => unreachable!(),
        };
        let mut cli = Command::new(binary);
        cli.current_dir(&self.0)
            .env_clear()
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", &self.0)
            .env(
                "TIXOLOGY_SECRET_KEY",
                "0000000000000000000000000000000000000000000000000000000000000003",
            );
        cli
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn both_cli_names_report_the_build_version() {
    let sandbox = Sandbox::new();
    let version = option_env!("TIX_RELEASE_VERSION")
        .filter(|value| !value.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    for alias in ["tix", "tixology"] {
        let output = sandbox.cli(alias).arg("--version").output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            format!("{alias} {version}")
        );
    }
}

#[test]
fn init_configures_a_client_outside_a_checkout() {
    let sandbox = Sandbox::new();
    let output = sandbox.cli("tix").arg("init").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("http://127.0.0.1:8787"));
    assert!(stdout.contains("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"));
    assert!(stdout.contains("tix bootstrap"));

    let config = sandbox.0.join("tixology/client.env");
    let original = fs::read_to_string(&config).unwrap();
    assert!(!original.contains("PROFILE="));
    let output = sandbox
        .cli("tixology")
        .args(["init", "local", "--origin", "http://example.com"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_to_string(config).unwrap(), original);
}

#[test]
fn deployment_init_describes_checkout_requirement() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .cli("tixology")
        .args(["init", "deploy", "dev"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Tixology checkout"));
    assert!(stderr.contains("--repo"));
}

#[test]
fn deploy_init_loads_the_explicit_checkout() {
    let sandbox = Sandbox::new();
    let repo = sandbox.0.join("checkout");
    fs::create_dir_all(repo.join("deploy/cloudflare")).unwrap();
    fs::write(repo.join("deploy/cloudflare/deploy.sh"), "").unwrap();
    fs::write(
        repo.join(".env"),
        "invalid configuration
",
    )
    .unwrap();

    let output = sandbox
        .cli("tix")
        .args(["init", "deploy", "staging", "--repo"])
        .arg(&repo)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("literal KEY=VALUE assignments")
    );
    assert!(repo.join(".env.lock").is_file());
}

#[test]
fn explicit_credentials_can_load_a_pubkey_with_a_broken_client_config() {
    let sandbox = Sandbox::new();
    let config_dir = sandbox.0.join("tixology");
    fs::create_dir(&config_dir).unwrap();
    fs::write(config_dir.join("client.env"), "bad assignment").unwrap();
    let output = sandbox.cli("tix").arg("pubkey").output().unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn nonexistent_repo_is_a_named_input_error() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .cli("tix")
        .args(["init", "deploy", "--repo", "missing-checkout"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("missing-checkout")
    );
}
