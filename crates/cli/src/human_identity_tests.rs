use nostr::{Keys, ToBech32};
use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const TEST_PROCESS: &str = "human_identity_tests::identity_fixture_process";

#[test]
#[ignore = "isolated test-only signing store subprocess"]
fn identity_fixture_process() {
    use clap::{CommandFactory, FromArgMatches, parser::ValueSource};
    let Some(store) = std::env::var_os("TIX_TEST_WORKER_STORE") else {
        return;
    };
    assert!(Path::new(&store).is_dir());
    let mut args = std::env::args_os()
        .skip_while(|arg| arg != "--")
        .skip(1)
        .peekable();
    if args.peek().is_some_and(|arg| arg == "bind") {
        let key = args.nth(1).unwrap().into_string().unwrap();
        let cwd = std::env::current_dir().unwrap();
        let checkout = crate::scope_config::Checkout::discover(&cwd)
            .unwrap()
            .unwrap();
        crate::scope_config::Binding {
            origin: "http://127.0.0.1:1".into(),
            project: "fixture".into(),
            profile: "checkout".into(),
            public_key: key,
            checkout_root: Some(cwd.canonicalize().unwrap()),
        }
        .write(&checkout.repository_binding().unwrap())
        .unwrap();
        std::process::exit(0);
    }
    let mut matches = crate::Options::command()
        .try_get_matches_from(std::iter::once("tix".into()).chain(args))
        .unwrap_or_else(|error| error.exit());
    let explicit = matches.value_source("profile") == Some(ValueSource::CommandLine);
    let options = crate::Options::from_arg_matches_mut(&mut matches).unwrap();
    match crate::run(options, explicit, false) {
        Ok(()) => std::process::exit(0),
        Err((code, error)) => {
            eprintln!("{error}");
            std::process::exit(code.into());
        }
    }
}

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("keys")).unwrap();
        Self { root }
    }

    fn corrupt_inventory(&self) {
        use sha2::{Digest, Sha256};
        let directory = self.root.path().join("tixology/credentials");
        std::fs::create_dir_all(&directory).unwrap();
        let namespace = hex::encode(Sha256::digest(b""));
        std::fs::write(directory.join(format!("{namespace}.json")), "{").unwrap();
    }

    fn call(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.root.path())
            .env("XDG_CONFIG_HOME", self.root.path())
            .env("XDG_STATE_HOME", self.root.path())
            .env("TIX_TEST_WORKER_STORE", self.root.path().join("keys"))
            .current_dir(self.root.path())
            .args([
                "--exact",
                TEST_PROCESS,
                "--ignored",
                "--quiet",
                "--nocapture",
                "--",
            ])
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(input) = input {
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        }
        child.wait_with_output().unwrap()
    }

    fn success(&self, args: &[&str], input: Option<&str>) -> serde_json::Value {
        let output = self.call(args, input);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        serde_json::from_str(text.lines().last().unwrap()).unwrap()
    }

    fn reject(&self, args: &[&str], input: Option<&str>, reason: &str) {
        let output = self.call(args, input);
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason), "{error}");
        if let Some(secret) = input {
            assert!(!error.contains(secret));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        }
    }
}

#[test]
fn generated_signup_reuses_the_profile_across_processes_and_respects_pins() {
    let fixture = Fixture::new();
    let created = fixture.success(&["--profile", "human", "signup"], None);
    assert_eq!(created["profile"], "human");
    let key = created["public_key"].as_str().unwrap();
    let npub = created["npub"].as_str().unwrap();
    assert_eq!(
        created,
        fixture.success(&["--profile", "human", "whoami"], None)
    );
    for expected in [key, npub] {
        assert_eq!(
            created,
            fixture.success(
                &["--profile", "human", "signup", "--public-key", expected],
                None
            )
        );
    }
    fixture.reject(
        &["--profile", "missing", "signup", "--public-key", npub],
        None,
        "no local signing key",
    );
    assert!(!fixture.root.path().join("keys/missing").exists());
}

#[test]
fn migration_checks_identity_before_writing_and_preserves_existing_bindings() {
    let fixture = Fixture::new();
    let first = Keys::parse(&format!("{:064x}", 1)).unwrap();
    let second = Keys::parse(&format!("{:064x}", 2)).unwrap();
    let nsec = first.secret_key().to_bech32().unwrap();
    let wrong_nsec = second.secret_key().to_bech32().unwrap();
    let npub = first.public_key().to_bech32().unwrap();
    let other = second.public_key().to_hex();
    fixture.reject(
        &[
            "--profile",
            "human",
            "signup",
            "--import-stdin",
            "--public-key",
            &other,
        ],
        Some(&nsec),
        "does not match",
    );
    assert!(!fixture.root.path().join("keys/human").exists());
    let args = [
        "--profile",
        "human",
        "signup",
        "--import-stdin",
        "--public-key",
        &npub,
    ];
    let identity = fixture.success(&args, Some(&nsec));
    assert_eq!(identity["npub"], npub);
    assert_eq!(identity, fixture.success(&args, Some(&nsec)));
    fixture.reject(
        &["--profile", "human", "signup", "--import-stdin"],
        Some(&wrong_nsec),
        "does not match",
    );
    assert_eq!(
        identity,
        fixture.success(&["--profile", "human", "whoami"], None)
    );
}

#[test]
fn unavailable_store_does_not_fall_back_to_creating_a_new_key() {
    let fixture = Fixture::new();
    let blocked = fixture.root.path().join("keys/human");
    std::fs::create_dir(&blocked).unwrap();
    let command = ["--profile", "human"];
    fixture.reject(&[command[0], command[1], "signup"], None, "directory");
    fixture.reject(&[command[0], command[1], "whoami"], None, "directory");
    assert!(blocked.is_dir());
}

#[test]
fn explicit_whoami_profile_takes_precedence_over_the_pinned_checkout() {
    let fixture = Fixture::new();
    let checkout = fixture.success(&["--profile", "checkout", "signup"], None);
    let human = fixture.success(&["--profile", "human", "signup"], None);
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(fixture.root.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        fixture
            .call(&["bind", checkout["public_key"].as_str().unwrap()], None)
            .status
            .success()
    );
    fixture.corrupt_inventory();
    assert_eq!(checkout, fixture.success(&["whoami"], None));
    assert_eq!(
        human,
        fixture.success(&["--profile", "human", "whoami"], None)
    );
}

#[test]
fn explicit_whoami_ignores_malformed_inventory_outside_checkout() {
    let fixture = Fixture::new();
    let human = fixture.success(&["--profile", "human", "signup"], None);
    fixture.corrupt_inventory();
    assert_eq!(
        human,
        fixture.success(&["--profile", "human", "whoami"], None)
    );
}
