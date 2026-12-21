#[path = "scoped_defaults/recreated.rs"]
mod recreated;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const PUBLIC: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

struct Fixture {
    root: PathBuf,
    checkout: PathBuf,
    linked: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!("tix-scopes-{}", hex::encode(nonce)));
        fs::create_dir(&root).unwrap();
        let checkout = root.join("checkout");
        let linked = root.join("linked");
        let fixture = Self {
            root,
            checkout,
            linked,
        };
        fs::create_dir(&fixture.checkout).unwrap();
        fixture.git(&["init", "-q"]);
        fixture.git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Initial",
            "--allow-empty",
        ]);
        fixture.git(&[
            "worktree",
            "add",
            "--detach",
            fixture.linked.to_str().unwrap(),
        ]);
        fs::create_dir_all(fixture.checkout.join("nested/src")).unwrap();
        fs::create_dir_all(fixture.linked.join("nested/src")).unwrap();
        fixture
    }

    fn git(&self, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(&self.checkout)
            .env("HOME", &self.root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "fixture Git command failed (exit code {:?})",
            output.status.code()
        );
        String::from_utf8(output.stdout)
            .unwrap_or_else(|_| panic!("Git returned invalid fixture metadata"))
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
        command
            .args(args)
            .current_dir(cwd.join("nested/src"))
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", &self.root)
            .env_remove("TIXOLOGY_PROFILE")
            .env_remove("TIXOLOGY_SITE")
            .env_remove("TIXOLOGY_PROJECT")
            .env_remove("TIXOLOGY_ORIGIN")
            .env_remove("TIXOLOGY_IDENTITY_FILE")
            .env_remove("TIXOLOGY_SECRET_KEY")
            .env_remove("TIXOLOGY_ACCESS_TOKEN")
            .env_remove("TIXOLOGY_DPOP_SECRET_KEY");
        command
    }

    fn cli(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command(cwd, args).output().unwrap()
    }

    fn bind(
        &self,
        scope: &str,
        git_dir: &Path,
        top: &Path,
        profile: &str,
    ) -> recreated::ScopeIdentity {
        let (digest, identity) = recreated::enrollment_identity(scope, git_dir, top);
        let path = self
            .root
            .join("tixology/scopes")
            .join(format!("{}.json", hex::encode(digest)));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut binding = serde_json::json!({
            "origin": "http://127.0.0.1:1",
            "project": "fixture",
            "profile": profile,
            "public_key": PUBLIC
        });
        if scope == "repository" {
            binding["checkout_root"] = serde_json::json!(fs::canonicalize(top).unwrap());
        }
        fs::write(path, binding.to_string()).unwrap();
        identity
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn stderr(output: Output) -> String {
    assert!(!output.status.success(), "{output:?}");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn configured_repository_blocks_an_unconfigured_linked_checkout_from_a_subdirectory() {
    let fixture = Fixture::new();
    fixture.bind(
        "repository",
        &fixture.checkout.join(".git"),
        &fixture.checkout,
        "fixture-maintainer",
    );
    let output = fixture.cli(&fixture.linked, &["pubkey"]);
    assert!(stderr(output).contains("unconfigured linked worktree"));
}

#[test]
fn a_scoped_signer_cannot_be_redirected_to_an_explicitly_different_target() {
    let fixture = Fixture::new();
    fixture.bind(
        "repository",
        &fixture.checkout.join(".git"),
        &fixture.checkout,
        "fixture-maintainer",
    );
    let output = fixture.cli(
        &fixture.checkout,
        &["--origin", "http://127.0.0.1:2", "request", "GET", "/nodes"],
    );
    assert!(stderr(output).contains("origin conflicts with the configured Git scope"));
}

#[test]
fn a_linked_worktree_uses_its_own_binding_and_never_inherits_the_repository_signer() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    fixture.bind(
        "worktree",
        &common.join("worktrees/linked"),
        &fixture.linked,
        "fixture-worker",
    );
    let output = fixture.cli(
        &fixture.linked,
        &["--project", "elsewhere", "request", "GET", "/nodes"],
    );
    assert!(stderr(output).contains("project conflicts with the configured Git scope"));
}

#[test]
fn workspace_probe_requires_a_worktree_registration() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    let output = fixture.cli(&fixture.linked, &["credentials", "workspace"]);
    assert!(stderr(output).contains("no Tixology worktree binding"));
    assert!(
        !common
            .join("worktrees/linked/tixology-worktree-enrollment")
            .exists()
    );
}

#[test]
fn workspace_probe_returns_only_local_worktree_metadata() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    fixture.bind(
        "worktree",
        &common.join("worktrees/linked"),
        &fixture.linked,
        "fixture-worker",
    );
    let output = fixture.cli(&fixture.linked, &["credentials", "workspace"]);
    assert!(output.status.success(), "{output:?}");
    let reference: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reference["profile"], "fixture-worker");
    assert_eq!(reference["public_key"], PUBLIC);
    assert_eq!(reference["origin"], "http://127.0.0.1:1");
    assert_eq!(reference["project"], "fixture");
}

#[test]
fn recreated_worktree_requires_new_enrollment() {
    recreated::assert_new_enrollment_required();
}

#[test]
fn inherited_profile_cannot_override_a_worktree_binding() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    fixture.bind(
        "worktree",
        &common.join("worktrees/linked"),
        &fixture.linked,
        "fixture-worker",
    );
    let output = fixture
        .command(&fixture.linked, &["pubkey"])
        .env("TIXOLOGY_PROFILE", "fixture-maintainer")
        .output()
        .unwrap();
    assert!(
        stderr(output).contains("inherited credentials conflict with the configured Git scope")
    );
}

#[test]
fn copied_git_pointer_cannot_impersonate_the_primary_checkout() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    let impostor = fixture.root.join("impostor");
    fs::create_dir_all(impostor.join("nested/src")).unwrap();
    fs::write(
        impostor.join(".git"),
        format!("gitdir: {}\n", common.display()),
    )
    .unwrap();
    let output = fixture.cli(&impostor, &["pubkey"]);
    assert!(stderr(output).contains("enrolled primary checkout does not match"));
}

#[cfg(unix)]
#[test]
fn symlinked_checkout_path_retains_the_worktree_registration() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "worktree",
        &common.join("worktrees/linked"),
        &fixture.linked,
        "fixture-worker",
    );
    let link = fixture.root.join("symlink");
    std::os::unix::fs::symlink(&fixture.linked, &link).unwrap();
    let output = fixture.cli(&link, &["credentials", "workspace"]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("fixture-worker")
    );
}

#[test]
fn inherited_git_directory_cannot_promote_a_linked_checkout() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    let output = fixture
        .command(&fixture.linked, &["pubkey"])
        .env("GIT_DIR", &common)
        .env("GIT_COMMON_DIR", &common)
        .env("GIT_WORK_TREE", &fixture.checkout)
        .output()
        .unwrap();
    assert!(stderr(output).contains("unconfigured linked worktree"));
}

#[test]
fn copied_linked_git_pointer_cannot_enroll_another_checkout() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    let impostor = fixture.root.join("impostor");
    fs::create_dir_all(impostor.join("nested/src")).unwrap();
    fs::copy(fixture.linked.join(".git"), impostor.join(".git")).unwrap();
    let output = fixture.cli(&impostor, &["--profile", "fixture-worker", "pubkey"]);
    assert!(stderr(output).contains("Git worktree registration does not match this checkout"));
}

#[test]
fn workspace_probe_returns_the_maintainer_for_the_enrolled_primary_checkout() {
    let fixture = Fixture::new();
    let common = fixture.checkout.join(".git");
    fixture.bind(
        "repository",
        &common,
        &fixture.checkout,
        "fixture-maintainer",
    );
    let output = fixture.cli(&fixture.checkout, &["credentials", "workspace"]);
    assert!(output.status.success(), "{output:?}");
    let reference: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reference["profile"], "fixture-maintainer");
    assert!(reference.get("checkout_root").is_none());
}

#[test]
fn fully_selected_client_does_not_depend_on_git_metadata() {
    let fixture = Fixture::new();
    fixture.bind(
        "repository",
        &fixture.checkout.join(".git"),
        &fixture.checkout,
        "maintainer",
    );
    fs::write(
        fixture.linked.join(".git"),
        "gitdir: /unavailable/git/dir\n",
    )
    .unwrap();
    let result = fixture.cli(
        &fixture.linked,
        &[
            "--profile",
            "operator",
            "--origin",
            "http://127.0.0.1:1",
            "--project",
            "test",
            "credentials",
            "attach",
            "--pid",
            "5",
        ],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(stderr(fixture.cli(&fixture.linked, &["pubkey"])).contains("Git"));
}

#[test]
fn an_explicit_session_selection_can_reach_its_broker_from_another_bound_checkout() {
    let fixture = Fixture::new();
    fixture.bind(
        "repository",
        &fixture.checkout.join(".git"),
        &fixture.checkout,
        "fixture-maintainer",
    );
    let run = |capability| {
        fixture
            .command(&fixture.checkout, &["pubkey"])
            .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:2")
            .env("TIXOLOGY_PROJECT", "selected")
            .env("TIXOLOGY_PROFILE", "selected-worker")
            .env(
                "TIXOLOGY_SESSION_SOCKET",
                fixture.root.join("nonexistent-socket"),
            )
            .env("TIXOLOGY_SESSION_CAPABILITY", capability)
            .output()
            .unwrap()
    };
    assert!(stderr(run("0".repeat(64))).contains("origin conflicts with the configured Git scope"));
    assert!(stderr(run("1".repeat(64))).contains("signing session is unavailable"));
}

#[test]
fn explicit_workspace_reports_only_the_exact_active_linked_registration() {
    let fixture = Fixture::new();
    let profile = "tree-0123456789abcdef01234567";
    fixture.bind(
        "worktree",
        &fixture.checkout.join(".git/worktrees/linked"),
        &fixture.linked,
        profile,
    );
    let path = fixture.linked.to_str().unwrap();
    let call = |project| {
        fixture
            .command(
                &fixture.checkout,
                &[
                    "credentials",
                    "workspace",
                    "--workspace",
                    path,
                    "--origin",
                    "http://127.0.0.1:1",
                    "--project",
                    project,
                ],
            )
            .env("TIXOLOGY_SESSION_SOCKET", "/fixture/no-broker")
            .env("TIXOLOGY_PROFILE", "fixture-issuer")
            .output()
            .unwrap()
    };
    let output = call("fixture");
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["public_key"], PUBLIC);
    assert_eq!(report["profile"], profile);
    assert!(stderr(call("other")).contains("project conflicts"));

    let registration = fs::read_dir(fixture.root.join("tixology/scopes"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::copy(&registration, registration.with_extension("pending.json")).unwrap();
    assert!(stderr(call("fixture")).contains("enrollment is pending"));
}
