use std::{path::Path, process::Command};
use tixology_agent_environment::{LocalWorkspace, WorkspacePool};

fn git(path: &Path, args: &[&str]) -> String {
    let result = Command::new("/usr/bin/git")
        .current_dir(path)
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

#[test]
fn process_reuse_requires_clean_exclusive_checkout() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    git(repo.path(), &["init"]);
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    let rev = git(repo.path(), &["rev-parse", "HEAD"]);
    let pool = WorkspacePool::open(state.path(), repo.path()).unwrap();
    let first = pool.acquire(LocalWorkspace::Process, &rev).unwrap();
    assert!(pool.acquire(LocalWorkspace::Process, &rev).is_err());
    let location = first.path().to_owned();
    first.finish().unwrap();
    let second = pool
        .acquire(LocalWorkspace::Process, &rev.to_uppercase())
        .unwrap();
    assert_eq!(second.path(), location);
    std::fs::write(location.join("pending"), "work").unwrap();
    assert!(second.finish().is_err());
    assert!(pool.acquire(LocalWorkspace::Process, &rev).is_err());
    assert_eq!(
        std::fs::read_to_string(location.join("pending")).unwrap(),
        "work"
    );
}

#[test]
fn workspaces_have_separate_git_configuration_and_preserve_changes() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    git(repo.path(), &["init"]);
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    let rev = git(repo.path(), &["rev-parse", "HEAD"]);
    let pool = WorkspacePool::open(state.path(), repo.path()).unwrap();
    let first = pool.acquire(LocalWorkspace::Worktree, &rev).unwrap();
    let second = pool.acquire(LocalWorkspace::Worktree, &rev).unwrap();
    assert_ne!(first.path(), second.path());
    let first_path = first.path().to_owned();
    let second_path = second.path().to_owned();
    git(
        first.path(),
        &["config", "core.fsmonitor", "/untrusted-hook"],
    );
    assert!(first.finish().is_err());
    assert!(first_path.is_dir());
    second.finish().unwrap();
    assert!(!second_path.exists());
}

#[test]
fn hidden_changes_disqualify_reuse() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    git(repo.path(), &["init"]);
    std::fs::write(repo.path().join("tracked"), "original").unwrap();
    git(repo.path(), &["add", "tracked"]);
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.test",
            "commit",
            "-m",
            "fixture",
        ],
    );
    let rev = git(repo.path(), &["rev-parse", "HEAD"]);
    let pool = WorkspacePool::open(state.path(), repo.path()).unwrap();
    let workspace = pool.acquire(LocalWorkspace::Process, &rev).unwrap();
    let tracked = workspace.path().join("tracked");
    git(
        workspace.path(),
        &["update-index", "--assume-unchanged", "tracked"],
    );
    std::fs::write(&tracked, "pending change").unwrap();
    assert!(workspace.finish().is_err());
    assert!(pool.acquire(LocalWorkspace::Process, &rev).is_err());
    assert_eq!(std::fs::read_to_string(tracked).unwrap(), "pending change");
}

#[test]
fn abandoned_checkout_is_quarantined() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        state.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    git(repo.path(), &["init"]);
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    let revision = git(repo.path(), &["rev-parse", "HEAD"]);
    let pool = WorkspacePool::open(state.path(), repo.path()).unwrap();
    let workspace = pool.acquire(LocalWorkspace::Process, &revision).unwrap();
    drop(workspace);
    assert!(pool.acquire(LocalWorkspace::Process, &revision).is_err());
}

#[test]
fn hooks_and_empty_directories_disqualify_reuse() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        state.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    git(repo.path(), &["init"]);
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    let revision = git(repo.path(), &["rev-parse", "HEAD"]);
    let pool = WorkspacePool::open(state.path(), repo.path()).unwrap();
    for name in [".git/hooks", "empty", ".git/logs/private"] {
        let workspace = pool.acquire(LocalWorkspace::Worktree, &revision).unwrap();
        let path = workspace.path().to_owned();
        std::fs::create_dir_all(path.join(name)).unwrap();
        if name == ".git/hooks" {
            std::fs::write(path.join(name).join("post-checkout"), "").unwrap();
        }
        if name == ".git/logs/private" {
            std::fs::write(path.join(name).join("data"), "retained").unwrap();
        }
        assert!(workspace.finish().is_err());
        assert!(path.join(name).is_dir());
    }
}

#[test]
fn failed_initialization_does_not_block_process_reuse() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    git(repo.path(), &["init"]);
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    let revision = git(repo.path(), &["rev-parse", "HEAD"]);
    let pool = WorkspacePool::open(state.path(), repo.path()).unwrap();
    assert!(
        pool.acquire(LocalWorkspace::Process, &"0".repeat(40))
            .is_err()
    );
    assert!(!state.path().join("process").exists());
    pool.acquire(LocalWorkspace::Process, &revision)
        .unwrap()
        .finish()
        .unwrap();
    for level in [
        tixology_agent_environment::Isolation::Container,
        tixology_agent_environment::Isolation::Vm,
    ] {
        assert_eq!(
            pool.acquire_resolved(level, &revision)
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::Unsupported
        );
    }
}
