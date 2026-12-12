use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn validation_reads_turtle_without_project_credentials() {
    let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../workflow/packages/predetermined-tree.ttl");
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env("TIXOLOGY_IDENTITY_FILE", "/nonexistent/identity")
        .args(["workflow", "validate"])
        .arg(package)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        summary["id"],
        "https://tixology.dev/workflows/predetermined-tree"
    );
    assert_eq!(summary["version"], "1.0.0");
    assert_eq!(
        summary["digest"],
        "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c"
    );
}

#[test]
fn validation_bounds_stdin_and_returns_an_error() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["workflow", "validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let _result = input.write_all(&vec![b' '; 256 * 1024]);
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("exceeds a size limit"));
}

#[test]
fn validation_respects_the_workflow_role_preview_feature() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../workflow/packages");
    for (name, digest) in [
        (
            "predetermined-tree-lifecycle-preview",
            "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13",
        ),
        (
            "suggestion-pool-lifecycle-preview",
            "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4",
        ),
    ] {
        let package = directory.join(format!("{name}.ttl"));
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args(["workflow", "validate"])
            .arg(&package)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if cfg!(feature = "workflow-role-preview") {
            assert!(output.status.success(), "{}: {stderr}", package.display());
            let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                summary["id"],
                format!("https://tixology.dev/workflows/{name}")
            );
            assert_eq!(summary["version"], "0.3.0-preview");
            assert_eq!(summary["digest"], digest);
        } else {
            assert!(!output.status.success(), "{}", package.display());
            assert!(output.stdout.is_empty(), "{}", package.display());
            assert!(
                stderr.contains("closed schema"),
                "{}: {stderr}",
                package.display()
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn qualification_report_rejects_a_fifo_without_waiting_for_a_writer() {
    use std::{
        ffi::CString,
        os::unix::ffi::OsStrExt,
        thread,
        time::{Duration, Instant},
    };

    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("qualification.fifo");
    let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
    // The CString owns the terminated path for the duration of the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let mut cli = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home.path())
        .env(
            "TIXOLOGY_SECRET_KEY",
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .current_dir(home.path())
        .args([
            "--origin",
            "http://127.0.0.1:1",
            "--project",
            "fixture",
            "workflow",
            "activate",
            "https://tixology.dev/workflows/predetermined-tree",
            "--digest",
            "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
            "--expected-generation",
            "0",
            "--operation-key",
            "fixture",
            "--qualification-report",
        ])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while cli.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            cli.kill().unwrap();
            cli.wait().unwrap();
            panic!("the CLI waited for a writer on the qualification report FIFO");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = cli.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("qualification report must be a regular file"),
        "{stderr}"
    );
}

#[test]
fn staged_dispatch_arguments_require_an_explicit_phase() {
    let binary = env!("CARGO_BIN_EXE_tix");
    for args in [
        vec!["ready", "--stage", "build", "--phase", "release"],
        vec![
            "watch",
            "--stage",
            "review",
            "--phase",
            "release",
            "--task",
            "review-me",
        ],
        vec![
            "claim-next",
            "--stage",
            "integration",
            "--phase",
            "release",
            "--wait",
        ],
    ] {
        let output = std::process::Command::new(binary)
            .env_clear()
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("unexpected argument"), "{stderr}");
    }
    for args in [
        vec!["ready", "--stage", "build"],
        vec![
            "watch", "--stage", "review", "--phase", "release", "--branch", "/task/",
        ],
        vec![
            "claim-next",
            "--stage",
            "integration",
            "--phase",
            "release",
            "--turn-binding",
            "binding",
        ],
    ] {
        let output = std::process::Command::new(binary)
            .env_clear()
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Usage:"), "{stderr}");
    }
}
