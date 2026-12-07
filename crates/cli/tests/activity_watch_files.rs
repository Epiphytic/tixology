#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::symlink,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

#[test]
fn reports_native_changes_after_registration_and_flushes() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let git_dir = tempfile::tempdir().unwrap();
    symlink(outside.path(), root.path().join("linked")).unwrap();
    let (mut watcher, mut input, messages) = watch_fixture(root.path(), git_dir.path());
    let timeout = Duration::from_secs(5);
    fs::write(outside.path().join("private"), "").unwrap();
    fs::write(root.path().join("first"), "").unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        let event = messages
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("native change event");
        assert_ne!(event["path"], "linked/private");
        if event["op"] == "create" && event["path"] == "first" {
            break;
        }
    }

    fs::write(root.path().join("before-barrier"), "").unwrap();
    writeln!(input, "flush").unwrap();
    let mut before_barrier = false;
    let deadline = Instant::now() + timeout;
    loop {
        let event = messages
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("flush acknowledgment");
        assert_ne!(event["path"], "linked/private");
        assert!(event["gap"].is_null(), "{event}");
        if event["op"] == "create" && event["path"] == "before-barrier" {
            before_barrier = true;
        }
        if event == json!({"flushed": true}) {
            assert!(
                before_barrier,
                "pre-fence creation must precede acknowledgment"
            );
            break;
        }
    }
    drop(input);
    assert!(watcher.wait().unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn invalidates_the_moved_watch_before_reporting_later_paths() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let git_dir = tempfile::tempdir().unwrap();
    let watched = root.path().join("watched");
    let moved = outside.path().join("moved");
    fs::create_dir(&watched).unwrap();
    let (mut child, mut input, events) = watch_fixture(root.path(), git_dir.path());

    // Queue both the move and a later event from the watched inode outside the
    // root before the helper can consume either event.
    let pid = child.id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let mut state = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid, &mut state, libc::WUNTRACED) },
        pid
    );
    assert!(libc::WIFSTOPPED(state));
    let moved_result = fs::rename(&watched, &moved)
        .and_then(|()| symlink(&moved, &watched))
        .and_then(|()| fs::write(moved.join("outside-only"), ""));
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    moved_result.unwrap();

    writeln!(input, "flush").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let event = events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("flush acknowledgment");
        assert_ne!(event["path"], "watched/outside-only");
        if event["flushed"] == true {
            assert_ne!(event["fenced"], false);
            break;
        }
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn reports_when_the_directory_watch_budget_is_exhausted() {
    let root = tempfile::tempdir().unwrap();
    let git_dir = tempfile::tempdir().unwrap();
    for number in 0..600 {
        fs::create_dir(root.path().join(number.to_string())).unwrap();
    }
    let (mut child, mut input, events) = watch_fixture(root.path(), git_dir.path());
    writeln!(input, "flush").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut covered_gap = false;
    loop {
        let event = events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("flush acknowledgment");
        covered_gap |= event["gap"] == "unavailable" && event["persistent"] == true;
        if event["flushed"] == true {
            assert_ne!(event["fenced"], false);
            assert!(
                covered_gap,
                "bounded registration must report incomplete coverage"
            );
            break;
        }
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn excluded_build_directories_do_not_consume_the_watch_budget() {
    let root = tempfile::tempdir().unwrap();
    let git_dir = tempfile::tempdir().unwrap();
    let target = root.path().join("TaRgEt");
    fs::create_dir(&target).unwrap();
    for number in 0..600 {
        fs::create_dir(target.join(number.to_string())).unwrap();
    }
    fs::create_dir(root.path().join("source")).unwrap();
    let (mut child, mut input, events) = watch_fixture(root.path(), git_dir.path());
    fs::write(root.path().join("source/visible"), "").unwrap();
    writeln!(input, "flush").unwrap();
    let mut observed = false;
    loop {
        let event = events.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(
            event["persistent"], true,
            "excluded directories consumed coverage"
        );
        observed |= event["path"] == "source/visible";
        if event["flushed"] == true {
            assert!(observed);
            break;
        }
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn reports_persistent_incomplete_coverage_after_root_watch_is_lost() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("checkout");
    let moved = parent.path().join("moved");
    let git_dir = tempfile::tempdir().unwrap();
    fs::create_dir(&root).unwrap();
    let (mut child, mut input, events) = watch_fixture(&root, git_dir.path());
    fs::rename(&root, &moved).unwrap();
    fs::rename(&moved, &root).unwrap();
    writeln!(input, "flush").unwrap();
    let mut reported = false;
    loop {
        let event = events.recv_timeout(Duration::from_secs(5)).unwrap();
        reported |= event["gap"] == "unavailable" && event["persistent"] == true;
        if event["flushed"] == true {
            assert!(reported, "the root watch no longer covers later windows");
            break;
        }
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}

fn watch_fixture(
    root: &std::path::Path,
    git_dir: &std::path::Path,
) -> (
    std::process::Child,
    std::process::ChildStdin,
    mpsc::Receiver<Value>,
) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .arg("activity-watch-files")
        .arg(root)
        .arg("--git-dir")
        .arg(git_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, events) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let message = serde_json::from_str::<Value>(&line.unwrap()).unwrap();
            if sender.send(message).is_err() {
                break;
            }
        }
    });
    assert_eq!(
        events
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher readiness"),
        json!({"ready": true})
    );
    (child, input, events)
}
