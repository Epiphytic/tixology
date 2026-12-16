#![cfg(unix)]

use std::{
    io::Read,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Command, Stdio},
    time::Duration,
};

const ORIGIN: &str = "http://127.0.0.1:1";
const SCOPE: &str = "/task/example/";
const ISSUE: &[&str] = &["issue", "--scope", SCOPE, "--delivery", "chat"];

fn cli(origin: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    command
        .env_clear()
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 3))
        .args([
            "--origin",
            origin,
            "--project",
            "sample",
            "dashboard-invite",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn inherit(command: &mut Command, fd: Option<i32>) {
    unsafe {
        command.pre_exec(move || {
            let result = match fd {
                Some(3) => libc::fcntl(3, libc::F_SETFD, 0),
                Some(fd) => libc::dup2(fd, 3),
                None => {
                    libc::close(3);
                    0
                }
            };
            if result < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[test]
fn validates_delivery_before_issuing() {
    let file = tempfile::tempfile().unwrap();
    let unconnected =
        socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    let (disconnected, peer) = UnixStream::pair().unwrap();
    drop(peer);
    let (socket, _peer) = UnixStream::pair().unwrap();
    for (fd, extra, diagnostic) in [
        (None, vec![], "connected Unix"),
        (Some(file.as_raw_fd()), vec![], "connected Unix"),
        (Some(unconnected.as_raw_fd()), vec![], "connected Unix"),
        (Some(disconnected.as_raw_fd()), vec![], "connected Unix"),
        (Some(socket.as_raw_fd()), vec!["--debug"], "--debug"),
    ] {
        let mut command = cli(ORIGIN);
        inherit(&mut command, fd);
        let output = command.args(ISSUE).args(extra).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(diagnostic));
    }
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut command = cli(ORIGIN);
        inherit(&mut command, Some(fd));
        let stdio = Stdio::from(OwnedFd::from(socket));
        if fd == libc::STDOUT_FILENO {
            command.stdout(stdio);
        } else {
            command.stderr(stdio);
        }
        let output = command.args(ISSUE).output().unwrap();
        drop(command);
        assert_eq!(output.status.code(), Some(2));
        if fd == libc::STDOUT_FILENO {
            assert!(String::from_utf8_lossy(&output.stderr).contains("connected Unix"));
        }
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    let output = cli(ORIGIN)
        .args(["issue", "--scope", SCOPE, "--delivery", "terminal"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("terminal"));
}

#[test]
fn accepts_a_private_connected_stream_before_validating_the_target() {
    let (socket, _peer) = UnixStream::pair().unwrap();
    let mut command = cli("https://invitation.example/unexpected-path");
    inherit(&mut command, Some(socket.as_raw_fd()));
    let output = command.args(ISSUE).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        diagnostic.contains("expected a canonical HTTP(S) origin"),
        "{diagnostic}"
    );
}
