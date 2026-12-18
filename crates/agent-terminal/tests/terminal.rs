use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;
use tixology_agent_terminal::{
    Backend, Checkpoint, CommandSpec, Error, Exit, Geometry, Session, State,
};

const START: Geometry = Geometry {
    columns: 80,
    rows: 24,
};
const RESIZED: Geometry = Geometry {
    columns: 101,
    rows: 37,
};
const PASTE: &str = "first line: ; kill-server\n雪🪺 & $(literal)\nlast line";

struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Self {
        Self(
            tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(env::var_os("HOME").unwrap())
                .unwrap(),
        )
    }

    fn root(&self) -> PathBuf {
        self.0.path().canonicalize().unwrap()
    }

    fn command(&self, mode: &str) -> CommandSpec {
        let directory = self.root();
        publish(&directory.join("terminal-child-mode"), mode.as_bytes());
        let executable = directory.join("terminal-child");
        fs::copy(env::current_exe().unwrap(), &executable).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        child_spec(directory)
    }

    fn read(&self, name: &str) -> Vec<u8> {
        let path = self.root().join(name);
        until(|| fs::read(&path).ok())
    }
}

fn publish(path: &Path, bytes: &[u8]) {
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    let mut file = tempfile::NamedTempFile::new_in(parent.unwrap_or(Path::new("."))).unwrap();
    file.write_all(bytes).unwrap();
    file.persist(path).unwrap();
}

fn child_spec(directory: PathBuf) -> CommandSpec {
    CommandSpec {
        executable: directory.join("terminal-child"),
        args: [
            "--exact",
            "terminal_fixture_process",
            "--nocapture",
            "--quiet",
        ]
        .into_iter()
        .map(Into::into)
        .collect(),
        directory,
    }
}

struct Owned(Session);

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.stop();
    }
}

fn until<T>(mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(result) = check() {
            return result;
        }
        assert!(Instant::now() < deadline, "fixture deadline reached");
        thread::sleep(Duration::from_millis(10));
    }
}

fn tmux_binary() -> Option<PathBuf> {
    let binary = env::var_os("PATH")
        .into_iter()
        .flat_map(|path| env::split_paths(&path).collect::<Vec<_>>())
        .map(|path| path.join("tmux"))
        .find(|path| path.is_file());
    if binary.is_none() {
        assert!(
            env::var_os("TIX_TEST_REQUIRE_TMUX").is_none(),
            "tmux is required for these tests"
        );
        eprintln!("skipping tmux terminal fixture because tmux is not installed");
    }
    binary
}

#[test]
fn terminal_fixture_process() {
    let Ok(mode) = fs::read_to_string("terminal-child-mode") else {
        return;
    };
    if mode == "early-exit" {
        until(|| Path::new("exit-child").exists().then_some(()));
        std::process::exit(7);
    }
    let mut term = std::mem::MaybeUninit::uninit();
    // SAFETY: The fixture is running with its stdin connected to a PTY.
    unsafe {
        assert_eq!(libc::getpid(), libc::getpgrp());
        assert_eq!(libc::getpgrp(), libc::tcgetpgrp(libc::STDIN_FILENO));
        assert_eq!(libc::tcgetattr(libc::STDIN_FILENO, term.as_mut_ptr()), 0);
        let mut term = term.assume_init();
        libc::cfmakeraw(&mut term);
        assert_eq!(libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term), 0);
    }
    if mode == "stubborn" {
        // The alarm bounds the fixture lifetime even when stop fails.
        unsafe {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
            libc::alarm(4);
        }
        publish(
            Path::new("stubborn-pid"),
            std::process::id().to_string().as_bytes(),
        );
        loop {
            // SAFETY: Only this isolated fixture process waits here.
            unsafe { libc::pause() };
        }
    }
    if mode == "large-capture" {
        let row = format!("{}\r\n", "x".repeat(490));
        io::stdout().write_all(row.repeat(180).as_bytes()).unwrap();
        io::stdout().flush().unwrap();
        publish(Path::new("large-ready"), b"ready");
        // SAFETY: This fixture stays alive for the stop test, with a watchdog.
        unsafe {
            libc::alarm(12);
            loop {
                libc::pause();
            }
        }
    }
    let bracket = mode == "tmux";
    let mut stdin = io::stdin().lock();
    if bracket {
        io::stdout().write_all(b"\x1b[?2004h\x1b[6n").unwrap();
        io::stdout().flush().unwrap();
        // A cursor report acknowledges the preceding bracketed-paste mode.
        let mut response = Vec::new();
        while response.len() < 32 && !response.ends_with(b"R") {
            let mut byte = [0];
            stdin.read_exact(&mut byte).unwrap();
            response.extend_from_slice(&byte);
        }
        assert!(response.starts_with(b"\x1b[") && response.ends_with(b"R"));
    }
    publish(Path::new("ready"), b"ready");
    let mut buffer = vec![0; PASTE.len() + if bracket { 12 } else { 0 }];
    stdin.read_exact(&mut buffer).unwrap();
    let mut size = std::mem::MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: TIOCGWINSZ initializes the supplied winsize on success.
    let size = unsafe {
        assert_eq!(
            libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()),
            0
        );
        size.assume_init()
    };
    publish(
        Path::new("size"),
        format!("{}x{}", size.ws_col, size.ws_row).as_bytes(),
    );
    publish(Path::new("received"), &buffer);
    let mut interrupt = [0; 1];
    stdin.read_exact(&mut interrupt).unwrap();
    publish(Path::new("interrupt"), &interrupt);
    std::process::exit(7);
}

#[test]
fn stop_confirms_stubborn_pane_has_exited_before_removing_session() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let mut session = Owned(
        Session::start(
            Backend::Tmux { executable },
            &fixture.root(),
            &fixture.command("stubborn"),
            START,
        )
        .unwrap(),
    );
    let pid: libc::pid_t = str::from_utf8(&fixture.read("stubborn-pid"))
        .unwrap()
        .parse()
        .unwrap();
    let start = Instant::now();
    session.0.stop().unwrap();
    eprintln!("stubborn pane stop completed in {:?}", start.elapsed());
    let gone_at_return = process_gone(pid);
    if !gone_at_return {
        until(|| process_gone(pid).then_some(()));
    }
    assert!(
        gone_at_return,
        "stop returned before the owned pane process exited"
    );
}

fn process_gone(pid: libc::pid_t) -> bool {
    // SAFETY: Signal 0 checks the fixture process without sending a signal.
    let result = unsafe { libc::kill(pid, 0) };
    result == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[test]
fn wide_tmux_observation_is_bounded_and_marks_truncation() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let mut session = Owned(
        Session::start(
            Backend::Tmux { executable },
            &fixture.root(),
            &fixture.command("large-capture"),
            Geometry {
                columns: 500,
                rows: 200,
            },
        )
        .unwrap(),
    );
    assert_eq!(fixture.read("large-ready"), b"ready");
    let mut observer = session.0.attach().unwrap();
    let start = Instant::now();
    let observation = until(|| {
        let observed = observer.read().unwrap();
        observed.truncated.then_some(observed)
    });
    assert_eq!(observation.bytes.len(), 64 * 1024);
    eprintln!(
        "500x200 terminal with 180 rows of 490 characters captured {} bytes in {:?}",
        observation.bytes.len(),
        start.elapsed()
    );
    assert!(
        observation
            .bytes
            .iter()
            .filter(|&&byte| byte == b'x')
            .count()
            > 60 * 1024
    );
    observer.detach();
    session.0.stop().unwrap();
}

#[test]
fn stale_process_birth_keeps_running_pane_and_socket_intact() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let mut original = Owned(
        Session::start(
            Backend::Tmux { executable },
            &fixture.root(),
            &fixture.command("direct"),
            START,
        )
        .unwrap(),
    );
    assert_eq!(fixture.read("ready"), b"ready");
    let mut saved = serde_json::to_value(original.0.checkpoint().unwrap()).unwrap();
    let socket = Path::new(saved["directory"].as_str().unwrap()).join("s");
    let birth = saved["birth"]["seconds_or_ticks"].as_u64().unwrap();
    saved["birth"]["seconds_or_ticks"] = serde_json::json!(birth + 1);
    let checkpoint: Checkpoint = serde_json::from_value(saved).unwrap();
    let mut stale = Session::resume(&checkpoint).unwrap();
    assert!(matches!(stale.stop(), Err(Error::IdentityMismatch)));
    assert!(socket.exists());
    assert_eq!(original.0.inspect().unwrap().state, State::Running);
    original.0.stop().unwrap();
}

fn expect_io(fixture: &Fixture, session: &mut Session, bracket: bool) {
    session.resize(RESIZED).unwrap();
    assert_eq!(session.inspect().unwrap().geometry, RESIZED);
    {
        let mut observer = session.attach().unwrap();
        let _ = observer.read().unwrap();
        observer.detach();
    }
    assert_eq!(session.inspect().unwrap().state, State::Running);
    assert!(matches!(
        session.deliver("\x1b[201~"),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        session.deliver("break\u{85}"),
        Err(Error::InvalidInput(_))
    ));
    session.deliver(PASTE).unwrap();
    let expected = if bracket {
        format!("\x1b[200~{PASTE}\x1b[201~")
    } else {
        PASTE.to_owned()
    };
    assert_eq!(fixture.read("received"), expected.as_bytes());
    assert_eq!(fixture.read("size"), b"101x37");
    session.interrupt().unwrap();
    assert_eq!(fixture.read("interrupt"), [3]);
    until(|| (session.inspect().unwrap().state == State::Exited(Exit::Code(7))).then_some(()));
    assert!(matches!(
        session.deliver("later"),
        Err(Error::DeadPane(Exit::Code(7)))
    ));
    session.stop().unwrap();
}

#[test]
fn direct_owns_the_group_and_publishes_child_exit_without_a_resume_token() {
    let fixture = Fixture::new();
    let mut session = Owned(
        Session::start(
            Backend::Direct,
            &fixture.root(),
            &fixture.command("direct"),
            START,
        )
        .unwrap(),
    );
    assert_eq!(fixture.read("ready"), b"ready");
    assert!(matches!(session.0.checkpoint(), Err(Error::Unsupported)));
    expect_io(&fixture, &mut session.0, false);
}

#[test]
fn private_tmux_resumes_a_live_pane_and_preserves_literal_bracketed_paste() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    fixture.command("tmux");
    let creation = Command::new(env::current_exe().unwrap())
        .args(["--exact", "terminal_creator_process", "--quiet"])
        .env("TIX_TEST_PRIVATE_TMUX", &executable)
        .current_dir(fixture.root())
        .output()
        .unwrap();
    assert!(creation.status.success());
    let serialized = fixture.read("checkpoint.json");
    let decoded: Checkpoint = serde_json::from_slice(&serialized).unwrap();
    let mut session = Owned(Session::resume(&decoded).unwrap());
    assert_eq!(fixture.read("ready"), b"ready");
    let state: Value = serde_json::from_slice(&serialized).unwrap();
    let socket = Path::new(state["directory"].as_str().unwrap()).join("s");
    expect_io(&fixture, &mut session.0, true);
    assert!(!socket.exists());
    assert!(matches!(
        Session::resume(&decoded),
        Err(Error::MissingSocket)
    ));
}

#[test]
fn terminal_creator_process() {
    let Some(executable) = env::var_os("TIX_TEST_PRIVATE_TMUX") else {
        return;
    };
    let root = env::current_dir().unwrap().canonicalize().unwrap();
    let mut session = Session::start(
        Backend::Tmux {
            executable: executable.into(),
        },
        &root,
        &child_spec(root.clone()),
        START,
    )
    .unwrap();
    let checkpoint = session.checkpoint().unwrap();
    publish(
        &root.join("checkpoint.json"),
        &serde_json::to_vec(&checkpoint).unwrap(),
    );
}

#[test]
fn wrong_capability_and_replaced_socket_are_refused_without_recreating() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let mut session = Owned(
        Session::start(
            Backend::Tmux { executable },
            &fixture.root(),
            &fixture.command("tmux"),
            START,
        )
        .unwrap(),
    );
    let checkpoint = session.0.checkpoint().unwrap();
    let mut state = serde_json::to_value(&checkpoint).unwrap();
    let socket = Path::new(state["directory"].as_str().unwrap()).join("s");
    state["capability"][0] =
        serde_json::json!((state["capability"][0].as_u64().unwrap() + 1) % 256);
    let wrong: Checkpoint = serde_json::from_value(state).unwrap();
    assert!(matches!(
        Session::resume(&wrong),
        Err(Error::IdentityMismatch)
    ));

    let renamed = socket.with_file_name("moved");
    fs::rename(&socket, &renamed).unwrap();
    let missing = Session::resume(&checkpoint);
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let replaced = Session::resume(&checkpoint);
    drop(listener);
    fs::remove_file(&socket).unwrap();
    fs::rename(renamed, &socket).unwrap();
    assert!(matches!(missing, Err(Error::MissingSocket)));
    assert!(matches!(replaced, Err(Error::IdentityMismatch)));
    assert_eq!(session.0.inspect().unwrap().state, State::Running);
    session.0.stop().unwrap();
}

#[test]
fn startup_rechecks_an_authenticated_pane_with_a_stale_running_report() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let wrapper = fixture.root().join("tmux");
    let real = fixture.root().join("tmux.real");
    fs::copy(executable, &real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    // Replay an authenticated running report twice after the real child exits.
    fs::write(
        &wrapper,
        br#"#!/bin/sh
if test "$7" = display-message; then
    if ! test -f "$0.snapshot"; then
        "$0.real" "$@" > "$0.snapshot" || exit 1
        : > "${0%/*}/exit-child"
        while ! "$0.real" "$@" | awk -F '|' '$9 == 1 { found = 1 } END { exit !found }'; do
            sleep 0.01
        done
        cat "$0.snapshot"
        exit
    fi
    if ! test -f "$0.replayed"; then
        : > "$0.replayed"
        cat "$0.snapshot"
        exit
    fi
fi
exec "$0.real" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut session = Owned(
        Session::start(
            Backend::Tmux {
                executable: wrapper,
            },
            &fixture.root(),
            &fixture.command("early-exit"),
            START,
        )
        .unwrap(),
    );
    assert_eq!(
        session.0.inspect().unwrap().state,
        State::Exited(Exit::Code(7))
    );
    session.0.stop().unwrap();
}

#[test]
fn failed_start_does_not_create_private_server_state() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let program = CommandSpec {
        executable: fixture.root().join("nonexistent"),
        args: Vec::new(),
        directory: fixture.root(),
    };
    assert!(matches!(
        Session::start(
            Backend::Tmux { executable },
            &fixture.root(),
            &program,
            START
        ),
        Err(Error::Startup)
    ));
    assert_eq!(fs::read_dir(fixture.root()).unwrap().count(), 0);
}

#[test]
fn ambiguous_backend_reply_fails_closed_and_keeps_original_session() {
    let Some(executable) = tmux_binary() else {
        return;
    };
    let fixture = Fixture::new();
    let wrapper = fixture.root().join("tmux");
    let real = fixture.root().join("tmux.real");
    fs::copy(executable, &real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        &wrapper,
        br#"#!/bin/sh
if test -f "$0.refuse"; then
    printf '%s\n' 'private diagnostic fixture' >&2
    exit 1
fi
exec "$0.real" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut session = Owned(
        Session::start(
            Backend::Tmux {
                executable: wrapper.clone(),
            },
            &fixture.root(),
            &fixture.command("tmux"),
            START,
        )
        .unwrap(),
    );
    let checkpoint = session.0.checkpoint().unwrap();
    let refusal = fixture.root().join("tmux.refuse");
    fs::write(&refusal, b"").unwrap();
    let inspect = session.0.inspect();
    let resume = Session::resume(&checkpoint);
    fs::remove_file(refusal).unwrap();
    assert!(matches!(inspect, Err(Error::Ambiguous)));
    assert!(matches!(resume, Err(Error::Ambiguous)));
    let moved = wrapper.with_file_name("tmux.saved");
    let replacement = wrapper.with_file_name("tmux.replacement");
    fs::write(&replacement, b"#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&wrapper, &moved).unwrap();
    fs::rename(replacement, &wrapper).unwrap();
    let replaced_executable = Session::resume(&checkpoint);
    fs::rename(&moved, &wrapper).unwrap();
    assert!(matches!(replaced_executable, Err(Error::IdentityMismatch)));
    assert_eq!(session.0.inspect().unwrap().state, State::Running);
    session.0.stop().unwrap();
}
