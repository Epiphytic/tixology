use std::{
    env, fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use tixology_agent_terminal::{Backend, CommandSpec, Error, Geometry, MAX_SCREEN_LINES, Session};

struct Fixture {
    _root: tempfile::TempDir,
    session: Session,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.session.stop();
    }
}

impl Fixture {
    fn start(backend: Backend, commands: &str, geometry: Geometry) -> Self {
        let fixture = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(env::var_os("HOME").unwrap())
            .unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let terminal = root.join("terminal");
        fs::DirBuilder::new().mode(0o700).create(&terminal).unwrap();
        let script = root.join("fixture.sh");
        fs::write(&script, format!("{commands}\n/bin/sleep 12\n")).unwrap();
        let command = CommandSpec {
            executable: PathBuf::from("/bin/sh"),
            args: vec![script.into_os_string()],
            directory: root,
        };
        let session = Session::start(backend, &terminal, &command, geometry).unwrap();
        Self {
            _root: fixture,
            session,
        }
    }

    fn await_content(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let observation = self.session.screen(MAX_SCREEN_LINES).unwrap();
            if observation
                .bytes
                .windows(needle.len())
                .any(|bytes| bytes == needle.as_bytes())
            {
                return;
            }
            assert!(Instant::now() < deadline, "screen fixture deadline");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn backends() -> Vec<Backend> {
    let mut backends = vec![Backend::Direct];
    let path = env::var_os("PATH").unwrap();
    if let Some(executable) = env::split_paths(&path)
        .map(|path| path.join("tmux"))
        .find(|path| path.is_file())
    {
        backends.push(Backend::Tmux { executable });
    } else {
        assert!(
            env::var_os("TIX_TEST_REQUIRE_TMUX").is_none(),
            "tmux is required"
        );
        eprintln!("skipping tmux capture fixtures because tmux is not installed");
    }
    backends
}

#[test]
fn screen_renders_ansi_and_unicode_and_includes_scrollback() {
    let scripts = r#"
for row in 1 2 3 4 5 6 7 8 9 ; do printf 'history-%s\n' "$row"; done
printf '\033[31moverwritten-canary\r\033[2Kvisible\033[0m\n'
printf '\033]0;title-canary\007\033[32m雪🪺\033[0m\nready\n'
"#;
    for backend in backends() {
        let mut fixture = Fixture::start(
            backend,
            scripts,
            Geometry {
                rows: 5,
                columns: 60,
            },
        );
        fixture.await_content("ready\n");
        assert!(matches!(
            fixture.session.screen(0),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            fixture.session.screen(MAX_SCREEN_LINES + 1),
            Err(Error::InvalidInput(_))
        ));
        let newest = fixture.session.screen(3).unwrap();
        assert_eq!(newest.bytes, "visible\n雪🪺\nready\n".as_bytes());
        let wide = fixture.session.screen(12).unwrap();
        let text = std::str::from_utf8(&wide.bytes).unwrap();
        assert!(text.starts_with("history-1\n"));
        assert!(!text.contains("canary"));
        assert!(!text.contains('\x1b'));
    }
}

#[test]
fn screen_keeps_complete_recent_lines_within_the_byte_limit() {
    let line = "雪".repeat(240);
    let script = format!(
        "i=0\nwhile [ \"$i\" -lt 127 ]; do printf '%s\\n' '{line}'; i=$((i + 1)); done\nprintf 'latest\\n'"
    );
    for backend in backends() {
        let mut fixture = Fixture::start(
            backend,
            &script,
            Geometry {
                rows: 128,
                columns: 500,
            },
        );
        fixture.await_content("latest\n");
        let screen = fixture.session.screen(128).unwrap();
        let text = std::str::from_utf8(&screen.bytes).unwrap();
        assert!(screen.truncated);
        assert!(text.len() <= 64 * 1024);
        assert!(text.ends_with("latest\n"));
        assert!(
            text.lines()
                .filter(|&row| row != "latest")
                .all(|row| row == line)
        );
    }
}

#[test]
fn screen_never_returns_a_wrap_suffix_as_a_whole_line() {
    let program = r#"
printf 'prefix-is-privatapproved\n'
printf 'ready\n'
"#;
    for backend in backends() {
        let mut fixture = Fixture::start(
            backend,
            program,
            Geometry {
                rows: 2,
                columns: 16,
            },
        );
        fixture.await_content("ready\n");
        let recent = fixture.session.screen(2).unwrap();
        let text = std::str::from_utf8(&recent.bytes).unwrap();
        assert!(text.ends_with("ready\n"));
        assert!(!text.lines().any(|line| line == "approved"));
    }
}

#[test]
fn screen_one_keeps_a_clean_standalone_first_line() {
    for backend in backends() {
        let mut fixture = Fixture::start(
            backend,
            "printf 'approved\\n'",
            Geometry {
                rows: 4,
                columns: 24,
            },
        );
        fixture.await_content("approved\n");
        assert_eq!(fixture.session.screen(1).unwrap().bytes, b"approved\n");
    }
}
