use std::{
    env, fs, io,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use tixology_agent_transport::{
    Engine, Error, Launch, Plugin, ProcessIdentity, Session, TurnOutcome,
};

const PROMPT: &str = "private marker\n雪";
const CODEX_MODEL: &str = "gpt-6.2";
const SOL_MODEL: &str = "gpt-6.2-sol";
const CLAUDE_MODEL: &str = "claude-sonnet-4-6";

struct Fixture {
    _root: tempfile::TempDir,
    launch: Launch,
}

impl Fixture {
    fn new(engine: Engine, mode: &str) -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = root.path().canonicalize().unwrap();
        let launch = Self::prepare(directory, engine, mode);
        Self {
            _root: root,
            launch,
        }
    }

    fn prepare(directory: PathBuf, engine: Engine, mode: &str) -> Launch {
        let executable = directory.join("mock");
        fs::write(&executable, include_str!("fixtures/native.py")).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let worktree = directory.join("work");
        let home = directory.join("home");
        let plugin = directory.join("plugin");
        let agents = plugin.join(".agents");
        let manifest = agents.join("plugins");
        let content = plugin.join("content");
        for path in [&worktree, &home, &plugin, &agents, &manifest, &content] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        fs::write(worktree.join("fixture-mode"), mode).unwrap();
        let manifest = manifest.join("marketplace.json");
        fs::write(&manifest, br#"{"name":"local","plugins":[{"name":"fixture","source":{"source":"local","path":"./content"}}]}"#).unwrap();
        fs::set_permissions(manifest, fs::Permissions::from_mode(0o600)).unwrap();
        let (model, id) = match engine {
            Engine::Codex => (CODEX_MODEL, "fixture@local"),
            Engine::Sol => (SOL_MODEL, "fixture@local"),
            Engine::Claude => (CLAUDE_MODEL, "fixture@inline"),
            Engine::OpenCode => unreachable!("uses its own ACP fixture"),
        };
        Launch {
            engine,
            executable,
            worktree,
            home,
            model: model.into(),
            plugins: vec![Plugin {
                id: id.into(),
                source: Some(plugin),
            }],
            loopback: None,
            startup_timeout: Duration::from_secs(3),
            turn_timeout: Duration::from_secs(3),
        }
    }

    fn prompts(&self) -> Vec<String> {
        let path = self.launch.worktree.join("prompts.jsonl");
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

#[test]
fn authenticates_start_and_two_native_turn_receipts() {
    for engine in [Engine::Codex, Engine::Sol, Engine::Claude] {
        let fixture = Fixture::new(engine, "normal");
        let mut session = Session::start(&fixture.launch).unwrap();
        assert_eq!(session.startup().engine, engine);
        assert_eq!(session.startup().model, fixture.launch.model);
        assert_eq!(session.startup().home, fixture.launch.home);
        assert_eq!(
            session.startup().plugins.iter().collect::<Vec<_>>(),
            [&fixture.launch.plugins[0].id]
        );
        assert!(!fixture.prompts().iter().any(|text| text == PROMPT));
        let accepted = session.submit(PROMPT).unwrap();
        assert_eq!(accepted.session_id, session.startup().session_id);
        assert!(matches!(session.submit("overlap"), Err(Error::Outstanding)));
        let completed = session.wait(&accepted).unwrap();
        assert_eq!(completed.turn_id, accepted.turn_id);
        assert_eq!(completed.outcome, TurnOutcome::Succeeded);
        let second = session.submit("second").unwrap();
        assert_ne!(second.turn_id, accepted.turn_id);
        assert_eq!(
            session.wait(&second).unwrap().outcome,
            TurnOutcome::Succeeded
        );
        assert_eq!(
            fixture
                .prompts()
                .iter()
                .filter(|text| *text == PROMPT)
                .count(),
            1
        );
        session.stop().unwrap();
    }
}

#[test]
fn model_and_inventory_drift_never_release_sensitive_input() {
    for engine in [Engine::Codex, Engine::Claude] {
        for mode in ["wrong-model", "missing-plugins", "extra-plugin"] {
            let fixture = Fixture::new(engine, mode);
            assert!(matches!(
                Session::start(&fixture.launch),
                Err(Error::IdentityMismatch)
            ));
            assert!(!fixture.prompts().iter().any(|text| text == PROMPT));
        }
    }
    let mut fixture = Fixture::new(Engine::Sol, "normal");
    fixture.launch.model = CODEX_MODEL.into();
    assert!(matches!(
        Session::start(&fixture.launch),
        Err(Error::InvalidLaunch)
    ));
}

#[test]
fn uncertain_submission_and_bad_completion_do_not_resend() {
    for engine in [Engine::Codex, Engine::Claude] {
        for mode in ["lost-ack", "wrong-ack"] {
            let fixture = Fixture::new(engine, mode);
            let mut session = Session::start(&fixture.launch).unwrap();
            assert!(matches!(session.submit(PROMPT), Err(Error::Uncertain)));
            assert!(matches!(session.submit(PROMPT), Err(Error::Uncertain)));
            assert_eq!(
                fixture
                    .prompts()
                    .iter()
                    .filter(|text| *text == PROMPT)
                    .count(),
                1
            );
        }
        let fixture = Fixture::new(engine, "wrong-completion");
        let mut session = Session::start(&fixture.launch).unwrap();
        let accepted = session.submit(PROMPT).unwrap();
        assert!(matches!(session.wait(&accepted), Err(Error::Uncertain)));
    }
}

#[test]
fn rejects_duplicate_claude_result_after_new_native_ack() {
    let fixture = Fixture::new(Engine::Claude, "duplicate-result");
    let mut session = Session::start(&fixture.launch).unwrap();
    let ack = session.submit(PROMPT).unwrap();
    assert!(matches!(session.wait(&ack), Err(Error::Uncertain)));
}

#[test]
fn approvals_and_timeouts_poison_the_native_channel() {
    for engine in [Engine::Codex, Engine::Claude] {
        for mode in ["approval", "deadline"] {
            let mut fixture = Fixture::new(engine, mode);
            fixture.launch.turn_timeout = Duration::from_millis(180);
            let mut session = Session::start(&fixture.launch).unwrap();
            let started = Instant::now();
            assert!(matches!(session.submit(PROMPT), Err(Error::Uncertain)));
            assert!(started.elapsed() < Duration::from_secs(2));
            assert_eq!(
                fixture
                    .prompts()
                    .iter()
                    .filter(|text| *text == PROMPT)
                    .count(),
                1
            );
        }
    }
}

#[test]
fn refuses_executables_in_the_writable_worktree() {
    for engine in [Engine::Codex, Engine::Claude] {
        let mut fixture = Fixture::new(engine, "normal");
        let nested = fixture.launch.worktree.join("mock");
        fs::rename(&fixture.launch.executable, &nested).unwrap();
        fixture.launch.executable = nested;
        assert!(matches!(
            Session::start(&fixture.launch),
            Err(Error::InvalidLaunch)
        ));
        assert_eq!(fs::read_dir(&fixture.launch.home).unwrap().count(), 0);
    }
}

#[test]
fn refuses_plugin_sources_in_the_writable_worktree() {
    for engine in [Engine::Codex, Engine::Claude] {
        let mut fixture = Fixture::new(engine, "normal");
        let source = fixture.launch.plugins[0].source.take().unwrap();
        let nested = fixture.launch.worktree.join("plugin");
        fs::rename(source, &nested).unwrap();
        fixture.launch.plugins[0].source = Some(nested);
        assert!(matches!(
            Session::start(&fixture.launch),
            Err(Error::InvalidLaunch)
        ));
        assert_eq!(fs::read_dir(&fixture.launch.home).unwrap().count(), 0);
    }
}

#[test]
fn refuses_marketplace_entries_that_resolve_to_the_writable_worktree() {
    for alias in [false, true] {
        let mut fixture = Fixture::new(Engine::Codex, "normal");
        let root = fixture.launch.worktree.parent().unwrap().join("market");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let nested = root.join("work");
        fs::rename(&fixture.launch.worktree, &nested).unwrap();
        fixture.launch.worktree = nested;
        let agents = root.join(".agents");
        let marketplace = agents.join("plugins");
        for path in [&agents, &marketplace] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let path = if alias {
            symlink(&fixture.launch.worktree, root.join("work-alias")).unwrap();
            "./work-alias"
        } else {
            "./work"
        };
        let manifest = marketplace.join("marketplace.json");
        fs::write(
            &manifest,
            format!(r#"{{"name":"local","plugins":[{{"name":"fixture","source":{{"source":"local","path":"{path}"}}}}]}}"#),
        ).unwrap();
        fs::set_permissions(manifest, fs::Permissions::from_mode(0o600)).unwrap();
        fixture.launch.plugins[0].source = Some(root);
        assert!(matches!(
            Session::start(&fixture.launch),
            Err(Error::InvalidLaunch)
        ));
        assert_eq!(fs::read_dir(&fixture.launch.home).unwrap().count(), 0);
    }
}

#[test]
fn conflicting_codex_thread_model_cannot_authorize_startup() {
    for engine in [Engine::Codex, Engine::Sol] {
        let fixture = Fixture::new(engine, "wrong-thread-model");
        assert!(matches!(
            Session::start(&fixture.launch),
            Err(Error::IdentityMismatch)
        ));
    }
}

#[test]
fn claude_checks_subagent_model_frames() {
    let fixture = Fixture::new(Engine::Claude, "wrong-child-model");
    let mut session = Session::start(&fixture.launch).unwrap();
    let ack = session.submit(PROMPT).unwrap();
    assert!(matches!(session.wait(&ack), Err(Error::Uncertain)));
}

#[test]
fn transports_a_maximal_startup_brief_with_json_escaping() {
    const STARTUP_BYTES: usize = 512 * 1024 + 128 + 1024 + 2;
    let prompt = "\0".repeat(STARTUP_BYTES);
    for engine in [Engine::Codex, Engine::Sol, Engine::Claude] {
        let fixture = Fixture::new(engine, "normal");
        let mut session = Session::start(&fixture.launch).unwrap();
        assert!(matches!(
            session.submit(&(prompt.clone() + "x")),
            Err(Error::InvalidLaunch)
        ));
        let ack = session.submit(&prompt).unwrap();
        assert_eq!(session.wait(&ack).unwrap().outcome, TurnOutcome::Succeeded);
        assert_eq!(fixture.prompts().last(), Some(&prompt));
    }
}

#[test]
fn codex_requires_both_native_temporary_directory_exclusions() {
    for engine in [Engine::Codex, Engine::Sol] {
        for mode in ["allow-slash-tmp", "allow-tmpdir", "missing-temp-policy"] {
            let fixture = Fixture::new(engine, mode);
            assert!(matches!(
                Session::start(&fixture.launch),
                Err(Error::IdentityMismatch)
            ));
            assert!(fixture.prompts().is_empty());
        }
    }
}

#[test]
fn claude_receives_the_pinned_subagent_model() {
    let fixture = Fixture::new(Engine::Claude, "verify-subagent-pin");
    let session = Session::start(&fixture.launch).unwrap();
    assert_eq!(session.startup().model, CLAUDE_MODEL);
    session.stop().unwrap();
}

#[test]
fn drain_closes_stdin_and_confirms_the_owned_group_is_gone() {
    for mode in ["drain-eof", "drain-descendant"] {
        let fixture = Fixture::new(Engine::Codex, mode);
        let mut session = Session::start(&fixture.launch).unwrap();
        let receipt = session.process_identity().unwrap();
        assert_eq!(
            receipt,
            serde_json::from_slice(&serde_json::to_vec(&receipt).unwrap()).unwrap()
        );
        assert!(!receipt.verify_stopped().unwrap());
        let ack = session.submit(PROMPT).unwrap();
        assert_eq!(session.wait(&ack).unwrap().outcome, TurnOutcome::Succeeded);
        session.drain().unwrap();
        assert!(receipt.verify_stopped().unwrap());
        assert!(fixture.launch.worktree.join("received-eof").is_file());
        if mode == "drain-descendant" {
            assert!(fixture.launch.worktree.join("descendant-reaped").is_file());
            let output =
                fs::read_to_string(fixture.launch.worktree.join("descendant-pid")).unwrap();
            let pid: libc::pid_t = output.parse().unwrap();
            // SAFETY: Signal zero only queries the fixture PID.
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        }
    }
}

#[test]
fn stale_birth_does_not_confirm_a_live_process_has_stopped() {
    let fixture = Fixture::new(Engine::Codex, "drain-eof");
    let session = Session::start(&fixture.launch).unwrap();
    let live = session.process_identity().unwrap();
    let mut wire = serde_json::to_value(&live).unwrap();
    let ticks = wire["birth"]["seconds_or_ticks"].as_u64().unwrap();
    wire["birth"]["seconds_or_ticks"] = (ticks + 1).into();
    let stale: ProcessIdentity = serde_json::from_value(wire).unwrap();
    assert!(matches!(
        stale.verify_stopped(),
        Err(Error::IdentityMismatch)
    ));
    assert!(!live.verify_stopped().unwrap());
    session.drain().unwrap();
    assert!(live.verify_stopped().unwrap());
}

#[test]
fn supervisor_restart_holds_a_live_orphan_until_it_exits() {
    #[cfg(target_os = "linux")]
    if env::var_os("TIX_PROCESS_TEST_SUBREAPER").is_none() {
        let receiver = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor_restart_holds_a_live_orphan_until_it_exits",
            ])
            .env("TIX_PROCESS_TEST_SUBREAPER", "1")
            .output()
            .unwrap();
        assert!(
            receiver.status.success(),
            "{}",
            String::from_utf8_lossy(&receiver.stdout)
        );
        return;
    }
    // Isolate the test's Linux orphan reaper from the rest of the suite and
    // avoid relying on a container's PID 1 to clean up the fixture.
    #[cfg(target_os = "linux")]
    // SAFETY: This dedicated test subprocess marks only itself as a subreaper.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0), 0)
    };
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let directory = root.path().canonicalize().unwrap();
    let child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "supervisor_exit_fixture", "--quiet"])
        .env("TIX_PROCESS_TEST_ROOT", &directory)
        .output()
        .unwrap();
    assert!(child.status.success(), "fixture supervisor failed");
    let identity: ProcessIdentity =
        serde_json::from_slice(&fs::read(directory.join("process.json")).unwrap()).unwrap();
    assert!(!identity.verify_stopped().unwrap());
    fs::write(directory.join("work/orphan-exit"), b"").unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    #[cfg(target_os = "linux")]
    let orphan = serde_json::to_value(&identity).unwrap()["leader"]
        .as_u64()
        .unwrap() as libc::pid_t;
    #[cfg(target_os = "linux")]
    {
        while !directory.join("work/orphan-exiting").exists() {
            assert!(Instant::now() < deadline, "fixture did not enter teardown");
            thread::sleep(Duration::from_millis(10));
        }
        // Record the check while the child is held, but release and reap it
        // before asserting the result.
        let during_teardown = identity.verify_stopped();
        fs::write(directory.join("work/orphan-reap"), b"").unwrap();
        loop {
            let mut status = 0;
            // SAFETY: This dedicated subreaper adopted the known orphan.
            // Wait only for its PID and keep the bounded fixture deadline.
            let reaped = unsafe { libc::waitpid(orphan, &mut status, libc::WNOHANG) };
            if reaped == orphan {
                assert!(libc::WIFEXITED(status));
                assert_eq!(libc::WEXITSTATUS(status), 0);
                break;
            }
            assert!(
                reaped == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EINTR),
                "could not reap fixture orphan"
            );
            assert!(Instant::now() < deadline, "fixture orphan did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        // A nonroot caller may lose /proc ownership when dumpability drops.
        // Root can still identify the fixture, but must see a live group.
        // SAFETY: geteuid has no arguments or memory preconditions.
        if unsafe { libc::geteuid() } == 0 {
            assert!(matches!(during_teardown, Ok(false)), "{during_teardown:?}");
        } else {
            assert!(
                matches!(during_teardown, Err(Error::IdentityMismatch)),
                "{during_teardown:?}"
            );
        }
        assert!(identity.verify_stopped().unwrap());
    }
    #[cfg(not(target_os = "linux"))]
    while !identity.verify_stopped().unwrap() {
        assert!(Instant::now() < deadline, "fixture orphan did not exit");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn supervisor_exit_fixture() {
    let Some(root) = env::var_os("TIX_PROCESS_TEST_ROOT") else {
        return;
    };
    let directory = Path::new(&root);
    let launch = Fixture::prepare(directory.to_owned(), Engine::Codex, "orphan");
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        // Reproduce the transient /proc ownership change at teardown.
        let mut script = fs::OpenOptions::new()
            .append(true)
            .open(&launch.executable)
            .unwrap();
        script
            .write_all(
                br#"
import ctypes
assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE
publish("orphan-exiting")
deadline = time.monotonic() + 1
while not Path("orphan-reap").is_file() and time.monotonic() < deadline:
    time.sleep(0.01)
"#,
            )
            .unwrap();
    }
    let session = Session::start(&launch).unwrap();
    fs::write(
        directory.join("process.json"),
        serde_json::to_vec(&session.process_identity().unwrap()).unwrap(),
    )
    .unwrap();
    std::process::exit(0);
}

#[test]
fn drain_refuses_an_acknowledged_turn_without_a_completed_boundary() {
    let fixture = Fixture::new(Engine::Codex, "drain-eof");
    let mut session = Session::start(&fixture.launch).unwrap();
    let identity = session.process_identity().unwrap();
    session.submit(PROMPT).unwrap();
    assert!(matches!(session.drain(), Err(Error::Outstanding)));
    assert!(identity.verify_stopped().unwrap());
}

#[test]
fn chatgpt_plan_pins_provider_and_resumes_only_the_selected_account() {
    let mut fixture = Fixture::new(Engine::Codex, "normal");
    fixture.launch.plugins.clear();
    fs::write(
        &fixture.launch.executable,
        include_str!("fixtures/chatgpt.py"),
    )
    .unwrap();
    let token = "synthetic-plan-first";
    let mut session = Session::start_chatgpt(&fixture.launch, "account-a", token).unwrap();
    assert_eq!(session.startup().session_id, "thread-chatgpt");
    assert!(Session::start_chatgpt(&fixture.launch, "account-a", token).is_err());
    let accepted = session.submit("test only").unwrap();
    assert_eq!(
        session.wait(&accepted).unwrap().outcome,
        TurnOutcome::Succeeded
    );
    assert_eq!(session.chatgpt_output(), Some("Synthetic answer."));
    session.drain().unwrap();

    assert!(matches!(
        Session::start_chatgpt(&fixture.launch, "account-b", token),
        Err(Error::IdentityMismatch)
    ));
    let mut resumed =
        Session::start_chatgpt(&fixture.launch, "account-a", "synthetic-plan-renewed").unwrap();
    let accepted = resumed.submit("test only").unwrap();
    assert_eq!(
        resumed.wait(&accepted).unwrap().outcome,
        TurnOutcome::Failed
    );
    assert_eq!(resumed.chatgpt_output(), None);
    resumed.drain().unwrap();
    let state = fs::read_to_string(fixture.launch.home.join("chatgpt-thread.json")).unwrap();
    assert!(!state.contains("synthetic-plan"));
    assert!(state.contains("thread-chatgpt"));
}

#[test]
fn chatgpt_plan_completes_many_small_deltas_and_accepts_another_turn() {
    let mut fixture = Fixture::new(Engine::Codex, "many-deltas");
    fixture.launch.plugins.clear();
    fs::write(
        &fixture.launch.executable,
        include_str!("fixtures/chatgpt.py"),
    )
    .unwrap();

    let mut session =
        Session::start_chatgpt(&fixture.launch, "account-a", "synthetic-plan-first").unwrap();
    let accepted = session.submit("long streamed answer").unwrap();
    assert_eq!(
        session.wait(&accepted).unwrap().outcome,
        TurnOutcome::Succeeded
    );
    let output = format!("Synthetic answer.{}", "x".repeat(4200));
    assert_eq!(session.chatgpt_output(), Some(output.as_str()));

    let accepted = session.submit("another turn").unwrap();
    assert_eq!(
        session.wait(&accepted).unwrap().outcome,
        TurnOutcome::Succeeded
    );
    assert_eq!(session.chatgpt_output(), Some("Synthetic answer."));
    session.drain().unwrap();
}

#[test]
fn chatgpt_plan_does_not_accept_a_fallback_or_replay_an_outstanding_turn() {
    let mut fallback = Fixture::new(Engine::Codex, "fallback");
    fallback.launch.plugins.clear();
    fs::write(
        &fallback.launch.executable,
        include_str!("fixtures/chatgpt.py"),
    )
    .unwrap();
    assert!(matches!(
        Session::start_chatgpt(&fallback.launch, "account-a", "synthetic-plan-first"),
        Err(Error::IdentityMismatch)
    ));

    let mut fixture = Fixture::new(Engine::Codex, "normal");
    fixture.launch.plugins.clear();
    fs::write(
        &fixture.launch.executable,
        include_str!("fixtures/chatgpt.py"),
    )
    .unwrap();
    let mut session =
        Session::start_chatgpt(&fixture.launch, "account-a", "synthetic-plan-first").unwrap();
    session.submit("outstanding synthetic turn").unwrap();
    session.stop().unwrap();
    assert!(matches!(
        Session::start_chatgpt(&fixture.launch, "account-a", "synthetic-plan-renewed"),
        Err(Error::Uncertain)
    ));
}
