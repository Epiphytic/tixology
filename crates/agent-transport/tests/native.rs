use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    time::{Duration, Instant},
};

use tixology_agent_transport::{Engine, Error, Launch, Plugin, Session, TurnOutcome};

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
        };
        Self {
            _root: root,
            launch: Launch {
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
            },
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
