use tixology_agent_adapters::{Engine, SOL_MODEL};

#[test]
fn sol_uses_the_pinned_codex_model() {
    assert_eq!(SOL_MODEL, "gpt-6.2-sol");
    assert_ne!(Engine::Codex, Engine::Sol);
}

use std::{collections::BTreeSet, fs, os::unix::fs::PermissionsExt as _, path::PathBuf};

use tixology_agent_adapters::*;
use tixology_identity::{managed_authority::sign_request, public_key};

fn key(number: u8) -> String {
    format!("{number:064x}")
}

struct Fixture {
    _root: tempfile::TempDir,
    assignment: Assignment,
    brief: SignedBrief,
    queue: PathBuf,
}

impl Fixture {
    fn new(engine: Engine) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        let worktree = root.join("worktree");
        for path in [&home, &worktree] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let executable = root.join("disposable-runtime");
        fs::write(&executable, b"fixture").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let assignment = Assignment {
            id: "worker-assignment".into(),
            project: "fleet".into(),
            signer: public_key(&key(2)).unwrap(),
            operator: public_key(&key(1)).unwrap(),
            generation: 1,
            authority_digest: [7; 32],
            launch: Launch {
                engine,
                executable,
                worktree,
                home,
                model: match engine {
                    Engine::Sol => SOL_MODEL,
                    Engine::Codex => "gpt-6.2",
                    Engine::Claude => "claude-fixture",
                    Engine::OpenCode => "fixture",
                }
                .into(),
                plugins: if engine == Engine::OpenCode {
                    BTreeSet::new()
                } else {
                    BTreeSet::from(["tix@epiphytic".into()])
                },
                startup_timeout_ms: 100,
                turn_timeout_ms: 1_000,
            },
        };
        let brief = Brief {
            assignment: assignment.clone(),
            role_prompt: "Review the scoped assignment.".into(),
            tix_brief: "Read ticket fixture-1.".into(),
            expires_at_ms: 10_000,
        };
        let authorization = sign_request(&key(1), brief.request().unwrap()).unwrap();
        Self {
            _root: dir,
            assignment,
            brief: SignedBrief {
                brief,
                authorization,
            },
            queue: root.join("queue"),
        }
    }

    fn create(&self) -> Queue {
        Queue::create(&self.queue, &self.assignment).unwrap()
    }

    fn authority(&self) -> Check {
        Check {
            signer: self.assignment.signer.clone(),
            gates: Vec::new(),
            deny: None,
        }
    }
}

struct Check {
    signer: String,
    gates: Vec<Gate>,
    deny: Option<Gate>,
}
impl Authority for Check {
    fn authorize(
        &mut self,
        _: &Assignment,
        gate: Gate,
    ) -> std::result::Result<String, AuthorityDenied> {
        self.gates.push(gate);
        if self.deny == Some(gate) {
            Err(AuthorityDenied)
        } else {
            Ok(self.signer.clone())
        }
    }
}

#[derive(Default)]
struct Native {
    starts: usize,
    inputs: Vec<String>,
    lose: bool,
    wrong_model: bool,
    wrong_plugins: bool,
    wrong_completion: bool,
    unsupported: bool,
}
impl Transport for Native {
    fn start(&mut self, launch: &Launch) -> std::result::Result<StartupReceipt, TransportError> {
        self.starts += 1;
        if self.unsupported {
            return Err(TransportError::Unsupported);
        }
        Ok(StartupReceipt {
            engine: launch.engine,
            session_id: "native-session".into(),
            model: if self.wrong_model {
                "different-model".into()
            } else {
                launch.model.clone()
            },
            plugins: if self.wrong_plugins {
                BTreeSet::new()
            } else {
                launch.plugins.clone()
            },
            home: launch.home.clone(),
        })
    }
    fn submit(&mut self, input: &str) -> std::result::Result<Accepted, TransportError> {
        self.inputs.push(input.into());
        Ok(Accepted {
            session_id: "native-session".into(),
            turn_id: format!("native-{}", self.inputs.len()),
        })
    }
    fn wait(&mut self, accepted: &Accepted) -> std::result::Result<Completed, TransportError> {
        if self.lose {
            return Err(TransportError::Uncertain);
        }
        Ok(Completed {
            session_id: accepted.session_id.clone(),
            turn_id: if self.wrong_completion {
                "unrelated-turn".into()
            } else {
                accepted.turn_id.clone()
            },
            outcome: TurnOutcome::Succeeded,
        })
    }
}

#[test]
fn each_native_engine_gates_fifo_input_on_correlated_completion() {
    for engine in [Engine::Codex, Engine::Sol, Engine::Claude, Engine::OpenCode] {
        let fixture = Fixture::new(engine);
        let mut queue = fixture.create();
        let mut authority = fixture.authority();
        let mut native = Native::default();
        assert!(matches!(
            Queue::open(&fixture.queue, &fixture.assignment),
            Err(Error::Busy)
        ));
        assert_eq!(queue.enqueue("first", "one").unwrap(), Enqueue::Recorded);
        assert_eq!(queue.enqueue("first", "one").unwrap(), Enqueue::Duplicate);
        assert_eq!(queue.enqueue("first", "changed"), Err(Error::Conflict));
        queue.enqueue("second", "two").unwrap();
        assert_eq!(
            queue.drive_next(&mut native, &mut authority),
            Err(Error::Held)
        );
        let started = queue
            .start(&mut native, &mut authority, &fixture.brief, 500)
            .unwrap();
        assert_eq!(started.engine, engine);
        assert_eq!(started.model, fixture.assignment.launch.model);
        assert_eq!(authority.gates, [Gate::Startup, Gate::Bootstrap]);
        assert_eq!(
            native.inputs,
            ["Review the scoped assignment.\n\nRead ticket fixture-1."]
        );
        let first = queue
            .drive_next(&mut native, &mut authority)
            .unwrap()
            .unwrap();
        assert_eq!(first.message_id, "first");
        assert_eq!(first.accepted.turn_id, first.completed.turn_id);
        assert_eq!(queue.delivery("first").unwrap(), Some(first));
        let second = queue
            .drive_next(&mut native, &mut authority)
            .unwrap()
            .unwrap();
        assert_eq!(second.message_id, "second");
        assert_eq!(queue.status().unwrap().pending, 0);
        assert_eq!(native.inputs.len(), 3);
        drop(queue);
        let mut recovered = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
        assert_eq!(recovered.status().unwrap().state, State::Held);
        assert_eq!(
            recovered.enqueue("first", "one").unwrap(),
            Enqueue::Duplicate
        );
        assert!(recovered.delivery("first").unwrap().is_some());
        assert_eq!(
            recovered.drive_next(&mut native, &mut authority),
            Err(Error::Held)
        );
    }
}

#[test]
fn wrong_signer_or_forged_brief_never_reaches_start_and_turn_revocation_never_submits() {
    let fixture = Fixture::new(Engine::Codex);
    let mut queue = fixture.create();
    let mut native = Native::default();
    let mut authority = fixture.authority();
    let mut altered = fixture.brief.clone();
    altered.brief.tix_brief = "forged".into();
    assert_eq!(
        queue.start(&mut native, &mut authority, &altered, 500),
        Err(Error::Brief)
    );
    authority.signer = public_key(&key(3)).unwrap();
    assert_eq!(
        queue.start(&mut native, &mut authority, &fixture.brief, 500),
        Err(Error::Authority)
    );
    assert_eq!(native.starts, 0);
    assert!(native.inputs.is_empty());
    let mut authority = fixture.authority();
    queue
        .start(&mut native, &mut authority, &fixture.brief, 500)
        .unwrap();
    queue.enqueue("first", "secret input canary").unwrap();
    authority.deny = Some(Gate::Turn);
    assert_eq!(
        queue.drive_next(&mut native, &mut authority),
        Err(Error::Authority)
    );
    assert_eq!(native.inputs.len(), 1);
    assert_eq!(queue.status().unwrap().state, State::Held);
}

#[test]
fn wrong_startup_inventory_or_unsupported_receipt_never_submits_bootstrap() {
    for (mut native, expected) in [
        (
            Native {
                wrong_model: true,
                ..Native::default()
            },
            Error::Receipt,
        ),
        (
            Native {
                wrong_plugins: true,
                ..Native::default()
            },
            Error::Receipt,
        ),
        (
            Native {
                unsupported: true,
                ..Native::default()
            },
            Error::Unsupported,
        ),
    ] {
        let fixture = Fixture::new(Engine::Sol);
        let mut queue = fixture.create();
        assert_eq!(
            queue.start(&mut native, &mut fixture.authority(), &fixture.brief, 500),
            Err(expected)
        );
        assert!(native.inputs.is_empty());
        assert_eq!(queue.status().unwrap().state, State::Held);
    }
}

#[test]
fn lost_or_unmatched_completion_holds_fence_and_later_input_across_restart() {
    for (lose, expected) in [(true, Error::Uncertain), (false, Error::Receipt)] {
        let fixture = Fixture::new(Engine::Claude);
        let mut queue = fixture.create();
        let mut native = Native::default();
        let mut authority = fixture.authority();
        queue
            .start(&mut native, &mut authority, &fixture.brief, 500)
            .unwrap();
        queue.enqueue("first", "maybe accepted").unwrap();
        queue.enqueue("second", "must not be sent").unwrap();
        native.lose = lose;
        native.wrong_completion = !lose;
        assert_eq!(queue.drive_next(&mut native, &mut authority), Err(expected));
        assert_eq!(native.inputs.len(), 2);
        assert_eq!(queue.delivery("first").unwrap(), None);
        drop(queue);
        let mut recovered = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
        assert_eq!(recovered.status().unwrap().pending, 2);
        assert_eq!(
            recovered.drive_next(&mut native, &mut authority),
            Err(Error::Held)
        );
        assert_eq!(native.inputs.len(), 2);
    }
}

#[test]
fn assignment_pin_and_capacity_persist_without_message_eviction() {
    let fixture = Fixture::new(Engine::Sol);
    let mut queue = fixture.create();
    let start = std::time::Instant::now();
    let payload = "x".repeat(MAX_INPUT_BYTES);
    for n in 0..MAX_MESSAGES {
        queue.enqueue(&format!("message-{n}"), &payload).unwrap();
    }
    assert_eq!(queue.enqueue("overflow", &payload), Err(Error::Capacity));
    assert_eq!(queue.enqueue("message-0", &payload), Ok(Enqueue::Duplicate));
    drop(queue);
    let mut altered = fixture.assignment.clone();
    altered.authority_digest = [9; 32];
    assert!(matches!(
        Queue::open(&fixture.queue, &altered),
        Err(Error::Invalid)
    ));
    let queue = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
    assert!(queue.status().unwrap().pending as usize == MAX_MESSAGES);
    assert_eq!(
        fs::metadata(&fixture.queue).unwrap().permissions().mode() & 0o777,
        0o600
    );
    eprintln!(
        "Fill and reopen {MAX_MESSAGES} entries at maximum input size in {:?}",
        start.elapsed()
    );
}

#[test]
fn inbox_persists_during_blocked_turn_and_remains_deduplicated_after_restart() {
    use std::{sync::mpsc, time::Duration};

    struct Blocking {
        native: Native,
        waiting: mpsc::SyncSender<()>,
        proceed: mpsc::Receiver<()>,
    }
    impl Transport for Blocking {
        fn start(
            &mut self,
            launch: &Launch,
        ) -> std::result::Result<StartupReceipt, TransportError> {
            self.native.start(launch)
        }
        fn submit(&mut self, input: &str) -> std::result::Result<Accepted, TransportError> {
            self.native.submit(input)
        }
        fn wait(&mut self, accepted: &Accepted) -> std::result::Result<Completed, TransportError> {
            self.waiting.send(()).unwrap();
            self.proceed.recv_timeout(Duration::from_secs(5)).unwrap();
            self.native.wait(accepted)
        }
    }

    let fixture = Fixture::new(Engine::Sol);
    let mut queue = fixture.create();
    let mut native = Native::default();
    let mut authority = fixture.authority();
    queue
        .start(&mut native, &mut authority, &fixture.brief, 500)
        .unwrap();
    queue.enqueue("first", "ongoing turn").unwrap();
    let inbox = queue.inbox();
    let second_sender = inbox.clone();
    let (entered, waiting) = mpsc::sync_channel(0);
    let (proceed, resume) = mpsc::sync_channel(0);
    let completion = std::thread::spawn(move || {
        let mut transport = Blocking {
            native,
            waiting: entered,
            proceed: resume,
        };
        let delivered = queue
            .drive_next(&mut transport, &mut authority)
            .unwrap()
            .unwrap();
        assert_eq!(delivered.message_id, "first");
        assert_eq!(transport.native.inputs.len(), 2);
        assert_eq!(queue.status().unwrap().pending, 1);
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(matches!(
        Queue::open(&fixture.queue, &fixture.assignment),
        Err(Error::Busy)
    ));
    assert_eq!(
        second_sender.enqueue("second", "next turn"),
        Ok(Enqueue::Recorded)
    );
    assert_eq!(inbox.enqueue("second", "next turn"), Ok(Enqueue::Duplicate));
    assert_eq!(inbox.enqueue("second", "different"), Err(Error::Conflict));
    proceed.send(()).unwrap();
    completion.join().unwrap();

    let mut recovered = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
    assert_eq!(recovered.status().unwrap().state, State::Held);
    assert_eq!(recovered.status().unwrap().pending, 1);
    assert!(recovered.delivery("first").unwrap().is_some());
    assert_eq!(
        recovered.enqueue("second", "next turn"),
        Ok(Enqueue::Duplicate)
    );
}

#[test]
fn escaped_inbox_handle_refuses_replaced_database_with_same_assignment() {
    let fixture = Fixture::new(Engine::Sol);
    let owner = fixture.create();
    let stale = owner.inbox();
    drop(owner);
    fs::rename(&fixture.queue, fixture.queue.with_extension("old")).unwrap();
    let mut replacement = fixture.create();
    assert_eq!(stale.enqueue("first", "private input"), Err(Error::Invalid));
    assert_eq!(replacement.status().unwrap().pending, 0);
    assert_eq!(
        replacement.enqueue("first", "private input"),
        Ok(Enqueue::Recorded)
    );
}

#[test]
fn queue_rejects_invalid_native_launch_and_same_operator() {
    let fixture = Fixture::new(Engine::Codex);
    let mut assignment = fixture.assignment.clone();
    assignment.launch.startup_timeout_ms = 120_001;
    assert!(matches!(
        Queue::create(&fixture.queue, &assignment),
        Err(Error::Invalid)
    ));
    assignment = fixture.assignment.clone();
    assignment.launch.turn_timeout_ms = 1_800_001;
    assert!(matches!(
        Queue::create(&fixture.queue, &assignment),
        Err(Error::Invalid)
    ));
    assignment = fixture.assignment.clone();
    assignment.launch.model = "model@unsupported".into();
    assert!(matches!(
        Queue::create(&fixture.queue, &assignment),
        Err(Error::Invalid)
    ));
    assignment = fixture.assignment.clone();
    assignment.launch.plugins = BTreeSet::from(["name".into(), "name@".into()]);
    assert!(matches!(
        Queue::create(&fixture.queue, &assignment),
        Err(Error::Invalid)
    ));
    assignment = fixture.assignment.clone();
    assignment.operator = assignment.signer.clone();
    assert!(matches!(
        Queue::create(&fixture.queue, &assignment),
        Err(Error::Invalid)
    ));
    assignment = fixture.assignment.clone();
    let moved = assignment.launch.worktree.join("runtime");
    fs::copy(&assignment.launch.executable, &moved).unwrap();
    assignment.launch.executable = moved;
    assert!(matches!(
        Queue::create(&fixture.queue, &assignment),
        Err(Error::Invalid)
    ));
}

#[test]
fn brief_uses_exact_claim_digest_and_separate_payload_bounds() {
    let fixture = Fixture::new(Engine::Sol);
    let mut brief = fixture.brief.brief.clone();
    brief.tix_brief = "x".repeat(512 * 1024 + 128);
    brief.role_prompt = "r".repeat(1024);
    let request = brief.request().unwrap();
    assert_eq!(request.grant_digest, fixture.assignment.authority_digest);
    let signed = SignedBrief {
        authorization: sign_request(&key(1), request).unwrap(),
        brief: brief.clone(),
    };
    let mut queue = fixture.create();
    let mut native = Native::default();
    queue
        .start(&mut native, &mut fixture.authority(), &signed, 500)
        .unwrap();
    assert_eq!(native.inputs[0].len(), brief.tix_brief.len() + 1024 + 2);
    assert_eq!(
        queue.enqueue("ordinary", &"x".repeat(16_385)),
        Err(Error::Invalid)
    );
    brief.tix_brief.push('x');
    assert!(matches!(brief.request(), Err(Error::Invalid)));
}

mod retirement;

#[test]
fn opencode_pin_round_trips_and_rejects_plugins() {
    let engine: Engine = serde_json::from_str("\"opencode\"").unwrap();
    assert_eq!(serde_json::to_string(&engine).unwrap(), "\"opencode\"");
    let mut fixture = Fixture::new(engine);
    assert!(Queue::create(&fixture.queue, &fixture.assignment).is_ok());
    fixture
        .assignment
        .launch
        .plugins
        .insert("fixture@local".into());
    let directory = tempfile::tempdir().unwrap();
    assert!(Queue::create(&directory.path().join("opencode"), &fixture.assignment).is_err());
}
