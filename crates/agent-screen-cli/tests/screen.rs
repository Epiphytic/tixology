use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixListener,
    },
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use tixology_agent_capture::{AccessQuery, CaptureJournal, Limits, Pin, ReadKind, ScreenPolicy};
use tixology_agent_screen_cli::{ScreenHost, ScreenRequest};
use tixology_agent_terminal::{Backend, CommandSpec, Geometry, Session};
use tixology_identity::{
    managed_authority::{Grant, Scope, sign_grant, sign_request},
    public_key,
};
use tixology_workflow::{
    managed_authority::{Authority, AuthorityPolicy, Permission, Principal, Role, request_claim},
    managed_events::{Cursor, Envelope, EnvelopeKind, Stream, digest},
};

const APPROVED: &str = "安全 ✓";
const CANARY: &str = "raw-credential-canary";

struct Fixture {
    _root: tempfile::TempDir,
    journal: PathBuf,
    client: PathBuf,
    pin: Pin,
    listener: UnixListener,
    host: ScreenHost,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(terminal) = self.host.terminal_mut() {
            let _ = terminal.stop();
        }
    }
}

fn key(n: u8) -> String {
    format!("{n:064x}")
}
fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

impl Fixture {
    fn new(interactive: bool) -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = root.path().canonicalize().unwrap();
        let journal = directory.join("capture.sqlite");
        let socket = directory.join("screen.sock");
        let listener = ScreenHost::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let client = directory.join("client.json");
        fs::write(
            &client,
            serde_json::to_vec(&json!({"socket":socket,"assignment":1})).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&client, fs::Permissions::from_mode(0o600)).unwrap();
        let pin = Pin {
            assignment: 1,
            stream: Stream {
                scope: "fleet".into(),
                subject: "urn:tixology:managed:resource/fleet/session/screen".into(),
                generation: 1,
            },
        };
        let captured = CaptureJournal::create(&journal, &pin, Limits::default(), now_ms()).unwrap();
        let terminal = interactive.then(|| {
            let terminal_root = directory.join("terminal");
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&terminal_root)
                .unwrap();
            let command = CommandSpec {
                executable: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    format!(
                        "printf '\\033[32m{APPROVED}\\033[0m\\n{CANARY}\\n'; exec /bin/sleep 12"
                    )
                    .into(),
                ],
                directory: directory.clone(),
            };
            let mut session = Session::start(
                Backend::Direct,
                &terminal_root,
                &command,
                Geometry {
                    rows: 12,
                    columns: 80,
                },
            )
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(screen) = session.screen(8)
                    && screen
                        .bytes
                        .windows(CANARY.len())
                        .any(|value| value == CANARY.as_bytes())
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "terminal did not publish fixture rows"
                );
                thread::sleep(Duration::from_millis(10));
            }
            session
        });
        let host = ScreenHost::new(
            captured,
            terminal,
            ScreenPolicy::new(vec![APPROVED.into()]).unwrap(),
        );
        Self {
            _root: root,
            journal,
            client,
            pin,
            listener,
            host,
        }
    }

    fn policy(&self) -> AuthorityPolicy {
        AuthorityPolicy::new(
            self.pin.stream.clone(),
            actor(1),
            vec![
                Principal {
                    key: actor(1),
                    role: Role::Supervisor,
                    permissions: [Permission::Screen].into(),
                },
                Principal {
                    key: actor(2),
                    role: Role::Reviewer,
                    permissions: [Permission::Screen].into(),
                },
            ],
        )
        .unwrap()
    }

    fn request(&self, sequence: u64, limit: u32, assignment: u64) -> ScreenRequest {
        let pin = Pin {
            assignment,
            stream: self.pin.stream.clone(),
        };
        let query = AccessQuery {
            access_sequence: sequence,
            kind: ReadKind::Screen,
            after: 0,
            limit,
        };
        let proof = query.payload(&pin).unwrap();
        let start = now_ms();
        let grant = sign_grant(
            &key(1),
            Grant {
                issuer: actor(1),
                recipient: actor(2),
                scope: Scope {
                    project: pin.stream.scope.clone(),
                    resource: pin.stream.subject.clone(),
                    generation: pin.stream.generation,
                },
                permissions: [Permission::Screen].into(),
                issued_at: start,
                expires_at: start + 60_000,
                parent: None,
            },
        )
        .unwrap();
        let envelope = Envelope {
            version: 1,
            kind: EnvelopeKind::Command,
            actor: actor(2),
            stream: pin.stream.clone(),
            sequence: 1,
            cursor: Cursor {
                stream: pin.stream,
                sequence: 1,
            },
            correlation: "synthetic-screen".into(),
            operation_key: "synthetic-screen-1".into(),
            expires_at: start + 45_000,
            payload_digest: digest(&proof),
        };
        let authorization = sign_request(
            &key(2),
            request_claim(&envelope, Permission::Screen, grant.grant.digest().unwrap()).unwrap(),
        )
        .unwrap();
        ScreenRequest {
            query,
            envelope,
            authorization,
            grants: vec![grant],
        }
    }

    fn call(&mut self, request: &ScreenRequest, limit: u32, revoke: bool) -> Output {
        let policy = self.policy();
        let mut state = Authority::new(self.policy(), 1).unwrap();
        if revoke {
            state
                .revoke(request.grants[0].grant.digest().unwrap())
                .unwrap();
        }
        self.listener.set_nonblocking(true).unwrap();
        let proof = serde_json::to_vec(request).unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_tix-agent-screen"))
            .arg("--policy")
            .arg(&self.client)
            .args(["screen", "--lines", &limit.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut process = process;
        let _ = process.stdin.take().unwrap().write_all(&proof);
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let _ = self
                        .host
                        .serve_one(stream, || Some((policy, state.revocations().clone())));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if process.try_wait().unwrap().is_some() {
                        break;
                    }
                    assert!(Instant::now() < deadline, "screen client failed to connect");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => panic!("fixture listener failed"),
            }
        }
        process.wait_with_output().unwrap()
    }
}

#[test]
fn signed_local_screen_releases_only_approved_text_and_persists_only_the_audit() {
    let mut fixture = Fixture::new(true);
    let wrong = fixture.request(1, 2, 2);
    assert!(!fixture.call(&wrong, 2, false).status.success());
    let proof = fixture.request(1, 2, 1);
    assert!(!fixture.call(&proof, 2, true).status.success());
    assert!(!fixture.call(&proof, 1, false).status.success());
    for invalid in [0, 129] {
        let output = fixture.call(&proof, invalid, false);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    assert!(fixture.host.journal().audit_page(0, 10).unwrap().is_empty());
    let result = fixture.call(&proof, 2, false);
    assert!(result.status.success());
    let value: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["lines"], json!([APPROVED]));
    assert_eq!(value["hidden"], 1);
    assert!(result.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&result.stdout).contains(CANARY));
    assert!(!fixture.call(&proof, 2, false).status.success());
    assert_eq!(fixture.host.journal().audit_page(0, 10).unwrap().len(), 1);
    let journal = fs::read(&fixture.journal).unwrap();
    assert!(
        !journal
            .windows(CANARY.len())
            .any(|value| value == CANARY.as_bytes())
    );
}

#[test]
fn native_pipe_reports_unsupported_after_authorization() {
    let mut fixture = Fixture::new(false);
    let proof = fixture.request(1, 2, 1);
    let result = fixture.call(&proof, 2, false);
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("unsupported")
    );
    assert_eq!(fixture.host.journal().audit_page(0, 10).unwrap().len(), 1);
}

#[test]
fn untrusted_socket_cannot_hold_the_host_framing_budget() {
    let mut fixture = Fixture::new(false);
    let (stream, _idle) = std::os::unix::net::UnixStream::pair().unwrap();
    let start = Instant::now();
    assert!(
        fixture
            .host
            .serve_one(stream, || panic!("invalid frame reached authority"))
            .is_err()
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "idle read occupied the host"
    );
}

#[test]
fn dripped_request_bytes_do_not_extend_the_host_deadline() {
    let mut fixture = Fixture::new(false);
    let (stream, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let sender = thread::spawn(move || {
        for _ in 0..25 {
            if peer.write_all(b" ").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let start = Instant::now();
    let result = fixture
        .host
        .serve_one(stream, || panic!("partial frame reached authority"));
    let elapsed = start.elapsed();
    sender.join().unwrap();
    assert!(result.is_err());
    assert!(
        elapsed < Duration::from_secs(2),
        "partial input extended the deadline"
    );
}

#[test]
fn stdin_proof_read_must_complete_within_one_budget() {
    let fixture = Fixture::new(false);
    let (proof, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let sender = thread::spawn(move || {
        for _ in 0..25 {
            if peer.write_all(b" ").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let start = Instant::now();
    let result = tixology_agent_screen_cli::read_screen(&fixture.client, 1, proof);
    let elapsed = start.elapsed();
    sender.join().unwrap();
    assert!(matches!(
        result,
        Err(tixology_agent_screen_cli::Error::Unavailable)
    ));
    assert!(
        elapsed < Duration::from_secs(2),
        "partial proof extended the deadline"
    );
}
