use std::{
    thread,
    time::{Duration, Instant},
};

use tixology_agent_capture::{EventKind, Limits};
use tixology_agent_session::{ManagedSession, capture::CaptureMonitor};

use super::*;

fn wait_for_capture(monitor: &CaptureMonitor) -> tixology_agent_session::capture::CaptureHealth {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let health = monitor.health();
        if health.closed {
            return health;
        }
        assert!(Instant::now() < deadline, "capture worker did not close");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn all_native_engines_store_only_ordered_capture_metadata() {
    for (engine, model) in [
        (Engine::Codex, "gpt-6.2"),
        (Engine::Sol, "gpt-6.2-sol"),
        (Engine::Claude, "claude-sonnet-4-6"),
    ] {
        let mut fixture = Fixture::new();
        fixture.assignment.launch.engine = engine;
        fixture.assignment.launch.model = model.into();
        let root = fixture._dir.path().canonicalize().unwrap();
        let path = root.join("capture.sqlite");
        let mut session = ManagedSession::create(
            &root.join("queue.sqlite"),
            &fixture.assignment,
            fixture.authority_config(),
        )
        .unwrap();
        let pin = session.capture_pin().unwrap();
        assert_eq!(pin.assignment, fixture.assignment.generation);
        assert_ne!(pin.stream.subject, fixture.assignment.id);
        let monitor = session.enable_capture(&path, Limits::default()).unwrap();
        session.start(&fixture.signed_brief()).unwrap();
        session
            .enqueue("do-not-store", "CAPTURE_PROMPT_CANARY")
            .unwrap();
        assert!(session.drive_next().unwrap().is_some());
        drop(session);
        let collected = wait_for_capture(&monitor);
        assert_eq!(collected.failed_writes, 0);
        assert_eq!(collected.dropped_observations, 0);
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut select = conn
            .prepare("SELECT kind FROM events ORDER BY seq")
            .unwrap();
        let events = select
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|row| serde_json::from_str::<EventKind>(&row.unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.first(), Some(&EventKind::Startup));
        let user = events
            .iter()
            .position(|event| *event == EventKind::User)
            .unwrap();
        let after_prompt = &events[user + 1..];
        for expected in [
            EventKind::Assistant,
            EventKind::Tool,
            EventKind::Lifecycle,
            EventKind::Compaction,
            EventKind::Unknown,
        ] {
            assert!(
                after_prompt.contains(&expected),
                "{engine:?} lacks {expected:?}: {events:?}"
            );
        }
        let bytes = fs::read(&path).unwrap();
        for secret in [
            "CAPTURE_PROMPT_CANARY",
            "CAPTURE_ASSISTANT_CANARY",
            "CAPTURE_TOOL_CANARY",
            "CAPTURE_ID_CANARY",
            "CAPTURE_TOOL_NAME",
            "CAPTURE_UNKNOWN_CANARY",
            "do-not-store",
        ] {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes())
            );
        }
    }
}

#[test]
fn a_failing_capture_sink_does_not_change_turn_delivery() {
    let fixture = Fixture::new();
    let root = fixture._dir.path().canonicalize().unwrap();
    let path = root.join("capture.sqlite");
    let mut session = ManagedSession::create(
        &root.join("queue.sqlite"),
        &fixture.assignment,
        fixture.authority_config(),
    )
    .unwrap();
    let monitor = session.enable_capture(&path, Limits::default()).unwrap();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER reject_capture BEFORE INSERT ON events
            BEGIN SELECT RAISE(ABORT, 'fixture sink failure'); END;",
        )
        .unwrap();
    }
    session.start(&fixture.signed_brief()).unwrap();
    session.enqueue("turn", "independent of capture").unwrap();
    let result = session.drive_next().unwrap().unwrap();
    assert_eq!(
        result.completed.outcome,
        tixology_agent_adapters::TurnOutcome::Succeeded
    );
    drop(session);
    let health = wait_for_capture(&monitor);
    assert_eq!(health.recorded, 0);
    assert!(health.failed_writes > 0);
}

#[test]
fn live_transcript_checks_permissions_and_revocations_and_reopens_with_gap() {
    use tixology_agent_capture::{
        Access, AccessQuery, CaptureJournal, Error as CaptureError, ReadKind,
    };
    use tixology_identity::managed_authority::{Grant, Scope, sign_grant, sign_request};
    use tixology_workflow::{
        managed_authority::{
            Admission, Authority, AuthorityPolicy, Permission, Principal, Role, request_claim,
        },
        managed_events::{Cursor, Envelope, EnvelopeKind, digest},
    };

    let fixture = Fixture::new();
    let root = fixture._dir.path().canonicalize().unwrap();
    let path = root.join("capture.sqlite");
    let mut session = ManagedSession::create(
        &root.join("queue.sqlite"),
        &fixture.assignment,
        fixture.authority_config(),
    )
    .unwrap();
    let pin = session.capture_pin().unwrap();
    let monitor = session.enable_capture(&path, Limits::default()).unwrap();
    session.start(&fixture.signed_brief()).unwrap();
    let now_ms = || {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    };
    let issuer_key = format!("{:064x}", 1);
    let reader_key = format!("{:064x}", 2);
    let issuer = tixology_identity::public_key(&issuer_key).unwrap();
    let reader = tixology_identity::public_key(&reader_key).unwrap();
    let policy = || {
        AuthorityPolicy::new(
            pin.stream.clone(),
            issuer.clone(),
            vec![
                Principal {
                    key: issuer.clone(),
                    role: Role::Supervisor,
                    permissions: [Permission::Transcript, Permission::Screen].into(),
                },
                Principal {
                    key: reader.clone(),
                    role: Role::Reviewer,
                    permissions: [Permission::Transcript, Permission::Screen].into(),
                },
            ],
        )
        .unwrap()
    };

    let query = AccessQuery {
        access_sequence: 1,
        kind: ReadKind::Transcript,
        after: 0,
        limit: 32,
    };
    let payload = query.payload(&pin).unwrap();
    let now = now_ms();
    for (permission, revoked, allowed) in [
        (Permission::Screen, false, false),
        (Permission::Transcript, true, false),
        (Permission::Transcript, false, true),
    ] {
        let grants = [sign_grant(
            &issuer_key,
            Grant {
                issuer: issuer.clone(),
                recipient: reader.clone(),
                scope: Scope {
                    project: pin.stream.scope.clone(),
                    resource: pin.stream.subject.clone(),
                    generation: pin.stream.generation,
                },
                permissions: [permission].into(),
                issued_at: now,
                expires_at: now + 30_000,
                parent: None,
            },
        )
        .unwrap()];
        let grant = grants[0].grant.digest().unwrap();
        let envelope = Envelope {
            version: 1,
            kind: EnvelopeKind::Command,
            actor: reader.clone(),
            stream: pin.stream.clone(),
            sequence: 1,
            cursor: Cursor {
                stream: pin.stream.clone(),
                sequence: 1,
            },
            correlation: "transcript-fixture".into(),
            operation_key: "read-fixture".into(),
            expires_at: now + 29_999,
            payload_digest: digest(&payload),
        };
        let request = sign_request(
            &reader_key,
            request_claim(&envelope, permission, grant).unwrap(),
        )
        .unwrap();
        let mut evaluated = Authority::new(policy(), 8).unwrap();
        if revoked {
            evaluated.revoke(grant).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = loop {
            let result = monitor.transcript(
                query,
                Access {
                    policy: policy(),
                    revocations: evaluated.revocations(),
                    admission: Admission {
                        permission,
                        envelope: &envelope,
                        payload: &payload,
                        request: &request,
                        chain: &grants,
                    },
                },
            );
            if result != Err(CaptureError::Busy) {
                break result;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        if allowed {
            assert_eq!(result.unwrap().events[0].kind, EventKind::Startup);
        } else {
            assert_eq!(result, Err(CaptureError::Denied));
        }
    }
    session
        .enqueue("after-read", "capture does not gate input")
        .unwrap();
    assert!(session.drive_next().unwrap().is_some());
    drop(session);
    wait_for_capture(&monitor);
    let journal = CaptureJournal::open(&path, &pin, Limits::default(), now_ms()).unwrap();
    assert_eq!(journal.audit_page(0, 8).unwrap().len(), 1);
    drop(journal);
    let conn =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let kind: String = conn
        .query_row(
            "SELECT kind FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<EventKind>(&kind).unwrap(),
        EventKind::GapRestart
    );
}
