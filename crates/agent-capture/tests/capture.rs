use tixology_agent_capture::ScreenPolicy;

#[test]
fn screen_allowlist_rejects_control_codes() {
    assert!(ScreenPolicy::new(vec!["status\u{1b}[2J".into()]).is_err());
}

use std::{fs, os::unix::fs::PermissionsExt as _, path::PathBuf};

use tixology_agent_capture::*;
use tixology_identity::{
    managed_authority::{Grant, Scope, sign_grant, sign_request},
    public_key,
};
use tixology_workflow::{
    managed_authority::{
        Admission, Authority, AuthorityPolicy, Permission, Principal, RevocationSnapshot, Role,
        request_claim,
    },
    managed_events::{Cursor, Envelope, EnvelopeKind, Stream, digest},
};

fn key(n: u8) -> String {
    format!("{n:064x}")
}
fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    pin: Pin,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let pin = Pin {
            assignment: 1,
            stream: Stream {
                subject: "urn:tixology:managed:resource/fleet/session/fixture".into(),
                scope: "fleet".into(),
                generation: 1,
            },
        };
        Self {
            path: dir.path().join("capture"),
            _dir: dir,
            pin,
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
                    permissions: [Permission::Transcript, Permission::Screen].into(),
                },
                Principal {
                    key: actor(2),
                    role: Role::Reviewer,
                    permissions: [Permission::Transcript, Permission::Screen].into(),
                },
            ],
        )
        .unwrap()
    }

    fn call<R>(
        &self,
        query: AccessQuery,
        permission: Permission,
        revoked: bool,
        call: impl FnOnce(Access<'_>) -> R,
    ) -> R {
        let payload = query.payload(&self.pin).unwrap();
        let stream = self.pin.stream.clone();
        let grants = [sign_grant(
            &key(1),
            Grant {
                issuer: actor(1),
                recipient: actor(2),
                scope: Scope {
                    project: stream.scope.clone(),
                    resource: stream.subject.clone(),
                    generation: stream.generation,
                },
                permissions: [permission].into(),
                issued_at: 1,
                expires_at: 50_000,
                parent: None,
            },
        )
        .unwrap()];
        let grant = grants[0].grant.digest().unwrap();
        let envelope = Envelope {
            version: 1,
            kind: EnvelopeKind::Command,
            actor: actor(2),
            stream: stream.clone(),
            sequence: 1,
            cursor: Cursor {
                stream,
                sequence: 1,
            },
            correlation: "opaque-fixture-id".into(),
            operation_key: "another-opaque-fixture-id".into(),
            expires_at: 49_999,
            payload_digest: digest(&payload),
        };
        let request = sign_request(
            &key(2),
            request_claim(&envelope, permission, grant).unwrap(),
        )
        .unwrap();
        let mut live = Authority::new(self.policy(), 1).unwrap();
        if revoked {
            live.revoke(grant).unwrap();
        }
        let revocations: &RevocationSnapshot = live.revocations();
        call(Access {
            policy: self.policy(),
            revocations,
            admission: Admission {
                permission,
                envelope: &envelope,
                payload: &payload,
                request: &request,
                chain: &grants,
            },
        })
    }
}

#[test]
fn scope_permissions_revocation_and_screen_are_checked_before_capture() {
    let fixture = Fixture::new();
    let mut capture =
        CaptureJournal::create(&fixture.path, &fixture.pin, Limits::default(), 10).unwrap();
    let policy = ScreenPolicy::new(vec!["安全 ✓".into()]).unwrap();
    let query = AccessQuery {
        access_sequence: 1,
        kind: ReadKind::Screen,
        after: 0,
        limit: 3,
    };
    for (permission, revoked) in [(Permission::Transcript, false), (Permission::Screen, true)] {
        assert_eq!(
            fixture.call(query, permission, revoked, |access| {
                capture.screen(query, access, 11, &policy, || {
                    panic!("unauthorized capture")
                })
            }),
            Err(Error::Denied)
        );
    }
    assert!(capture.audit_page(0, 10).unwrap().is_empty());
    let mut other_pin = fixture.pin.clone();
    other_pin.assignment += 1;
    let mut other = CaptureJournal::create(
        &fixture.path.with_extension("other"),
        &other_pin,
        Limits::default(),
        10,
    )
    .unwrap();
    assert_eq!(
        fixture.call(query, Permission::Screen, false, |access| {
            other.screen(query, access, 11, &policy, || {
                panic!("cross-assignment capture")
            })
        }),
        Err(Error::Denied)
    );
    assert!(other.audit_page(0, 10).unwrap().is_empty());

    let raw = "安全 ✓\r\ncredential-canary-never-persist\nlookalike 安全 ✓\n";
    let frame = fixture
        .call(query, Permission::Screen, false, |access| {
            capture.screen(query, access, 11, &policy, || {
                // A separate reader observes the durable audit before terminal access.
                let db = rusqlite::Connection::open(&fixture.path).unwrap();
                let count: u32 = db
                    .query_row("SELECT count(*) FROM audits", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(count, 1);
                Ok(raw.to_string())
            })
        })
        .unwrap();
    assert_eq!(frame.lines, ["安全 ✓"]);
    assert_eq!(frame.hidden, 2);
    assert_eq!(
        fixture.call(query, Permission::Screen, false, |access| {
            capture.screen(query, access, 11, &policy, || {
                panic!("replayed screen capture")
            })
        }),
        Err(Error::Sequence)
    );
    assert_eq!(capture.next_access_sequence().unwrap(), 2);
    drop(capture);
    let bytes = fs::read(&fixture.path).unwrap();
    for canary in [
        "credential-canary-never-persist",
        "安全",
        "opaque-fixture-id",
        "fleet/session/fixture",
    ] {
        assert!(
            !bytes
                .windows(canary.len())
                .any(|part| part == canary.as_bytes())
        );
    }
    assert!(!bytes.windows(32).any(|part| part == digest(raw.as_bytes())));
}

#[test]
fn retention_and_restart_gaps_keep_stable_monotonic_paging() {
    let fixture = Fixture::new();
    let limits = Limits {
        max_events: 3,
        max_audits: 2,
        max_age_ms: 20,
    };
    let mut capture = CaptureJournal::create(&fixture.path, &fixture.pin, limits, 10).unwrap();
    for (index, kind) in [
        EventKind::Startup,
        EventKind::User,
        EventKind::Tool,
        EventKind::GapOverflow,
    ]
    .into_iter()
    .enumerate()
    {
        capture.record(kind, 10 + index as u64).unwrap();
    }
    assert!(matches!(
        CaptureJournal::open(&fixture.path, &fixture.pin, limits, 14),
        Err(Error::Busy)
    ));
    drop(capture);
    let mut reused = fixture.pin.clone();
    reused.assignment += 1;
    assert!(matches!(
        CaptureJournal::open(&fixture.path, &reused, limits, 14),
        Err(Error::Invalid)
    ));
    reused = fixture.pin.clone();
    reused.stream.generation += 1;
    assert!(matches!(
        CaptureJournal::open(&fixture.path, &reused, limits, 14),
        Err(Error::Invalid)
    ));
    let mut capture = CaptureJournal::open(&fixture.path, &fixture.pin, limits, 14).unwrap();
    let query = AccessQuery {
        access_sequence: 1,
        kind: ReadKind::Transcript,
        after: 0,
        limit: 2,
    };
    let page = fixture
        .call(query, Permission::Transcript, false, |access| {
            capture.transcript(query, access, 14)
        })
        .unwrap();
    assert_eq!(
        page.gap,
        Some(RetentionGap {
            from: 1,
            through: 2
        })
    );
    assert_eq!(page.next, 4);
    assert!(page.more);
    assert_eq!(page.events[1].kind, EventKind::GapOverflow);
    let second = AccessQuery {
        access_sequence: 2,
        after: page.next,
        ..query
    };
    assert_eq!(
        fixture.call(second, Permission::Screen, false, |access| capture
            .transcript(second, access, 15)),
        Err(Error::Denied)
    );
    assert_eq!(
        fixture.call(second, Permission::Transcript, true, |access| capture
            .transcript(second, access, 15)),
        Err(Error::Denied)
    );
    let page = fixture
        .call(second, Permission::Transcript, false, |access| {
            capture.transcript(second, access, 15)
        })
        .unwrap();
    assert_eq!(page.events[0].kind, EventKind::GapRestart);
    assert!(!page.more);
    let third = AccessQuery {
        access_sequence: 3,
        after: 0,
        ..query
    };
    let page = fixture
        .call(third, Permission::Transcript, false, |access| {
            capture.transcript(third, access, 35)
        })
        .unwrap();
    assert_eq!(
        page.gap,
        Some(RetentionGap {
            from: 1,
            through: 5
        })
    );
    assert_eq!(page.next, 5);
    assert!(page.events.is_empty());
    assert_eq!(
        capture
            .audit_page(0, 10)
            .unwrap()
            .iter()
            .map(|audit| audit.sequence)
            .collect::<Vec<_>>(),
        [3]
    );
    assert_eq!(capture.next_access_sequence().unwrap(), 4);
}

#[test]
fn configured_event_limit_profiles_full_window_and_reports_overflow_gap() {
    let fixture = Fixture::new();
    let mut capture =
        CaptureJournal::create(&fixture.path, &fixture.pin, Limits::default(), 10).unwrap();
    let start = std::time::Instant::now();
    for n in 0..=MAX_EVENTS {
        capture
            .record(EventKind::Assistant, 10 + u64::from(n))
            .unwrap();
    }
    let query = AccessQuery {
        access_sequence: 1,
        kind: ReadKind::Transcript,
        after: 0,
        limit: MAX_PAGE,
    };
    let page = fixture
        .call(query, Permission::Transcript, false, |access| {
            capture.transcript(query, access, 5000)
        })
        .unwrap();
    assert_eq!(
        page.gap,
        Some(RetentionGap {
            from: 1,
            through: 1
        })
    );
    assert_eq!(page.events.len(), MAX_PAGE as usize);
    assert!(page.more);
    eprintln!(
        "{} durable records and {}-record authorized page in {:?}, DB bytes {}",
        MAX_EVENTS + 1,
        MAX_PAGE,
        start.elapsed(),
        fs::metadata(&fixture.path).unwrap().len()
    );
}

#[test]
fn post_close_reads_do_not_add_gap_and_idle_sweep_expires_audits() {
    let fixture = Fixture::new();
    let limits = Limits {
        max_events: 8,
        max_audits: 8,
        max_age_ms: 10,
    };
    let mut journal = CaptureJournal::create(&fixture.path, &fixture.pin, limits, 1).unwrap();
    assert_eq!(journal.record(EventKind::StartupProbe, 2).unwrap(), 1);
    drop(journal);

    let mut journal =
        CaptureJournal::open_for_read(&fixture.path, &fixture.pin, limits, 3).unwrap();
    assert_eq!(journal.record(EventKind::Assistant, 3), Err(Error::Closed));
    let query = AccessQuery {
        access_sequence: 1,
        kind: ReadKind::Transcript,
        after: 0,
        limit: 5,
    };
    let page = fixture
        .call(query, Permission::Transcript, false, |access| {
            journal.transcript(query, access, 3)
        })
        .unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].kind, EventKind::StartupProbe);
    assert_eq!(page.next, 1);
    assert_eq!(journal.audit_page(0, 5).unwrap().len(), 1);

    let fingerprint = journal.audit_page(0, 5).unwrap()[0].reader_fingerprint;
    assert!(
        fs::read(&fixture.path)
            .unwrap()
            .windows(32)
            .any(|bytes| bytes == fingerprint)
    );
    journal.sweep_retention(13).unwrap();
    assert!(
        !fs::read(&fixture.path)
            .unwrap()
            .windows(32)
            .any(|bytes| bytes == fingerprint)
    );
    assert!(journal.audit_page(0, 5).unwrap().is_empty());
    assert_eq!(journal.next_access_sequence().unwrap(), 2);
    assert_eq!(journal.sweep_retention(12), Err(Error::Clock));
    let query = AccessQuery {
        access_sequence: 2,
        ..query
    };
    let page = fixture
        .call(query, Permission::Transcript, false, |access| {
            journal.transcript(query, access, 13)
        })
        .unwrap();
    assert!(page.events.is_empty());
    assert_eq!(
        page.gap,
        Some(RetentionGap {
            from: 1,
            through: 1
        })
    );
}

#[test]
fn screen_literals_refuse_bidi_and_invisible_formatting() {
    for invisible in [
        '\u{061c}', '\u{200b}', '\u{200d}', '\u{202e}', '\u{2066}', '\u{feff}',
    ] {
        assert!(ScreenPolicy::new(vec![format!("normal{invisible}text")]).is_err());
    }
    assert!(ScreenPolicy::new(vec!["可視テキスト ✓".into()]).is_ok());
}

#[test]
fn screen_allowlist_rejects_combining_and_supplemental_variation_selectors() {
    for character in ['\u{0301}', '\u{e0100}'] {
        assert!(ScreenPolicy::new(vec![format!("cafe{character}")]).is_err());
    }
    assert!(ScreenPolicy::new(vec!["café".into()]).is_ok());
}
