use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Instant};

use serde_json::json;
use sha2::{Digest, Sha256};
use tixology_agent_router::{Error, HoldReason, Pin, ReplayPage, Router, RoutingContext};
use tixology_identity::{
    managed_stream::{
        Checkpoint, EventKind, EventRecord, EventReference, SignedEvent, sign_checkpoint,
        sign_event,
    },
    public_key,
};

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    key: String,
    pin: Pin,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = format!("{:064x}", 1);
        let publisher = public_key(&key).unwrap();
        let pin = Pin {
            project: "fleet".into(),
            task: "task".into(),
            publisher: publisher.clone(),
            reader: publisher,
            generation: 1,
            selector: RoutingContext {
                role: "worker".into(),
                project: "fleet".into(),
                workflow: None,
                task: "task".into(),
                supervisor: None,
                lifecycle: "ready".into(),
            },
        };
        Self {
            path: dir.path().join("inbox.db"),
            _dir: dir,
            key,
            pin,
        }
    }

    fn create(&self) -> Router {
        Router::create(&self.path, &self.pin).unwrap()
    }

    fn cursor(&self, sequence: u64) -> String {
        let pin = &self.pin;
        let digest = Sha256::new()
            .chain_update(b"tixology-managed-stream-cursor-v1\0")
            .chain_update(
                json!([
                    pin.project,
                    pin.reader,
                    pin.task,
                    pin.publisher,
                    pin.generation
                ])
                .to_string(),
            )
            .finalize();
        format!(
            "v1.{sequence}.{}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    }

    fn page(&self, sequence: u64, events: Vec<SignedEvent>) -> ReplayPage {
        ReplayPage::Replay {
            cursor: self.cursor(sequence),
            events,
            more: false,
        }
    }

    fn event(&self, sequence: u64, kind: EventKind, id: &str) -> SignedEvent {
        sign_event(
            &self.key,
            EventRecord {
                version: 1,
                project: self.pin.project.clone(),
                task: self.pin.task.clone(),
                publisher: self.pin.publisher.clone(),
                generation: self.pin.generation,
                sequence,
                operation_key: format!("event-{sequence}"),
                expires_at: 100,
                reference: EventReference {
                    kind,
                    id: id.into(),
                },
                payload_digest: [0; 32],
            },
        )
        .unwrap()
    }

    fn checkpoint(
        &self,
        sequence: u64,
        head_digest: [u8; 32],
        references: Vec<EventReference>,
    ) -> ReplayPage {
        let checkpoint = sign_checkpoint(
            &self.key,
            Checkpoint {
                version: 1,
                project: self.pin.project.clone(),
                task: self.pin.task.clone(),
                publisher: self.pin.publisher.clone(),
                generation: self.pin.generation,
                sequence,
                head_digest,
                references,
            },
        )
        .unwrap();
        ReplayPage::ResyncRequired {
            cursor: self.cursor(sequence),
            checkpoint,
            events: vec![],
            more: false,
        }
    }

    fn apply(&self, route: &mut Router, page: &ReplayPage, now: u64) {
        route.apply_page(page, &self.pin.selector, now).unwrap();
    }
}

#[test]
fn new_router_starts_with_no_acknowledged_events() {
    let f = Fixture::new();
    let route = f.create();
    assert_eq!(route.status().unwrap().sequence, 0);
    assert!(route.pending(10).unwrap().is_empty());
}

#[test]
fn signed_burst_survives_process_exit_with_one_wake_and_distinct_attention() {
    const CHILD: &str = "TIX_ROUTER_TEST_CHILD";
    let f = Fixture::new();
    if let Some(path) = std::env::var_os(CHILD) {
        let mut route = Router::create(&PathBuf::from(path), &f.pin).unwrap();
        let events = (1..=50)
            .map(|sequence| {
                if sequence % 2 == 0 {
                    f.event(sequence, EventKind::TicketEdit, "same-ticket")
                } else {
                    f.event(sequence, EventKind::Comment, &format!("comment-{sequence}"))
                }
            })
            .collect();
        let start = Instant::now();
        f.apply(&mut route, &f.page(50, events), 1);
        eprintln!("50 signed events in {:?}", start.elapsed());
        std::process::exit(42);
    }

    let start = Instant::now();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signed_burst_survives_process_exit_with_one_wake_and_distinct_attention",
            "--nocapture",
        ])
        .env(CHILD, &f.path)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    eprint!("{}", String::from_utf8_lossy(&result.stderr));
    let mut route = Router::open(&f.path, &f.pin).unwrap();
    eprintln!(
        "Process startup, burst, and durable reopen in {:?}",
        start.elapsed()
    );
    let status = route.status().unwrap();
    assert_eq!(status.sequence, 50);
    assert_eq!(status.cursor.as_deref(), Some(f.cursor(50).as_str()));
    let wake = status.wake.unwrap();
    let pending = route.pending(64).unwrap();
    assert_eq!(pending.len(), 26);
    assert_eq!(pending.last().unwrap().sequence, 50);
    route.ack_wake(wake).unwrap();
    assert_eq!(route.status().unwrap().wake, Some(wake));
    for item in pending {
        route.ack(item.id).unwrap();
    }
    route.ack_wake(wake).unwrap();
    assert_eq!(route.status().unwrap().wake, None);
}

#[test]
fn invalid_page_is_atomic_and_hold_survives_reopen() {
    let f = Fixture::new();
    let mut route = f.create();
    let first = f.event(1, EventKind::Review, "review");
    let mut forged = f.event(2, EventKind::Error, "error");
    forged.signature = "0".repeat(128);
    let invalid = f.page(2, vec![first.clone(), forged]);
    assert!(matches!(
        route.apply_page(&invalid, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::InvalidPage))
    ));
    drop(route);
    let mut route = Router::open(&f.path, &f.pin).unwrap();
    let status = route.status().unwrap();
    assert_eq!(
        (status.sequence, status.held, status.wake),
        (0, Some(HoldReason::InvalidPage), None)
    );
    assert!(route.pending(64).unwrap().is_empty());
    route.resume().unwrap();
    let mut record = f.event(1, EventKind::Review, "review").record;
    record.task = "wrong-task".into();
    let wrong = f.page(1, vec![sign_event(&f.key, record).unwrap()]);
    assert!(matches!(
        route.apply_page(&wrong, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::Scope))
    ));
    route.resume().unwrap();
    let mut context = f.pin.selector.clone();
    context.role = "reviewer".into();
    let valid = f.page(1, vec![first.clone()]);
    assert!(matches!(
        route.apply_page(&valid, &context, 1),
        Err(Error::Held(HoldReason::Context))
    ));
    route.resume().unwrap();
    f.apply(&mut route, &valid, 1);
    f.apply(&mut route, &valid, 1);
    let conflict = f.page(1, vec![f.event(1, EventKind::Review, "different")]);
    assert!(matches!(
        route.apply_page(&conflict, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::Conflict))
    ));
    assert_eq!(route.pending(64).unwrap().len(), 1);
}

#[test]
fn checkpoint_resync_preserves_unacknowledged_attention_and_holds_conflicting_anchor() {
    let f = Fixture::new();
    let mut route = f.create();
    let comment = f.event(1, EventKind::Comment, "pending");
    let stale = f.event(2, EventKind::Command, "expired");
    f.apply(&mut route, &f.page(1, vec![comment.clone()]), 1);
    f.apply(&mut route, &f.page(2, vec![stale.clone()]), 100);
    assert_eq!(route.pending(64).unwrap().len(), 1);
    let conflicting = f.checkpoint(2, [7; 32], vec![]);
    assert!(matches!(
        route.apply_page(&conflicting, &f.pin.selector, 101),
        Err(Error::Held(HoldReason::Conflict))
    ));
    assert_eq!(route.status().unwrap().sequence, 2);
    route.resume().unwrap();
    let checkpoint = f.checkpoint(
        5,
        [9; 32],
        vec![
            comment.record.reference,
            stale.record.reference,
            EventReference {
                kind: EventKind::Suggestion,
                id: "snapshot-suggestion".into(),
            },
        ],
    );
    f.apply(&mut route, &checkpoint, 101);
    f.apply(&mut route, &checkpoint, 101);
    let items = route.pending(64).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].reference.id, "pending");
    assert_eq!(items[1].reference.id, "snapshot-suggestion");
    assert_eq!(route.status().unwrap().sequence, 5);
}

#[test]
fn unsupported_rollover_and_untrusted_cursor_keep_existing_position() {
    let f = Fixture::new();
    let mut route = f.create();
    let fresh = f.event(1, EventKind::Response, "response");
    f.apply(&mut route, &f.page(1, vec![fresh]), 1);
    let mut newer = f.event(2, EventKind::Command, "command").record;
    newer.generation = 3;
    let page = f.page(2, vec![sign_event(&f.key, newer).unwrap()]);
    assert!(matches!(
        route.apply_page(&page, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::UnsupportedGeneration))
    ));
    assert_eq!(route.status().unwrap().sequence, 1);
    route.resume().unwrap();
    let unsigned = ReplayPage::Replay {
        cursor: f.cursor(3),
        events: vec![],
        more: false,
    };
    assert!(matches!(
        route.apply_page(&unsigned, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::InvalidPage))
    ));
    assert_eq!(route.status().unwrap().sequence, 1);
    assert!(route.pending(64).unwrap().is_empty());
}

#[test]
fn pending_limit_holds_without_consuming_event_and_retries_after_ack() {
    use tixology_agent_router::{MAX_PAGE, MAX_PENDING};
    let f = Fixture::new();
    let mut route = f.create();
    let start = Instant::now();
    let limit = MAX_PENDING as u64;
    for base in (0..limit).step_by(MAX_PAGE) {
        let end = base + MAX_PAGE as u64;
        let events = ((base + 1)..=end)
            .map(|sequence| f.event(sequence, EventKind::Comment, &format!("comment-{sequence}")))
            .collect();
        f.apply(&mut route, &f.page(end, events), 1);
    }
    let overflow = f.page(
        limit + 1,
        vec![f.event(limit + 1, EventKind::Command, "overflow")],
    );
    assert!(matches!(
        route.apply_page(&overflow, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::Capacity))
    ));
    assert_eq!(route.status().unwrap().sequence, limit);
    let first = route.pending(1).unwrap().pop().unwrap();
    route.ack(first.id).unwrap();
    route.resume().unwrap();
    f.apply(&mut route, &overflow, 1);
    assert_eq!(route.status().unwrap().sequence, limit + 1);
    eprintln!(
        "Fill and recover {limit}-item pending capacity in {:?}",
        start.elapsed()
    );
}

#[test]
fn generation_accepts_4096_fences_and_final_checkpoint_but_refuses_4097() {
    use tixology_agent_router::MAX_FENCES;
    let f = Fixture::new();
    let limit = MAX_FENCES as u64;
    let mut router = f.create();
    let sequence = i64::try_from(limit - 1).unwrap();
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute(
        "WITH RECURSIVE sequences(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequences WHERE n<?1)
         INSERT INTO fences SELECT n, zeroblob(32), 'event-'||n FROM sequences",
        [sequence],
    )
    .unwrap();
    conn.execute(
        "WITH RECURSIVE sequences(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequences WHERE n<?1)
         INSERT INTO seen_references SELECT json_object('kind','comment','id','comment-'||n),1 FROM sequences",
        [sequence],
    )
    .unwrap();
    conn.execute(
        "UPDATE state SET sequence=?1,cursor=?2",
        rusqlite::params![sequence, f.cursor(limit - 1)],
    )
    .unwrap();

    let last = f.event(limit, EventKind::Comment, "comment-4096");
    let head = last.verify().unwrap();
    f.apply(&mut router, &f.page(limit, vec![last]), 1);
    let pending = router.pending(64).unwrap();
    assert_eq!(pending.len(), 1);

    let checkpoint = f.checkpoint(
        limit,
        head,
        vec![EventReference {
            kind: EventKind::Comment,
            id: "comment-1".into(),
        }],
    );
    f.apply(&mut router, &checkpoint, 1);
    assert_eq!(router.pending(64).unwrap(), pending);

    let overflow = f.page(
        limit + 1,
        vec![f.event(limit + 1, EventKind::Comment, "overflow")],
    );
    assert!(matches!(
        router.apply_page(&overflow, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::GenerationExhausted))
    ));
    assert_eq!(router.status().unwrap().sequence, limit);
    assert_eq!(router.pending(64).unwrap(), pending);
    for table in ["fences", "seen_references"] {
        let count: i64 = conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, limit as i64);
    }
    router.ack(pending[0].id).unwrap();
    assert!(matches!(
        router.resume(),
        Err(Error::Held(HoldReason::GenerationExhausted))
    ));
    let reopened = Router::open(&f.path, &f.pin).unwrap();
    assert_eq!(
        reopened.status().unwrap().held,
        Some(HoldReason::GenerationExhausted)
    );
    assert!(reopened.pending(64).unwrap().is_empty());
}

#[test]
fn rejects_out_of_range_checkpoint_and_exhausted_reference_history() {
    use tixology_agent_router::MAX_FENCES;
    let f = Fixture::new();
    let mut router = f.create();
    let checkpoint = f.checkpoint(MAX_FENCES as u64 + 1, [1; 32], vec![]);
    assert!(matches!(
        router.apply_page(&checkpoint, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::GenerationExhausted))
    ));
    assert_eq!(router.status().unwrap().sequence, 0);

    let f = Fixture::new();
    let mut router = f.create();
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute(
        "WITH RECURSIVE sequences(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequences WHERE n<?1)
         INSERT INTO seen_references SELECT json_object('kind','comment','id','comment-'||n),1 FROM sequences",
        [MAX_FENCES as i64],
    )
    .unwrap();
    let page = f.page(1, vec![f.event(1, EventKind::Comment, "overflow")]);
    assert!(matches!(
        router.apply_page(&page, &f.pin.selector, 1),
        Err(Error::Held(HoldReason::GenerationExhausted))
    ));
    assert_eq!(router.status().unwrap().sequence, 0);
    assert!(router.pending(64).unwrap().is_empty());
    let count: i64 = conn
        .query_row("SELECT count(*) FROM seen_references", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, MAX_FENCES as i64);
}
