use super::*;

#[test]
fn retiring_fences_existing_producers_and_is_idempotent_after_restart() {
    let fixture = Fixture::new(Engine::Sol);
    let mut queue = fixture.create();
    let mut authority = fixture.authority();
    let mut native = Native::default();
    queue
        .start(&mut native, &mut authority, &fixture.brief, 500)
        .unwrap();
    queue
        .enqueue("complete", "retirement-private-complete")
        .unwrap();
    queue.drive_next(&mut native, &mut authority).unwrap();

    let inbox = queue.inbox();
    inbox
        .enqueue("pending", "retirement-private-pending")
        .unwrap();
    let retirement = queue.retire().unwrap();
    assert_eq!(retirement.boundary, RetirementBoundary::Verified);
    assert_eq!(retirement.assignment, fixture.assignment);
    assert_eq!(retirement.intents.len(), 2);
    assert_eq!(retirement.intents[0].status, RetiredIntentState::Completed);
    assert_eq!(retirement.intents[1].status, RetiredIntentState::Pending);
    assert!(
        !serde_json::to_string(&retirement)
            .unwrap()
            .contains("retirement-private")
    );
    assert_eq!(
        inbox.enqueue("pending", "retirement-private-pending"),
        Err(Error::Held)
    );
    assert_eq!(inbox.enqueue("new", "no"), Err(Error::Held));
    assert_eq!(
        queue.drive_next(&mut native, &mut authority),
        Err(Error::Held)
    );
    drop(queue);

    let mut reopen = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
    assert_eq!(reopen.status().unwrap().state, State::Retired);
    assert_eq!(reopen.retirement().unwrap(), Some(retirement.clone()));
    assert_eq!(reopen.retire().unwrap(), retirement);
    drop(reopen);
    let mut next = fixture.assignment.clone();
    next.generation += 1;
    assert!(matches!(
        Queue::open(&fixture.queue, &next),
        Err(Error::Invalid)
    ));
}

#[test]
fn retire_serializes_with_concurrent_inbox_writer() {
    let fixture = Fixture::new(Engine::Sol);
    let mut queue = fixture.create();
    let inbox = queue.inbox();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            barrier.wait();
            inbox.enqueue("racing", "private text")
        });
        barrier.wait();
        let retired = queue.retire().unwrap();
        match worker.join().unwrap() {
            Ok(Enqueue::Recorded) => assert_eq!(retired.intents[0].message_id, "racing"),
            Err(Error::Held) => assert!(retired.intents.is_empty()),
            other => panic!("unexpected enqueue outcome: {other:?}"),
        }
        assert_eq!(inbox.enqueue("after", "no"), Err(Error::Held));
    });
}

#[test]
fn lost_completion_retains_acceptance_requires_reconciliation_and_never_runs_again() {
    let fixture = Fixture::new(Engine::Claude);
    let mut queue = fixture.create();
    let mut authority = fixture.authority();
    let mut native = Native::default();
    queue
        .start(&mut native, &mut authority, &fixture.brief, 500)
        .unwrap();
    queue.enqueue("accepted", "might have run").unwrap();
    queue.enqueue("pending", "has not run").unwrap();
    native.lose = true;
    assert_eq!(
        queue.drive_next(&mut native, &mut authority),
        Err(Error::Uncertain)
    );
    let retirement = queue.retire().unwrap();
    assert_eq!(retirement.prior_state, State::Held);
    assert!(retirement.requires_native_stop());
    assert!(retirement.requires_reconciliation());
    assert_eq!(retirement.intents[0].status, RetiredIntentState::Accepted);
    assert!(retirement.intents[0].accepted.is_some());
    assert!(retirement.intents[0].completed.is_none());
    assert_eq!(retirement.intents[1].status, RetiredIntentState::Pending);
    assert_eq!(
        queue.start(&mut native, &mut authority, &fixture.brief, 500),
        Err(Error::Held)
    );
    assert_eq!(
        queue.drive_next(&mut native, &mut authority),
        Err(Error::Held)
    );
    assert_eq!(native.inputs.len(), 2);
}

#[test]
fn retirement_survives_immediate_process_exit_at_capacity() {
    const CHILD_PATH: &str = "TIX_RETIREMENT_TEST_CHILD_QUEUE";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let path = PathBuf::from(path);
        let bytes = fs::read(path.with_extension("assignment")).unwrap();
        let assignment: Assignment = serde_json::from_slice(&bytes).unwrap();
        let mut queue = Queue::open(&path, &assignment).unwrap();
        let retired = queue.retire().unwrap();
        assert_eq!(retired.intents.len(), MAX_MESSAGES);
        assert_eq!(retired.boundary, RetirementBoundary::NeverStarted);
        std::process::exit(42);
    }

    let fixture = Fixture::new(Engine::Codex);
    let mut queue = fixture.create();
    let payload = "x".repeat(MAX_INPUT_BYTES);
    for index in 0..MAX_MESSAGES {
        queue
            .enqueue(&format!("message-{index}"), &payload)
            .unwrap();
    }
    fs::write(
        fixture.queue.with_extension("assignment"),
        serde_json::to_vec(&fixture.assignment).unwrap(),
    )
    .unwrap();
    drop(queue);

    let started = std::time::Instant::now();
    let exit = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "retirement::retirement_survives_immediate_process_exit_at_capacity",
        ])
        .env(CHILD_PATH, &fixture.queue)
        .output()
        .unwrap();
    assert_eq!(exit.status.code(), Some(42));
    let reopened = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
    let retirement = reopened.retirement().unwrap().unwrap();
    assert_eq!(retirement.intents.len(), MAX_MESSAGES);
    assert_eq!(retirement.prior_state, State::New);
    assert!(!retirement.requires_native_stop());
    let evidence_bytes = serde_json::to_vec(&retirement).unwrap().len();
    eprintln!(
        "Retire/reopen of {MAX_MESSAGES} intents in {:?}; {evidence_bytes} evidence bytes",
        started.elapsed()
    );
}

#[test]
fn version_one_queue_upgrades_without_discarding_messages() {
    let fixture = Fixture::new(Engine::Sol);
    let mut queue = fixture.create();
    queue.enqueue("legacy", "queued work").unwrap();
    drop(queue);
    let legacy = rusqlite::Connection::open(&fixture.queue).unwrap();
    legacy
        .execute_batch("DROP TABLE queue_retirement; PRAGMA user_version=1;")
        .unwrap();
    drop(legacy);
    let mut queue = Queue::open(&fixture.queue, &fixture.assignment).unwrap();
    let retired = queue.retire().unwrap();
    assert_eq!(retired.intents[0].message_id, "legacy");
    drop(queue);
    let raw = rusqlite::Connection::open(&fixture.queue).unwrap();
    let version: i64 = raw
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 2);
}
