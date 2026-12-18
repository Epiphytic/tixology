use super::*;

fn initialize_recovery_tree(path: &Path) {
    use std::process::Command;
    let git = |args: &[&str]| {
        let output = Command::new("/usr/bin/git")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .current_dir(path)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    write(&path.join(".gitignore"), b"*\n", 0o600);
    write(&path.join("source"), b"fixture artifact\n", 0o600);
    git(&["add", "-f", ".gitignore", "source"]);
    git(&[
        "-c",
        "user.email=fixture@example.test",
        "-c",
        "user.name=Fixture",
        "commit",
        "-qm",
        "fixture",
    ]);
}

fn recovery_directory(fixture: &Fixture) -> std::path::PathBuf {
    let path = fixture._dir.path().canonicalize().unwrap().join("recovery");
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

#[test]
fn failed_snapshot_keeps_the_inbox_fenced_after_reopen() {
    use tixology_agent_session::ManagedSession;
    let fixture = Fixture::new();
    let state = recovery_directory(&fixture);
    let queue = state.parent().unwrap().join("old.sqlite");
    let mut session =
        ManagedSession::create(&queue, &fixture.assignment, fixture.authority_config()).unwrap();
    session.enable_recovery(&state, "host-a").unwrap();
    let inbox = session.inbox();
    inbox.enqueue("queued", "private pending prompt").unwrap();
    assert!(session.suspend([1; 32], "untrusted progress").is_err());
    assert!(inbox.enqueue("after", "cannot appear").is_err());
    drop((inbox, session));

    initialize_recovery_tree(&fixture.assignment.launch.worktree);
    let mut reopened =
        ManagedSession::open(&queue, &fixture.assignment, fixture.authority_config()).unwrap();
    reopened.reopen_recovery(&state).unwrap();
    let checkpoint = reopened.suspend([1; 32], "untrusted progress").unwrap();
    assert!(checkpoint.stopped);
    assert_eq!(checkpoint.retirement.intents.len(), 1);
    let stored = fs::read_to_string(state.join("handoff.json")).unwrap();
    assert!(!stored.contains("private pending prompt"));
    assert!(reopened.enqueue("late", "cannot appear").is_err());
}

struct TestSettlement {
    consumes: usize,
    permit: bool,
    must_fence: bool,
    reconcile: bool,
}

impl tixology_agent_session::recovery::Settlement for TestSettlement {
    fn consume(
        &mut self,
        request: tixology_agent_session::recovery::SettlementRequest<'_>,
    ) -> tixology_agent_session::recovery::SettlementResult {
        use tixology_agent_session::recovery::SettlementResult;
        assert_eq!(request.requires_source_fence, self.must_fence);
        assert_eq!(request.requires_reconciliation, self.reconcile);
        assert_eq!(request.checkpoint.artifact_digest, [1; 32]);
        self.consumes += 1;
        if self.permit && self.consumes == 1 {
            SettlementResult::Consumed
        } else {
            SettlementResult::DeniedOrUncertain
        }
    }
}

fn fresh_fixture(
    checkpoint: &tixology_agent_session::recovery::Checkpoint,
    changed_model: bool,
) -> Fixture {
    let mut next = Fixture::new();
    initialize_recovery_tree(&next.assignment.launch.worktree);
    next.assignment.id = "recovered-assignment".into();
    next.assignment.generation += 1;
    if changed_model {
        next.assignment.launch.engine = Engine::Sol;
        next.assignment.launch.model = "gpt-6.2-sol".into();
        next.config.binding.lease_generation = "c".repeat(64);
    }
    next.config.binding.recovery_from = Some(checkpoint.digest().unwrap());
    let pin = &next.config.binding;
    let file: Value =
        serde_json::from_slice(&fs::read(&next.config.turn_binding_file).unwrap()).unwrap();
    let mut file = file;
    file["generation"] = json!(pin.lease_generation);
    write(
        &next.config.turn_binding_file,
        &serde_json::to_vec(&file).unwrap(),
        0o600,
    );
    for name in ["status", "enrollment"] {
        let mut value: Value =
            serde_json::from_slice(&fs::read(pin.worktree.join(name)).unwrap()).unwrap();
        value["generation"] = json!(pin.lease_generation);
        next.put(name, value);
    }
    let previous: Value =
        serde_json::from_slice(&fs::read(pin.worktree.join("brief")).unwrap()).unwrap();
    let mut payload = previous["payload"].clone();
    payload["generation"] = json!(pin.lease_generation);
    next.config.binding.brief_sha256 = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&payload).unwrap())
    );
    next.put(
        "brief",
        json!({"payload":payload,"sha256":next.config.binding.brief_sha256}),
    );
    next.assignment.authority_digest = next.config.binding.digest().unwrap();
    next
}

#[test]
fn fresh_recovery_requires_single_authoritative_consume_and_uses_a_new_session() {
    use tixology_agent_session::{
        ManagedSession,
        recovery::{Handoff, SignedHandoff, Worktree},
    };
    for changed_model in [false, true] {
        let old = Fixture::new();
        initialize_recovery_tree(&old.assignment.launch.worktree);
        let state = recovery_directory(&old);
        let queue = state.parent().unwrap().join("old.sqlite");
        let mut original =
            ManagedSession::create(&queue, &old.assignment, old.authority_config()).unwrap();
        original.enable_recovery(&state, "host-a").unwrap();
        original.start(&old.signed_brief()).unwrap();
        if changed_model {
            // Dropping a supervisor loses the live transport. The original
            // durable queue and process identity survive reopening.
            drop(original);
            original =
                ManagedSession::open(&queue, &old.assignment, old.authority_config()).unwrap();
            original.reopen_recovery(&state).unwrap();
        }
        let checkpoint = original
            .suspend([1; 32], "never delivered as prompt")
            .unwrap();
        assert!(checkpoint.stopped);
        assert!(checkpoint.process.is_some());

        let next = fresh_fixture(&checkpoint, changed_model);
        let state = recovery_directory(&next);
        let queue = state.parent().unwrap().join("new.sqlite");
        let brief = next.signed_brief();
        let handoff = Handoff {
            id: "handoff".into(),
            checkpoint_digest: checkpoint.digest().unwrap(),
            old_host: "host-a".into(),
            new_host: if changed_model {
                "host-b".into()
            } else {
                "host-a".into()
            },
            old_assignment: old.assignment.id.clone(),
            new_assignment: next.assignment.id.clone(),
            old_generation: old.assignment.generation,
            new_generation: next.assignment.generation,
            destination: Worktree::capture(&next.assignment.launch.worktree).unwrap(),
            destination_queue: queue,
            assignment_digest: Handoff::assignment_digest(&next.assignment).unwrap(),
            brief_digest: Handoff::brief_digest(&brief).unwrap(),
            expires_at_ms: (now() + 60) * 1000,
        };
        let authorization = tixology_identity::managed_authority::sign_request(
            &format!("{:064x}", 1),
            handoff.request(&next.assignment.operator).unwrap(),
        )
        .unwrap();
        let signed = SignedHandoff {
            handoff,
            authorization,
        };
        let mut settlement = TestSettlement {
            consumes: 0,
            permit: true,
            must_fence: true,
            reconcile: checkpoint.retirement.requires_reconciliation(),
        };
        let recovered = ManagedSession::recover_fresh(
            &state,
            &next.assignment,
            next.authority_config(),
            &checkpoint,
            &signed,
            &brief,
            &mut settlement,
        )
        .unwrap();
        assert_eq!(
            recovered.status().unwrap().startup.unwrap().model,
            next.assignment.launch.model
        );
        assert_eq!(settlement.consumes, 1);
        let captured =
            fs::read_to_string(next.assignment.launch.worktree.join("prompts.jsonl")).unwrap();
        assert!(!captured.contains("never delivered as prompt"));
        assert_eq!(captured.lines().count(), 1);
        drop(recovered);
        assert!(
            ManagedSession::recover_fresh(
                &state,
                &next.assignment,
                next.authority_config(),
                &checkpoint,
                &signed,
                &brief,
                &mut settlement
            )
            .is_err()
        );
        assert_eq!(settlement.consumes, 1);
    }
}

#[test]
fn recovery_supervisor_child() {
    let Some(path) = std::env::var_os("TIX_SESSION_RECOVERY_TEST") else {
        return;
    };
    let root = std::path::PathBuf::from(path);
    let input: Value =
        serde_json::from_slice(&fs::read(root.join("worker.json")).unwrap()).unwrap();
    let assignment: Assignment = serde_json::from_value(input["assignment"].clone()).unwrap();
    let binding: ClaimBinding = serde_json::from_value(input["binding"].clone()).unwrap();
    let signed = serde_json::from_value(input["brief"].clone()).unwrap();
    let mut session = tixology_agent_session::ManagedSession::create(
        &root.join("old.sqlite"),
        &assignment,
        AuthorityConfig {
            binding,
            socket: root.join("broker.sock"),
            capability: zeroize::Zeroizing::new("1".repeat(64)),
            turn_binding_file: root.join("binding.json"),
        },
    )
    .unwrap();
    session
        .enable_recovery(&root.join("recovery"), "host-a")
        .unwrap();
    session.start(&signed).unwrap();
    session
        .enqueue("pending", "never replay this input")
        .unwrap();
    fs::write(root.join("ready"), b"ready").unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn supervisor_sigkill_preserves_old_identity_and_pending_fence() {
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Child, Command},
        time::{Duration, Instant},
    };
    struct Worker(Child);
    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let fixture = Fixture::new();
    initialize_recovery_tree(&fixture.assignment.launch.worktree);
    let state = recovery_directory(&fixture);
    let root = state.parent().unwrap();
    write(&root.join("worker.json"), &serde_json::to_vec(&json!({
        "assignment":fixture.assignment, "binding":fixture.config.binding, "brief":fixture.signed_brief()
    })).unwrap(), 0o600);
    let mut child = Worker(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "recovery::recovery_supervisor_child"])
            .env("TIX_SESSION_RECOVERY_TEST", root)
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(8);
    while !root.join("ready").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "worker exited before readiness"
        );
        assert!(Instant::now() < until, "worker did not publish readiness");
        std::thread::sleep(Duration::from_millis(10));
    }
    child.0.kill().unwrap();
    assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    let mut reopened = tixology_agent_session::ManagedSession::open(
        &root.join("old.sqlite"),
        &fixture.assignment,
        fixture.authority_config(),
    )
    .unwrap();
    reopened.reopen_recovery(&state).unwrap();
    let checkpoint = reopened.suspend([1; 32], "old host halted").unwrap();
    assert!(checkpoint.retirement.requires_reconciliation());
    assert!(checkpoint.process.is_some());
    assert_eq!(checkpoint.retirement.intents[0].message_id, "pending");
    assert!(reopened.drive_next().is_err());
    let prompts =
        fs::read_to_string(fixture.assignment.launch.worktree.join("prompts.jsonl")).unwrap();
    assert_eq!(prompts.lines().count(), 1);
    assert!(!prompts.contains("never replay this input"));
}

fn sign_handoff(
    checkpoint: &tixology_agent_session::recovery::Checkpoint,
    next: &Fixture,
    queue: std::path::PathBuf,
    brief: &tixology_agent_adapters::SignedBrief,
) -> tixology_agent_session::recovery::SignedHandoff {
    use tixology_agent_session::recovery::{Handoff, SignedHandoff, Worktree};
    let handoff = Handoff {
        id: "race-for-handoff".into(),
        checkpoint_digest: checkpoint.digest().unwrap(),
        old_host: checkpoint.host.clone(),
        new_host: "host-b".into(),
        old_assignment: checkpoint.retirement.assignment.id.clone(),
        new_assignment: next.assignment.id.clone(),
        old_generation: checkpoint.retirement.assignment.generation,
        new_generation: next.assignment.generation,
        destination: Worktree::capture(&next.assignment.launch.worktree).unwrap(),
        destination_queue: queue,
        assignment_digest: Handoff::assignment_digest(&next.assignment).unwrap(),
        brief_digest: Handoff::brief_digest(brief).unwrap(),
        expires_at_ms: (now() + 60) * 1000,
    };
    let authorization = tixology_identity::managed_authority::sign_request(
        &format!("{:064x}", 1),
        handoff.request(&next.assignment.operator).unwrap(),
    )
    .unwrap();
    SignedHandoff {
        handoff,
        authorization,
    }
}

#[test]
fn stale_lease_cannot_consume_and_only_one_concurrent_recovery_launches() {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    };
    use tixology_agent_session::{
        ManagedSession,
        recovery::{Settlement, SettlementRequest, SettlementResult},
    };

    struct SharedSettlement {
        barrier: Arc<Barrier>,
        consumed: Arc<AtomicBool>,
    }

    impl Settlement for SharedSettlement {
        fn consume(&mut self, request: SettlementRequest<'_>) -> SettlementResult {
            assert!(request.requires_source_fence);
            self.barrier.wait();
            if self.consumed.swap(true, Ordering::AcqRel) {
                SettlementResult::DeniedOrUncertain
            } else {
                SettlementResult::Consumed
            }
        }
    }

    let old = Fixture::new();
    initialize_recovery_tree(&old.assignment.launch.worktree);
    let source = recovery_directory(&old);
    let mut original = ManagedSession::create(
        &source.parent().unwrap().join("old.sqlite"),
        &old.assignment,
        old.authority_config(),
    )
    .unwrap();
    original.enable_recovery(&source, "host-a").unwrap();
    let checkpoint = original.suspend([1; 32], "").unwrap();
    drop(original);

    let stale = fresh_fixture(&checkpoint, true);
    let state = recovery_directory(&stale);
    let pin = &stale.config.binding;
    stale.put(
        "status",
        json!({"id":pin.task,"path":pin.task_path,"status":"claimed","claimant":pin.signer,
                "generation":pin.lease_generation,"expires_at":now()-1}),
    );
    let brief = stale.signed_brief();
    let signed = sign_handoff(
        &checkpoint,
        &stale,
        state.parent().unwrap().join("destination.sqlite"),
        &brief,
    );
    let mut forbidden = TestSettlement {
        consumes: 0,
        permit: false,
        must_fence: true,
        reconcile: false,
    };
    assert!(
        ManagedSession::recover_fresh(
            &state,
            &stale.assignment,
            stale.authority_config(),
            &checkpoint,
            &signed,
            &brief,
            &mut forbidden
        )
        .is_err()
    );
    assert_eq!(forbidden.consumes, 0);

    let barrier = Arc::new(Barrier::new(2));
    let consumed = Arc::new(AtomicBool::new(false));
    let run = |fixture: &Fixture| {
        let state = recovery_directory(fixture);
        let brief = fixture.signed_brief();
        let queue = state.parent().unwrap().join("new.sqlite");
        let signed = sign_handoff(&checkpoint, fixture, queue, &brief);
        let mut settlement = SharedSettlement {
            barrier: barrier.clone(),
            consumed: consumed.clone(),
        };
        ManagedSession::recover_fresh(
            &state,
            &fixture.assignment,
            fixture.authority_config(),
            &checkpoint,
            &signed,
            &brief,
            &mut settlement,
        )
        .is_ok()
    };
    let a = fresh_fixture(&checkpoint, true);
    let b = fresh_fixture(&checkpoint, true);
    let results = std::thread::scope(|scope| {
        let first = scope.spawn(|| run(&a));
        let second = scope.spawn(|| run(&b));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_ne!(results[0], results[1]);
    assert_ne!(
        a.assignment.launch.worktree.join("launched").exists(),
        b.assignment.launch.worktree.join("launched").exists()
    );
}

#[test]
fn recovery_fingerprints_untracked_files_without_repository_config_callbacks() {
    use std::process::Command;
    use tixology_agent_session::recovery::Worktree;

    let fixture = Fixture::new();
    let path = &fixture.assignment.launch.worktree;
    initialize_recovery_tree(path);
    fs::remove_file(path.join(".gitignore")).unwrap();
    let hook = fixture._dir.path().join("fsmonitor-fixture");
    let marker = fixture._dir.path().join("fsmonitor-ran");
    write(
        &hook,
        format!("#!/bin/sh\nprintf seen > \"{}\"\n", marker.display()).as_bytes(),
        0o700,
    );
    let excludes = fixture._dir.path().join("config-excludes");
    write(&excludes, b"hidden-config\n", 0o600);
    write(
        &path.join(".git/info/exclude"),
        b"hidden-repository\n",
        0o600,
    );
    for (key, value) in [
        ("core.fsmonitor", hook.to_str().unwrap()),
        ("core.excludesFile", excludes.to_str().unwrap()),
    ] {
        assert!(
            Command::new("/usr/bin/git")
                .current_dir(path)
                .args(["config", "--local", key, value])
                .status()
                .unwrap()
                .success()
        );
    }
    let baseline = Worktree::capture(path).unwrap();
    assert!(
        !marker.exists(),
        "supervisor ran repository-controlled callback"
    );
    write(&path.join("hidden-config"), b"first edit", 0o600);
    let config_edit = Worktree::capture(path).unwrap();
    assert_ne!(config_edit.dirty_digest, baseline.dirty_digest);
    write(&path.join("hidden-repository"), b"second edit", 0o600);
    assert_ne!(
        Worktree::capture(path).unwrap().dirty_digest,
        config_edit.dirty_digest
    );
}

#[test]
fn recovery_fingerprints_untracked_ignore_policy_even_if_self_ignored() {
    use tixology_agent_session::recovery::Worktree;
    let fixture = Fixture::new();
    let path = &fixture.assignment.launch.worktree;
    initialize_recovery_tree(path);
    let nested = path.join("nested");
    fs::create_dir(&nested).unwrap();
    write(&nested.join(".gitignore"), b"*\n# first policy\n", 0o600);
    let before = Worktree::capture(path).unwrap();
    write(&nested.join("ignored"), b"not part of checkpoint", 0o600);
    assert_eq!(Worktree::capture(path).unwrap(), before);
    write(&nested.join(".gitignore"), b"*\n# changed policy\n", 0o600);
    assert_ne!(Worktree::capture(path).unwrap(), before);
}
