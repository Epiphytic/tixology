use super::*;

pub(super) fn run_git(path: &Path, args: &[&str]) -> String {
    use std::process::Command;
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
    String::from_utf8(output.stdout).unwrap()
}

pub(super) struct LinkedWorktrees(std::path::PathBuf);

impl LinkedWorktrees {
    pub(super) fn new(fixture: &Fixture) -> Self {
        let repo = fixture
            ._dir
            .path()
            .canonicalize()
            .unwrap()
            .join("repository");
        fs::create_dir(&repo).unwrap();
        initialize_recovery_tree(&repo);
        let trees = Self(repo);
        trees.check(&[]);
        trees
    }

    pub(super) fn add(&self, fixture: &Fixture, version: &str) {
        let worktree = &fixture.assignment.launch.worktree;
        let setup = worktree.with_extension("setup");
        fs::rename(worktree, &setup).unwrap();
        run_git(
            &self.0,
            &[
                "worktree",
                "add",
                "--detach",
                worktree.to_str().unwrap(),
                "HEAD",
            ],
        );
        assert!(worktree.join(".git").is_file());
        fs::set_permissions(worktree, fs::Permissions::from_mode(0o700)).unwrap();
        for entry in fs::read_dir(&setup).unwrap() {
            let entry = entry.unwrap();
            if ![".git", ".gitignore", "source"]
                .iter()
                .any(|name| entry.file_name() == *name)
            {
                fs::rename(entry.path(), worktree.join(entry.file_name())).unwrap();
            }
        }
        fs::remove_dir_all(setup).unwrap();

        let executable = &fixture.assignment.launch.executable;
        let script = fs::read_to_string(executable).unwrap().replace(
            r#"Path("launched").touch()"#,
            &format!(r#"Path("launched").write_text("fixture-{version}")"#),
        );
        write(executable, script.as_bytes(), 0o700);
    }

    pub(super) fn check_version(&self, fixture: &Fixture, version: &str) {
        assert_eq!(
            fs::read_to_string(fixture.assignment.launch.worktree.join("launched")).unwrap(),
            format!("fixture-{version}")
        );
    }

    pub(super) fn check(&self, fixtures: &[&Fixture]) {
        let listing = run_git(&self.0, &["worktree", "list", "--porcelain"]);
        let paths: std::collections::BTreeSet<_> = listing
            .lines()
            .filter_map(|line| line.strip_prefix("worktree "))
            .map(Path::new)
            .collect();
        let expected = std::iter::once(self.0.as_path())
            .chain(
                fixtures
                    .iter()
                    .map(|fixture| fixture.assignment.launch.worktree.as_path()),
            )
            .collect();
        assert_eq!(paths, expected);
        assert_eq!(
            listing.lines().filter(|line| *line == "detached").count(),
            fixtures.len()
        );
    }

    pub(super) fn remove(&self, fixture: &Fixture) {
        let worktree = &fixture.assignment.launch.worktree;
        run_git(
            &self.0,
            &["worktree", "remove", "--force", worktree.to_str().unwrap()],
        );
        assert!(!worktree.exists());
    }
}

#[test]
fn fresh_recovery_requires_single_authoritative_consume_and_uses_a_new_session() {
    use tixology_agent_session::{
        ManagedSession,
        recovery::{Handoff, SignedHandoff, Worktree},
    };
    for changed_model in [false, true] {
        let old = Fixture::new();
        let trees = LinkedWorktrees::new(&old);
        trees.add(&old, "old");
        let state = recovery_directory(&old);
        let queue = state.parent().unwrap().join("old.sqlite");
        let mut original =
            ManagedSession::create(&queue, &old.assignment, old.authority_config()).unwrap();
        original.enable_recovery(&state, "host-a").unwrap();
        original.start(&old.signed_brief()).unwrap();
        original
            .enqueue("completed", "deliver exactly once")
            .unwrap();
        original.drive_next().unwrap().unwrap();
        original
            .enqueue("pending", "never replay pending instruction")
            .unwrap();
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

        assert_eq!(checkpoint.retirement.assignment, old.assignment);
        assert_eq!(checkpoint.retirement.intents.len(), 2);
        assert!(
            checkpoint
                .retirement
                .intents
                .iter()
                .any(|intent| intent.message_id == "completed" && intent.completed.is_some())
        );
        assert!(
            checkpoint
                .retirement
                .intents
                .iter()
                .any(|intent| intent.message_id == "pending" && intent.completed.is_none())
        );
        let next = fresh_fixture(&checkpoint, changed_model);
        trees.add(&next, "new");
        trees.check(&[&old, &next]);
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
        assert!(!captured.contains("never replay pending instruction"));
        let before =
            fs::read_to_string(old.assignment.launch.worktree.join("prompts.jsonl")).unwrap();
        assert_eq!(before.matches("deliver exactly once").count(), 1);
        assert!(!before.contains("never replay pending instruction"));
        trees.check_version(&old, "old");
        trees.check_version(&next, "new");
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
        drop(original);
        trees.check(&[&old, &next]);
        trees.remove(&next);
        trees.remove(&old);
        trees.check(&[]);
    }
}
