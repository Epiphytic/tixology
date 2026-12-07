use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use super::{
    Result, env, input_error,
    projection::{Pending, Run},
};

pub(super) struct LocalReader {
    checkout: PathBuf,
    plugin: PathBuf,
}

impl LocalReader {
    pub(super) fn new(checkout: &Path, script: &Path) -> Result<Self> {
        if !script.is_absolute() || script.file_name().is_none_or(|name| name != "activity.py") {
            return Err(input_error(
                "use the absolute path to the installed activity.py",
            ));
        }
        let script = script.canonicalize().map_err(input_error)?;
        if !script.is_file() || script.file_name().is_none_or(|name| name != "activity.py") {
            return Err(input_error(
                "use the installed activity.py from a trusted agent-turn plugin",
            ));
        }
        Ok(Self {
            checkout: checkout.into(),
            plugin: script.parent().unwrap().into(),
        })
    }

    pub(super) fn pending(&self, origin: &str, project: &str, run: &Run<'_>) -> Option<Pending> {
        let stdout = tempfile::tempfile().ok()?;
        let mut child = Command::new("python3")
            .env_clear()
            .envs(
                ["PATH", "HOME", "XDG_STATE_HOME"]
                    .into_iter()
                    .filter_map(|name| env::var_os(name).map(|value| (name, value))),
            )
            .args(["-I", "-B", "-c", PENDING])
            .arg(&self.plugin)
            .arg(&self.checkout)
            .args([
                origin,
                project,
                run.task,
                run.run_id,
                run.worktree_id,
                run.generation,
                run.reporter,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(stdout.try_clone().ok()?)
            .spawn()
            .ok()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let successful = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        if !successful {
            return None;
        }
        let mut stdout = stdout;
        std::io::Seek::rewind(&mut stdout).ok()?;
        let mut count = String::new();
        stdout.take(64).read_to_string(&mut count).ok()?;
        Some(Pending {
            reports: count.trim().parse().ok()?,
        })
    }
}

// Read only the authorized run. The plugin verifies the opaque worktree and
// private SQLite file. Local payloads and paths never cross this process boundary.
const PENDING: &str = r#"
import sys
from contextlib import closing
from pathlib import Path
directory, checkout, origin, project, task, run, worktree, generation, reporter = sys.argv[1:]
sys.path.insert(0, directory)
import activity
if activity.resolve(checkout, worktree) is None:
    sys.exit(1)
state = activity.state_directory()
activity.private_directory(state, create=False)
path = state / (worktree + ".sqlite3")
activity.private_file(path, create=False)
import sqlite3
with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
    db.execute("BEGIN")
    saved = db.execute("""
        SELECT queue.body FROM runs
        JOIN queue ON queue.run = runs.id AND queue.kind = 'registration'
        WHERE runs.id = ? AND runs.origin = ? AND runs.project = ?
          AND runs.task = ? AND runs.signer = ?
        ORDER BY queue.sequence LIMIT 1
    """, (run, origin, project, task, reporter)).fetchone()
    if saved is None:
        sys.exit(1)
    import json
    if json.loads(saved[0]).get("generation") != generation:
        sys.exit(1)
status = activity.local_status(worktree)
if status.get("worktree_id") != worktree:
    sys.exit(1)
reports = [
    sum(delivery.get("delivery") == "pending" for delivery in entry["deliveries"])
    for entry in status["runs"]
    if entry.get("run_id") == run and entry.get("project") == project and entry.get("task") == task
]
if len(reports) != 1 or reports[0] == 0:
    sys.exit(1)
print(reports[0])
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires Python 3 and Git for the disposable activity outbox"]
    fn dashboard_local_reader_suppresses_removed_worktrees_and_mismatched_runs() {
        let fixture = tempfile::tempdir().unwrap();
        let plugin =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/agent-turn/scripts");
        let repo = fixture.path().join("repo");
        let state = fixture.path().join("state");
        let setup = r#"
import sys
from pathlib import Path
plugin, repo = map(Path, sys.argv[1:])
sys.path.insert(0, str(plugin))
from activity import Outbox, enroll, git, state_directory
repo.mkdir()
git(repo, "init", "-q")
git(repo, "-c", "commit.gpgsign=false", "-c", "user.name=Fixture", "-c",
    "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm", "fixture")
worktree = repo.parent / "worktree"
git(repo, "worktree", "add", "--detach", "-q", str(worktree))
identity = enroll(worktree)
outbox = Outbox(state_directory(), identity)
run = outbox.begin("http://127.0.0.1:1", "a"*64, "project", "task", "b"*64, "codex")
with outbox.database() as db:
    db.execute("UPDATE queue SET delivery='accepted' WHERE run=? AND kind='registration'", (run,))
print(identity, run)
"#;
        let python = || {
            let mut command = Command::new("python3");
            command
                .env_clear()
                .envs(
                    ["PATH", "HOME"]
                        .into_iter()
                        .filter_map(|key| env::var_os(key).map(|value| (key, value))),
                )
                .env("XDG_STATE_HOME", &state)
                .args(["-I", "-B", "-c"]);
            command
        };
        let enrollment = python()
            .arg(setup)
            .arg(&plugin)
            .arg(&repo)
            .output()
            .unwrap();
        assert!(
            enrollment.status.success(),
            "the fixture did not enroll the temporary worktree"
        );
        let ids = String::from_utf8(enrollment.stdout).unwrap();
        let mut parts = ids.split_whitespace();
        let worktree = parts.next().unwrap();
        let run = parts.next().unwrap();
        let query = |task| {
            python()
                .arg(PENDING)
                .arg(&plugin)
                .arg(&repo)
                .args([
                    "http://127.0.0.1:1",
                    "project",
                    task,
                    run,
                    worktree,
                    &"b".repeat(64),
                    &"a".repeat(64),
                ])
                .output()
                .unwrap()
        };
        assert_eq!(query("task").stdout, b"1\n");
        let other = query("hidden");
        assert!(!other.status.success() && other.stdout.is_empty());
        let remove = "import sys; sys.path.insert(0, sys.argv[1]); from activity import git; git(sys.argv[2], 'worktree', 'remove', sys.argv[3])";
        assert!(
            python()
                .arg(remove)
                .arg(&plugin)
                .arg(&repo)
                .arg(fixture.path().join("worktree"))
                .status()
                .unwrap()
                .success()
        );
        let removed = query("task");
        assert!(!removed.status.success() && removed.stdout.is_empty());
        assert!(
            state
                .join("tixology/action-outbox")
                .join(format!("{worktree}.sqlite3"))
                .is_file()
        );
    }
}
