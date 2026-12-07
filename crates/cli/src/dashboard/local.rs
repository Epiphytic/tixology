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
    row = db.execute("""
        SELECT COUNT(*) FROM runs
        JOIN queue ON queue.run = runs.id
        WHERE runs.id = ? AND runs.origin = ? AND runs.project = ?
          AND runs.task = ? AND runs.signer = ? AND queue.delivery = 'pending'
        HAVING COUNT(*) > 0
    """, (run, origin, project, task, reporter)).fetchone()
    if row is None:
        sys.exit(1)
    # The accepted binding fixes the generation for this run. Local evidence
    # must also have been queued for that generation.
    saved = db.execute("""
        SELECT body FROM queue
        WHERE run = ? AND kind = 'registration'
        ORDER BY sequence LIMIT 1
    """, (run,)).fetchone()
    if saved is None:
        sys.exit(1)
    import json
    if json.loads(saved[0]).get("generation") != generation:
        sys.exit(1)
    print(row[0])
"#;
