"""Collect claim-bound host lifecycle evidence and deliver it through a live signer."""

from contextlib import closing, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from tix_command import recovery_options, workspace_directory

MARKER = "tixology-activity-worktree"
RUN = "TIXOLOGY_ACTIVITY_RUN"
WORKTREE = "TIXOLOGY_ACTIVITY_WORKTREE"
RETENTION = 7 * 86_400
MAX_DB_BYTES = 16 * 1024 * 1024
FLUSH_SECONDS = 2
HEX_ID = re.compile(r"[0-9a-f]{32}")
PUBLIC_ID = re.compile(r"[0-9a-f]{64}")
SERVICE_CODE = re.compile(r"action_[a-z_]{1,50}")
TASK_ID = re.compile(r"[0-9A-Za-z_-]{1,128}")


def git(worktree, *args):
    return subprocess.check_output(
        ["git", "-C", worktree, *args], stderr=subprocess.DEVNULL, timeout=2,
    )


def git_dir(worktree):
    return Path(os.fsdecode(git(worktree, "rev-parse", "--absolute-git-dir").removesuffix(b"\n")))


def marker_value(directory, metadata):
    descriptor = os.open(directory / MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        marker = os.fstat(stream.fileno())
        if (not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.getuid()
                or marker.st_mode & 0o077):
            raise ValueError("worktree activity ID must be private and user-owned")
        worktree_id, device, inode = stream.read(128).decode("ascii").split()
    if not HEX_ID.fullmatch(worktree_id):
        raise ValueError("invalid worktree activity ID")
    if (device, inode) == (str(metadata.st_dev), str(metadata.st_ino)):
        return worktree_id
    return None


def enroll(worktree):
    directory = git_dir(worktree)
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        metadata = os.fstat(descriptor)
        try:
            existing = marker_value(directory, metadata)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            return existing
        worktree_id = secrets.token_hex(16)
        # Git moves a linked checkout without moving its metadata directory.
        # A copied directory has a new filesystem identity and gets a new ID.
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as candidate:
            try:
                candidate.write(f"{worktree_id} {metadata.st_dev} {metadata.st_ino}\n".encode())
                candidate.flush()
                os.fsync(candidate.fileno())
                os.replace(candidate.name, directory / MARKER)
            finally:
                Path(candidate.name).unlink(missing_ok=True)
        return worktree_id
    finally:
        os.close(descriptor)


def resolve(repository, worktree_id):
    if not HEX_ID.fullmatch(worktree_id):
        return None
    for field in git(repository, "worktree", "list", "--porcelain", "-z").split(b"\0"):
        if field.startswith(b"worktree "):
            path = Path(os.fsdecode(field.removeprefix(b"worktree ")))
            try:
                directory = git_dir(path)
                if marker_value(directory, directory.stat()) == worktree_id:
                    return path
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
    return None


def private_directory(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = directory.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077):
        raise ValueError("activity state directory must be private and user-owned")


def private_file(path):
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077):
            raise ValueError("activity state file must be private and user-owned")
    finally:
        os.close(descriptor)


def uuid7(timestamp):
    random = secrets.randbits(74)
    return uuid.UUID(int=((int(timestamp * 1000) << 80) | (7 << 76)
                          | ((random >> 62) << 64) | (2 << 62)
                          | (random & ((1 << 62) - 1)))).hex


class Outbox:
    def __init__(self, directory, worktree):
        if not HEX_ID.fullmatch(worktree):
            raise ValueError("invalid worktree activity ID")
        directory = Path(directory)
        private_directory(directory)
        self.worktree = worktree
        self.path = directory / (worktree + ".sqlite3")
        private_file(self.path)
        with self.database() as database:
            database.executescript("""
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, origin TEXT NOT NULL, signer TEXT NOT NULL,
                    project TEXT NOT NULL, task TEXT NOT NULL,
                    last_seen INTEGER NOT NULL, outcome TEXT, registration_error TEXT
                );
                CREATE TABLE IF NOT EXISTS queue (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    run TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    kind TEXT NOT NULL, body TEXT NOT NULL, observed_at INTEGER NOT NULL,
                    delivery TEXT NOT NULL DEFAULT 'pending', reason TEXT
                );
                CREATE INDEX IF NOT EXISTS queue_run ON queue(run, sequence);
                CREATE INDEX IF NOT EXISTS run_target ON runs(origin, signer, project);
                CREATE TABLE IF NOT EXISTS overflow (
                    origin TEXT NOT NULL, signer TEXT NOT NULL, project TEXT NOT NULL,
                    task TEXT NOT NULL, generation TEXT NOT NULL,
                    count INTEGER NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL,
                    PRIMARY KEY(origin, signer, project, task, generation)
                );
            """)

    @contextmanager
    def database(self):
        with closing(sqlite3.connect(self.path, timeout=0.1)) as database:
            database.execute("PRAGMA foreign_keys = ON")
            database.execute("PRAGMA synchronous = FULL")
            page_size = database.execute("PRAGMA page_size").fetchone()[0]
            database.execute(f"PRAGMA max_page_count = {MAX_DB_BYTES // page_size}")
            with database:
                yield database

    def prune(self, now):
        cutoff = now - RETENTION
        with self.database() as database:
            database.execute("DELETE FROM queue WHERE observed_at <= ?", (cutoff,))
            database.execute("DELETE FROM runs WHERE last_seen <= ?", (cutoff,))
            database.execute("DELETE FROM overflow WHERE until <= ?", (cutoff,))

    def begin(self, origin, signer, project, task, generation, host, *, parent=None, now=None):
        timestamp = time.time() if now is None else now
        now = int(timestamp)
        run = uuid7(timestamp)
        body = dict(project=project, task=task, generation=generation,
                    run_id=run, worktree_id=self.worktree, host=host)
        if parent:
            body["parent_run"] = parent
        self.prune(now)
        with self.database() as database:
            database.execute("BEGIN IMMEDIATE")
            pages = database.execute("PRAGMA page_count").fetchone()[0]
            free = database.execute("PRAGMA freelist_count").fetchone()[0]
            size = database.execute("PRAGMA page_size").fetchone()[0]
            # Reserve pages for the overflow aggregate and updates to existing rows.
            if (pages - free) * size >= MAX_DB_BYTES * 7 // 8:
                self.gap(database, origin, signer, project, task, generation, now, 1)
                return None
            database.execute("""
                INSERT INTO runs (id, origin, signer, project, task, last_seen) VALUES (?, ?, ?, ?, ?, ?)
            """, (run, origin, signer, project, task, now))
            database.execute(
                "INSERT INTO queue (run, kind, body, observed_at) VALUES (?, 'registration', ?, ?)",
                (run, json.dumps(body), now),
            )
            overflow = database.execute("""
                DELETE FROM overflow
                WHERE origin = ? AND signer = ? AND project = ? AND task = ? AND generation = ?
                RETURNING count, since, until
            """, (origin, signer, project, task, generation)).fetchone()
            self.event(database, run, "run_start", {}, now)
            if overflow:
                count, since, until = overflow
                self.event(database, run, "coverage_gap",
                           {"count": count, "reason": "overflow", "from": since, "to": until}, now)
        return run

    def gap(self, database, origin, signer, project, task, generation, now, count):
        database.execute("""
            INSERT INTO overflow VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(origin, signer, project, task, generation) DO UPDATE
                SET count = min(4294967295, count + excluded.count),
                    since = min(since, excluded.since), until = max(until, excluded.until)
        """, (origin, signer, project, task, generation, count, now, now))

    def event(self, database, run, kind, payload, now):
        body = dict(run_id=run, events=[
            dict(event_id=secrets.token_hex(16), observed_at=now, type=kind, version=1, payload=payload),
        ])
        database.execute("""
            INSERT INTO queue (run, kind, body, observed_at, delivery, reason)
            SELECT id, ?, ?, ?, CASE WHEN registration_error IS NULL THEN 'pending' ELSE 'undelivered' END,
                   registration_error
            FROM runs WHERE id = ?
        """, (kind, json.dumps(body), now, run))

    def end(self, run, outcome, *, now=None):
        now = int(time.time() if now is None else now)
        with self.database() as database:
            result = database.execute("""
                UPDATE runs SET last_seen = max(last_seen, ?), outcome = ?
                WHERE id = ? AND outcome IS NULL
            """, (now, outcome, run))
            if result.rowcount:
                self.event(database, run, "run_end", dict(outcome=outcome), now)

    def timeline(self, run):
        with self.database() as database:
            row = database.execute("SELECT last_seen, outcome FROM runs WHERE id = ?", (run,)).fetchone()
            if row:
                return dict(last_seen=row[0], outcome=row[1] or "unknown")
            return None

    def deliveries(self, run):
        with self.database() as database:
            return database.execute("""
                SELECT kind, delivery, reason FROM queue WHERE run = ? ORDER BY sequence
            """, (run,)).fetchall()

    def flush(self, origin, signer, project, send, *, run=None, deadline=None):
        lock_path = self.path.with_suffix(".lock")
        private_file(lock_path)
        with lock_path.open("rb") as lock:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    remaining = deadline - time.monotonic() if deadline is not None else 0
                    if remaining <= 0:
                        return False
                    time.sleep(min(0.05, remaining))
                else:
                    break
            with self.database() as database:
                while row := database.execute("""
                    SELECT sequence, kind, body, runs.task, runs.id
                    FROM queue JOIN runs ON runs.id = queue.run
                    WHERE delivery = 'pending' AND origin = ? AND signer = ? AND project = ?
                        AND (? IS NULL OR runs.id = ?)
                    ORDER BY sequence LIMIT 1
                """, (origin, signer, project, run, run)).fetchone():
                    sequence, kind, body, task, run_id = row
                    route = f"/tasks/{task}/actions"
                    if kind == "registration":
                        route += "/runs"
                    delivery, reason = send(route, json.loads(body))
                    with database:
                        database.execute("UPDATE queue SET delivery = ?, reason = ? WHERE sequence = ? AND run = ?",
                                         (delivery, reason, sequence, run_id))
                        if delivery == "undelivered" and kind == "registration":
                            database.execute("UPDATE runs SET registration_error = ? WHERE id = ?",
                                             (reason, run_id))
                            database.execute("""
                                UPDATE queue SET delivery = 'undelivered', reason = ?
                                WHERE run = ? AND delivery = 'pending'
                            """, (reason, run_id))
                    if delivery == "pending":
                        return False
        return True


def state_directory(workspace=None):
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    directory = base / "tixology" / "action-outbox"
    if not directory.is_absolute():
        raise ValueError("activity state directory must be absolute")
    if workspace is not None:
        root = Path(os.fsdecode(git(workspace, "rev-parse", "--show-toplevel").removesuffix(b"\n")))
        common = Path(os.fsdecode(git(workspace, "rev-parse", "--path-format=absolute", "--git-common-dir")
                                  .removesuffix(b"\n")))
        if any(directory.resolve().is_relative_to(location.resolve()) for location in (root, common)):
            raise ValueError("activity state must be outside Git")
    return directory


def receipt_matches(receipt, payload):
    if "events" not in payload:
        binding = receipt["binding"]
        return all(binding.get(key) == value for key, value in payload.items())
    returned, = receipt["receipts"]
    return (returned["event_id"] == payload["events"][0]["event_id"]
            and bool(HEX_ID.fullmatch(returned["cursor"])))


def send_action(binary, origin, project, env, deadline, route, payload):
    try:
        result = subprocess.run(
            [binary, "--origin", origin, "--project", project,
             "request", "POST", route, "--json", "-"],
            cwd=workspace_directory(), capture_output=True, text=True,
            input=json.dumps(payload), **recovery_options(deadline, env=env),
        )
    except (OSError, subprocess.TimeoutExpired):
        return "pending", "transport_unavailable"
    if result.returncode == 0:
        try:
            if receipt_matches(json.loads(result.stdout), payload):
                return "accepted", None
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
        return "pending", "invalid_receipt"
    status = re.search(r"^(?:[a-zA-Z0-9_-]+: )?HTTP ([0-9]{3})\b[^\n]*\n?", result.stderr, re.MULTILINE)
    if status:
        body = result.stderr[status.end():]
        try:
            code = json.loads(body).get("code")
        except (ValueError, AttributeError):
            code = None
        if not isinstance(code, str) or not SERVICE_CODE.fullmatch(code):
            code = "http_" + status[1]
        if code in ("action_signed_event_consumed", "action_reporter_mismatch") or status[1] in ("408", "425", "429"):
            return "pending", code
        if status[1] in ("400", "403", "404", "409", "410", "413", "422"):
            return "undelivered", code
    return "pending", "transport_or_session_unavailable"


def running_session(env):
    return bool(env.get("TIXOLOGY_SESSION_SOCKET") and env.get("TIXOLOGY_SESSION_CAPABILITY"))


def flush_bound(binary, env, *, deadline):
    """Best effort before a turn update voluntarily changes claim ownership."""
    if not running_session(env) or RUN not in env or WORKTREE not in env:
        return
    try:
        outbox = Outbox(state_directory(), env[WORKTREE])
        with outbox.database() as database:
            target = database.execute(
                "SELECT origin, signer, project FROM runs WHERE id = ?", (env[RUN],),
            ).fetchone()
        if target is not None:
            deliver_until(outbox, binary, target, env, deadline, run=env[RUN])
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
        print("Tixology activity delivery is pending.", file=sys.stderr)


def deliver_until(outbox, binary, target, env, deadline, *, run=None):
    origin, _, project = target

    def send(route, payload):
        if time.monotonic() >= deadline:
            return "pending", "delivery_budget_exhausted"
        return send_action(binary, origin, project, env, deadline, route, payload)

    outbox.flush(*target, send, run=run, deadline=deadline)


class HostRun:
    def __init__(self, outbox, binary, target, env, run):
        self.outbox = outbox
        self.binary = binary
        self.target = target
        self.env = env
        self.run = run
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.deliver, daemon=True)

    def deliver(self):
        try:
            while not self.stopped.is_set():
                deadline = time.monotonic() + FLUSH_SECONDS
                deliver_until(self.outbox, self.binary, self.target, self.env, deadline, run=self.run)
                if not self.stopped.is_set() and time.monotonic() < deadline:
                    deliver_until(self.outbox, self.binary, self.target, self.env, deadline)
                if not self.stopped.is_set():
                    for previous in self.outbox.path.parent.glob("*.sqlite3"):
                        if self.stopped.is_set() or time.monotonic() >= deadline:
                            break
                        if previous != self.outbox.path and HEX_ID.fullmatch(previous.stem):
                            historical = Outbox(previous.parent, previous.stem)
                            historical.prune(int(time.time()))
                            deliver_until(historical, self.binary, self.target, self.env, deadline)
                self.stopped.wait(2)
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
            print("Tixology activity delivery is pending.", file=sys.stderr)

    def finish(self, status):
        self.stopped.set()
        try:
            if status is not None:
                outcome = "success" if status == 0 else "interrupted" if status < 0 else "failure"
                self.outbox.end(self.run, outcome)
            deliver_until(self.outbox, self.binary, self.target, self.env,
                          time.monotonic() + FLUSH_SECONDS, run=self.run)
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
            print("Tixology activity delivery is pending.", file=sys.stderr)


def begin_host(binary, command, binding, env):
    """Prepare local evidence before spawn. The caller starts delivery after spawn."""
    parent = env.pop(RUN, None)
    old_worktree = env.pop(WORKTREE, None)
    host = {"codex": "codex", "claude": "claude_code"}.get(Path(command[0]).name)
    if host is None or not binding or not running_session(env):
        return None
    generation = binding.get("generation")
    origin = binding.get("origin")
    signer = binding.get("signer")
    if not (generation and origin and signer):
        return None  # A binding from an older CLI retains its turn behavior.
    project, task = binding["project"], binding["ticket"]
    try:
        if (not PUBLIC_ID.fullmatch(generation) or not PUBLIC_ID.fullmatch(signer)
                or not TASK_ID.fullmatch(task)):
            raise ValueError("invalid activity claim binding")
        selected = subprocess.check_output(
            [binary, "pubkey"], env=env, cwd=workspace_directory(), stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, text=True, timeout=1,
        ).strip()
        if selected != signer:
            raise ValueError("activity claim belongs to another signer")
        workspace = workspace_directory() or os.getcwd()
        directory = state_directory(workspace)
        outbox = Outbox(directory, enroll(workspace))
        if parent and old_worktree and HEX_ID.fullmatch(parent) and HEX_ID.fullmatch(old_worktree):
            previous = directory / (old_worktree + ".sqlite3")
            if previous.is_file():
                with Outbox(directory, old_worktree).database() as database:
                    verified = database.execute("""
                        SELECT 1 FROM runs WHERE id = ? AND origin = ? AND signer = ? AND project = ?
                    """, (parent, origin, signer, project)).fetchone()
                if not verified:
                    parent = None
            else:
                parent = None
        else:
            parent = None
        run = outbox.begin(origin, signer, project, task, generation, host, parent=parent)
        if run is None:
            print("Tixology activity reached its local storage limit.", file=sys.stderr)
            return None
        env.update({RUN: run, WORKTREE: outbox.worktree})
        return HostRun(outbox, binary, (origin, signer, project), env, run)
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
        print("Tixology activity could not record this host launch.", file=sys.stderr)
        return None
