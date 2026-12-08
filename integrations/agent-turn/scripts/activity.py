"""Collect claim-bound host lifecycle evidence and deliver it through a live signer."""

import argparse
from contextlib import closing, contextmanager
import fcntl
from itertools import groupby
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

from file_activity import CONTROL, Capture as FileCapture, request_flush
from tix_command import recovery_options, workspace_directory

MARKER = "tixology-activity-worktree"
RUN = "TIXOLOGY_ACTIVITY_RUN"
WORKTREE = "TIXOLOGY_ACTIVITY_WORKTREE"
RETENTION = 7 * 86_400
MAX_DB_BYTES = 16 * 1024 * 1024
FLUSH_SECONDS = 2
EVENT_BATCH_BYTES = 48 * 1024
EVENT_BATCH_COUNT = 128
HEX_ID = re.compile(r"[0-9a-f]{32}")
PUBLIC_ID = re.compile(r"[0-9a-f]{64}")
SERVICE_CODE = re.compile(r"action_[a-z_]{1,50}")
TASK_ID = re.compile(r"[0-9A-Za-z_-]{1,128}")


def git(worktree, *args):
    # Git's process environment can redirect an operation to another checkout.
    # Enrollment follows the launcher's selected working directory.
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    return subprocess.check_output(
        [env.get("TIXOLOGY_ACTIVITY_REAL_GIT", "git"), "-C", worktree, *args],
        env=env, stderr=subprocess.DEVNULL, timeout=2,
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


def private_directory(directory, *, create=True):
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = directory.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077):
        raise ValueError("activity state directory must be private and user-owned")


def private_file(path, *, create=True):
    access = os.O_RDWR | os.O_CREAT if create else os.O_RDONLY
    descriptor = os.open(path, access | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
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
    def __init__(self, directory, worktree, *, existing=False):
        if not HEX_ID.fullmatch(worktree):
            raise ValueError("invalid worktree activity ID")
        directory = Path(directory)
        private_directory(directory, create=not existing)
        self.worktree = worktree
        self.path = directory / (worktree + ".sqlite3")
        private_file(self.path, create=not existing)
        if existing:
            return
        with self.database(timeout=FLUSH_SECONDS) as database:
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
                CREATE INDEX IF NOT EXISTS queue_expiry ON queue(observed_at);
                CREATE INDEX IF NOT EXISTS queue_pending ON queue(sequence) WHERE delivery = 'pending';
                CREATE INDEX IF NOT EXISTS queue_unaccepted ON queue(run) WHERE delivery != 'accepted';
                CREATE INDEX IF NOT EXISTS run_target ON runs(origin, signer, project);
                CREATE INDEX IF NOT EXISTS run_last_seen ON runs(last_seen);
                CREATE TABLE IF NOT EXISTS overflow (
                    origin TEXT NOT NULL, signer TEXT NOT NULL, project TEXT NOT NULL,
                    task TEXT NOT NULL, generation TEXT NOT NULL,
                    count INTEGER NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL,
                    PRIMARY KEY(origin, signer, project, task, generation)
                );
            """)

    @contextmanager
    def database(self, *, timeout=0.1):
        with closing(sqlite3.connect(self.path.absolute().as_uri() + "?mode=rw",
                                     uri=True, timeout=timeout)) as database:
            database.execute("PRAGMA foreign_keys = ON")
            database.execute("PRAGMA synchronous = FULL")
            page_size = database.execute("PRAGMA page_size").fetchone()[0]
            database.execute(f"PRAGMA max_page_count = {MAX_DB_BYTES // page_size}")
            with database:
                yield database

    def prune(self, now):
        with self.database() as database:
            self.expire(database, now)

    def expire(self, database, now):
        cutoff = now - RETENTION
        database.execute("DELETE FROM queue WHERE observed_at <= ?", (cutoff,))
        database.execute("DELETE FROM runs WHERE last_seen <= ?", (cutoff,))
        database.execute("DELETE FROM overflow WHERE until <= ?", (cutoff,))

    def make_room(self, database):
        page_size = database.execute("PRAGMA page_size").fetchone()[0]
        # Keep reserve pages for live runs' exits and the overflow aggregate.
        while True:
            pages = database.execute("PRAGMA page_count").fetchone()[0]
            free = database.execute("PRAGMA freelist_count").fetchone()[0]
            if (pages - free) * page_size < MAX_DB_BYTES * 7 // 8:
                return True
            evicted = database.execute("""
                DELETE FROM runs WHERE id IN (
                    SELECT runs.id FROM runs
                    WHERE outcome IS NOT NULL AND NOT EXISTS (
                        SELECT 1 FROM queue WHERE queue.run = runs.id AND delivery != 'accepted'
                    )
                    ORDER BY last_seen, runs.rowid LIMIT 64
                )
            """)
            if not evicted.rowcount:
                return False

    def begin(self, origin, signer, project, task, generation, host, *, parent=None, now=None):
        timestamp = time.time() if now is None else now
        now = int(timestamp)
        run = uuid7(timestamp)
        body = dict(project=project, task=task, generation=generation,
                    run_id=run, worktree_id=self.worktree, host=host)
        if parent:
            body["parent_run"] = parent
        with self.database(timeout=FLUSH_SECONDS) as database:
            database.execute("BEGIN IMMEDIATE")
            self.expire(database, now)
            if not self.make_room(database):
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
        self.event_batch(database, run, kind, [(kind, payload)], now)

    def event_batch(self, database, run, kind, observations, now):
        events = []
        # Leave room for the batch envelope and delimiters under the server cap.
        size = 1024
        for _, payload in observations:
            event = dict(event_id=secrets.token_hex(16), observed_at=now,
                         type=kind, version=1, payload=payload)
            weight = len(json.dumps(event)) + 2
            if events and (size + weight > EVENT_BATCH_BYTES or len(events) == EVENT_BATCH_COUNT):
                self.enqueue(database, run, kind, events, now)
                events = []
                size = 1024
            events.append(event)
            size += weight
        if events:
            self.enqueue(database, run, kind, events, now)

    def enqueue(self, database, run, kind, events, now):
        body = dict(run_id=run, events=events)
        database.execute("""
            INSERT INTO queue (run, kind, body, observed_at, delivery, reason)
            SELECT id, ?, ?, ?, CASE WHEN registration_error IS NULL THEN 'pending' ELSE 'undelivered' END,
                   registration_error
            FROM runs WHERE id = ?
        """, (kind, json.dumps(body), now, run))

    def record(self, run, events, now):
        """Return whether the observations were enqueued for this run."""
        if not events:
            return True
        with self.database() as database:
            database.execute("BEGIN IMMEDIATE")
            binding = database.execute("""
                SELECT origin, signer, project, task, json_extract(queue.body, '$.generation')
                FROM runs JOIN queue ON queue.run = runs.id
                WHERE runs.id = ? AND runs.outcome IS NULL AND queue.kind = 'registration'
            """, (run,)).fetchone()
            if not binding:
                return False
            if not self.make_room(database):
                self.gap(database, *binding, now, len(events))
                return False
            for kind, observations in groupby(events, key=lambda event: event[0]):
                self.event_batch(database, run, kind, observations, now)
            database.execute("UPDATE runs SET last_seen = max(last_seen, ?) WHERE id = ?", (now, run))
        return True

    def end(self, run, outcome, *, now=None):
        now = int(time.time() if now is None else now)
        with self.database(timeout=FLUSH_SECONDS) as database:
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

    def unaccepted_for_claim(self, run):
        with self.database() as database:
            return database.execute("""
                SELECT 1 FROM runs current
                JOIN queue start ON start.run = current.id AND start.kind = 'registration'
                JOIN runs prior ON prior.origin = current.origin AND prior.signer = current.signer
                    AND prior.project = current.project AND prior.task = current.task
                JOIN queue registration ON registration.run = prior.id AND registration.kind = 'registration'
                JOIN queue pending ON pending.run = prior.id AND pending.delivery != 'accepted'
                WHERE current.id = ?
                AND json_extract(start.body, '$.generation') = json_extract(registration.body, '$.generation')
                LIMIT 1
            """, (run,)).fetchone() is not None

    def flush(self, origin, signer, project, send, *, run=None, deadline=None):
        if run is None:
            # Scan only pending rows in insertion order. Joining from the run
            # index first would sort the growing backlog again for each receipt.
            sources = "queue INDEXED BY queue_pending CROSS JOIN runs"
            run_filter = ""
            bindings = (origin, signer, project)
        else:
            sources = "queue JOIN runs"
            run_filter = "AND queue.run = ?"
            bindings = (origin, signer, project, run)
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
                while row := database.execute(f"""
                    SELECT sequence, kind, body, runs.task, runs.id
                    FROM {sources}
                    WHERE runs.id = queue.run AND delivery = 'pending'
                        AND origin = ? AND signer = ? AND project = ? {run_filter}
                    ORDER BY sequence LIMIT 1
                """, bindings).fetchone():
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
    returned, submitted = receipt["receipts"], payload["events"]
    return len(returned) == len(submitted) and all(
        reply["event_id"] == event["event_id"] and HEX_ID.fullmatch(reply["cursor"])
        for reply, event in zip(returned, submitted)
    )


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
        if code == "action_signed_event_consumed" or status[1] in ("408", "425", "429"):
            return "pending", code
        if status[1] in ("400", "403", "404", "409", "410", "413", "422"):
            return "undelivered", code
    return "pending", "transport_or_session_unavailable"


def running_session(env):
    return bool(env.get("TIXOLOGY_SESSION_SOCKET") and env.get("TIXOLOGY_SESSION_CAPABILITY"))


def current_signer(binary, env, timeout):
    return subprocess.check_output(
        [binary, "pubkey"], env=env, cwd=workspace_directory(), stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, text=True, timeout=timeout,
    ).strip()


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
        remaining = deadline - time.monotonic()
        if target is not None and remaining > 0 and current_signer(binary, env, min(0.5, remaining)) == target[1]:
            remaining = max(0, deadline - time.monotonic())
            fence_deadline = deadline - min(0.5, remaining / 3)
            if request_flush(env.get(CONTROL), fence_deadline) is None:
                from git_activity_capture import gap
                now = int(time.time())
                outbox.record(env[RUN], [gap("unavailable", now, 1)], now)
            deliver_until(outbox, binary, target, env, deadline, run=env[RUN])
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
        print("Tixology activity delivery is pending.", file=sys.stderr)


def deliver_until(outbox, binary, target, env, deadline, *, run=None, stopped=None):
    origin, _, project = target

    def send(route, payload):
        if time.monotonic() >= deadline or (stopped is not None and stopped.is_set()):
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
        self.capture = None
        self.files = None
        self.capture_gaps_enqueued = True
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.deliver, daemon=True)

    def start(self):
        if self.capture is not None:
            self.capture.thread.start()
        if self.files is not None:
            self.files.thread.start()
        self.thread.start()

    def deliver(self):
        next_history_scan = 0
        while not self.stopped.is_set():
            try:
                deadline = time.monotonic() + FLUSH_SECONDS
                deliver_until(self.outbox, self.binary, self.target, self.env, deadline,
                              run=self.run, stopped=self.stopped)
                if not self.stopped.is_set() and time.monotonic() < deadline:
                    deliver_until(self.outbox, self.binary, self.target, self.env, deadline,
                                  stopped=self.stopped)
                if not self.stopped.is_set() and next_history_scan <= time.monotonic() < deadline:
                    next_history_scan = time.monotonic() + 30
                    self.deliver_history(deadline)
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
                print("Tixology activity delivery is pending.", file=sys.stderr)
            self.stopped.wait(2)

    def deliver_history(self, deadline):
        for previous in self.outbox.path.parent.glob("*.sqlite3"):
            if self.stopped.is_set() or time.monotonic() >= deadline:
                break
            if previous == self.outbox.path or not HEX_ID.fullmatch(previous.stem):
                continue
            try:
                historical = Outbox(previous.parent, previous.stem)
                historical.prune(int(time.time()))
                deliver_until(historical, self.binary, self.target, self.env, deadline,
                              stopped=self.stopped)
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
                continue

    def finish(self, status):
        collected = self.capture_gaps_enqueued
        self.stopped.set()
        if self.files is not None:
            try:
                collected = self.files.close() and collected
            except (OSError, sqlite3.Error):
                collected = False
                print("Tixology file activity could not finish collection.", file=sys.stderr)
        if self.capture is not None:
            try:
                collected = self.capture.close(final=True) and collected
            except (OSError, sqlite3.Error):
                collected = False
                print("Tixology Git activity could not finish collection.", file=sys.stderr)
        if status is not None:
            try:
                outcome = "success" if status == 0 else "interrupted" if status < 0 else "failure"
                self.outbox.end(self.run, outcome)
            except (OSError, sqlite3.Error):
                collected = False
                print("Tixology activity could not record the observed exit.", file=sys.stderr)
        if self.thread.is_alive():
            self.thread.join(FLUSH_SECONDS)
        try:
            deliver_until(self.outbox, self.binary, self.target, self.env,
                          time.monotonic() + FLUSH_SECONDS, run=self.run)
            rows = self.outbox.deliveries(self.run)
            prior_unaccepted = self.outbox.unaccepted_for_claim(self.run)
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
            print("Tixology activity delivery is pending.", file=sys.stderr)
            return False
        return (collected and not self.thread.is_alive() and not prior_unaccepted and bool(rows)
                and all(delivery == "accepted" for _, delivery, _ in rows))


def begin_host(binary, command, binding, env):
    """Prepare local evidence before spawn. The caller starts delivery after spawn."""
    parent = env.pop(RUN, None)
    old_worktree = env.pop(WORKTREE, None)
    env.pop(CONTROL, None)
    from git_activity_capture import Capture, gap, restore
    restore(env)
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
        if current_signer(binary, env, 1) != signer:
            raise ValueError("activity claim belongs to another signer")
        workspace = workspace_directory() or os.getcwd()
        try:
            directory = state_directory(workspace)
        except subprocess.CalledProcessError:
            return None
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
        host_run = HostRun(outbox, binary, (origin, signer, project), env.copy(), run)
        try:
            host_run.capture = Capture(workspace, env, outbox, run)
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
            now = int(time.time())
            try:
                host_run.capture_gaps_enqueued = outbox.record(run, [gap("unavailable", now, 1)], now)
            except (OSError, sqlite3.Error):
                host_run.capture_gaps_enqueued = False
                print("Tixology Git activity is unavailable.", file=sys.stderr)
        try:
            real_git = host_run.capture.real if host_run.capture is not None else None
            host_run.files = FileCapture(binary, workspace, env, outbox, run, real_git=real_git)
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
            now = int(time.time())
            message = str(error) if isinstance(error, ValueError) and str(error).startswith(
                "tixology.fileBatchSeconds "
            ) else "native watcher unavailable"
            print(f"Tixology file activity: {message}.", file=sys.stderr)
            try:
                enqueued = outbox.record(run, [gap("unavailable", now, 1)], now)
                host_run.capture_gaps_enqueued = enqueued and host_run.capture_gaps_enqueued
            except (OSError, sqlite3.Error):
                host_run.capture_gaps_enqueued = False
                print("Tixology file activity could not record the coverage gap.", file=sys.stderr)
        return host_run
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
        print("Tixology activity could not record this host launch.", file=sys.stderr)
        return None


def local_status(worktree):
    if not HEX_ID.fullmatch(worktree):
        raise ValueError("invalid worktree activity ID")
    directory = state_directory()
    private_directory(directory, create=False)
    path = directory / (worktree + ".sqlite3")
    private_file(path, create=False)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as database:
        database.row_factory = sqlite3.Row
        database.execute("BEGIN")
        runs = {}
        for row in database.execute("""
            SELECT id AS run_id, project, task, last_seen, coalesce(outcome, 'unknown') AS outcome
            FROM runs ORDER BY last_seen, runs.rowid
        """):
            runs[row["run_id"]] = {**dict(row), "deliveries": []}
        for row in database.execute("SELECT run, kind, delivery, reason FROM queue ORDER BY sequence"):
            runs[row["run"]]["deliveries"].append({key: row[key] for key in ("kind", "delivery", "reason")})
        coverage = database.execute("""
            SELECT project, task, generation, count, since AS "from", until AS "to"
            FROM overflow ORDER BY since
        """)
        return {"worktree_id": worktree, "runs": list(runs.values()),
                "coverage_gaps": [dict(row) for row in coverage]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Read a private local host-activity outbox.")
    parser.add_argument("worktree", nargs="?")
    options = parser.parse_args()
    try:
        worktree = options.worktree
        if worktree is None:
            directory = git_dir(workspace_directory() or os.getcwd())
            worktree = marker_value(directory, directory.stat())
            if worktree is None:
                raise ValueError("the current worktree has no activity enrollment")
        print(json.dumps(local_status(worktree)))
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"tix activity: {error}\n")
