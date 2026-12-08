"""Batch native worktree notifications for one immutable activity run."""

import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata

from git_activity_capture import RunPresence, metadata_path, probe_environment

CONTROL = "TIXOLOGY_ACTIVITY_FILE_CONTROL"
SETTING = "tixology.fileBatchSeconds"
DEFAULT_SECONDS = 10
MAX_PENDING = 512
MAX_PENDING_BYTES = 256 * 1024
MAX_PRESSURE_CHECKS = 4
MAX_CHANGES = 128
MAX_PAYLOAD = 32 * 1024
MAX_LINE = 64 * 1024
IO_TIMEOUT = 0.5
FENCE_TIMEOUT = 0.95
RESTART_SECONDS = 5
PRIVATE = frozenset("""
    .git .ssh .aws .gnupg .tixology target node_modules
    .netrc .npmrc .pypirc .envrc .venv venv id_rsa id_ed25519 id_ecdsa
    .codex .claude .agents .wrangler .secrets .kube .docker .dolt __pycache__
    credentials.json credentials.toml
""".split())


def interval(root, git, env):
    for scope in ("--local", "--global"):
        result = subprocess.run(
            [git, "-C", root, "config", scope, "--get", SETTING], env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=IO_TIMEOUT,
        )
        if result.returncode == 1:
            continue
        result.check_returncode()
        value = result.stdout.removesuffix(b"\n")
        if re.fullmatch(rb"[0-9]{1,3}", value) and 1 <= int(value) <= 300:
            return int(value)
        raise ValueError(f"{SETTING} must be an integer from 1 through 300 seconds")
    return DEFAULT_SECONDS


def eligible_name(path):
    if not isinstance(path, str) or not path or len(path) > 4096:
        return False
    try:
        encoded = path.encode()
    except UnicodeEncodeError:
        return False
    if len(encoded) > 4096 or any(c in "\\:" or unicodedata.category(c) == "Cc" for c in path):
        return False
    return all(part and part not in (".", "..") and part.lower() not in PRIVATE
               and not part.lower().startswith(".env")
               and not part.lower().endswith((".pem", ".key", ".p12", ".pfx"))
               for part in path.split("/"))


class PathPolicy:
    def __init__(self, root, git, env):
        self.root = root
        self.git = git
        self.env = env

    @staticmethod
    def endpoint_state(root_fd, path):
        # Anchor every directory open to the previous descriptor. A concurrent
        # replacement with a symlink cannot redirect an ancestor lookup.
        parent = os.dup(root_fd)
        try:
            *ancestors, leaf = path.split("/")
            for part in ancestors:
                directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                    dir_fd=parent)
                os.close(parent)
                parent = directory
                try:
                    os.stat(".git", dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    return None  # Another checkout has its own capture scope.
            try:
                metadata = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                return True if stat.S_ISREG(metadata.st_mode) else None
            except FileNotFoundError:
                return False  # The parent is anchored and the leaf may have been removed.
        except FileNotFoundError:
            raise  # An absent ancestor could belong to a moved watch.
        except OSError:
            return None
        finally:
            os.close(parent)

    def allowed(self, names):
        root = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        candidates = {}
        unresolved = 0
        try:
            for name in names:
                if not eligible_name(name):
                    continue
                try:
                    present = self.endpoint_state(root, name)
                    if present is not None:
                        candidates[name] = present
                except FileNotFoundError:
                    unresolved += 1
        finally:
            os.close(root)
        if not candidates:
            return candidates, unresolved
        result = subprocess.run(
            [self.git, "-C", self.root, "-c", "core.fsmonitor=false",
             "check-ignore", "-z", "--stdin"],
            input=b"".join(name.encode() + b"\0" for name in sorted(candidates)),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.env, timeout=IO_TIMEOUT,
        )
        if result.returncode not in (0, 1):
            result.check_returncode()
        ignored = {name.decode() for name in result.stdout.split(b"\0")}
        return {name: present for name, present in candidates.items() if name not in ignored}, unresolved


class Batches:
    def __init__(self, seconds, policy, clock=time.monotonic):
        self.seconds = seconds
        self.policy = policy
        self.clock = clock
        self.next_flush = clock() + seconds
        self.pending = {}
        self.sequence = 0
        self.pending_bytes = 0
        self.last = {}
        self.pressure_checks = 0
        self.gaps = {}
        self.partial_coverage = False

    def due(self):
        return self.clock() >= self.next_flush

    def gap(self, reason, count=1):
        self.gaps[reason] = min(2**32 - 1, self.gaps.get(reason, 0) + count)

    def observe(self, message):
        reason = message.get("gap")
        if reason in ("unavailable", "overflow", "excluded"):
            if reason == "unavailable" and message.get("persistent") is True:
                self.partial_coverage = True
                return
            count = message.get("count", 1)
            self.gap(reason, count if type(count) is int and 1 <= count < 2**32 else 1)
            return
        op = message.get("op")
        if op not in ("create", "modify", "delete", "rename", "renamed", "from", "to"):
            self.gap("unavailable")
            return
        path, destination = message.get("path"), message.get("destination")
        path = path if eligible_name(path) else None
        destination = destination if eligible_name(destination) else None
        tracker = message.get("tracker")
        tracker = tracker if type(tracker) is int and 0 <= tracker < 2**64 else None
        if not (path or destination or op in ("from", "to") and tracker is not None):
            return
        simple = op in ("create", "modify", "delete", "renamed")
        if simple and path in self.last:
            index = self.last[path]
            previous = self.pending[index]
            previous_op = previous[0]
            if previous_op == op or previous_op == "create" and op == "modify":
                return
            if "renamed" not in (previous_op, op):
                del self.pending[index]
                del self.last[path]
                self.pending_bytes -= len(json.dumps(previous))
                if previous_op == "create" and op == "delete":
                    return
        item = (op, path, destination, tracker)
        weight = len(json.dumps(item))
        if self.full(weight) and self.pressure_checks < MAX_PRESSURE_CHECKS:
            screened, _ = self.screen(self.pending.values())
            self.pressure_checks += 1
            if len(screened) == len(self.pending):
                self.pressure_checks = MAX_PRESSURE_CHECKS
            self.pending = dict(enumerate(screened))
            self.sequence = len(screened)
            self.pending_bytes = sum(len(json.dumps(entry)) for entry in screened)
            self.last.clear()
        if self.full(weight):
            self.gap("overflow")
            return
        self.pending[self.sequence] = item
        self.pending_bytes += weight
        if simple:
            self.last[path] = self.sequence
        else:
            self.last.pop(path, None)
            self.last.pop(destination, None)
        self.sequence += 1

    def full(self, weight):
        return len(self.pending) >= MAX_PENDING or self.pending_bytes + weight > MAX_PENDING_BYTES

    def screen(self, pending):
        names = {name for _, path, destination, _ in pending
                 for name in (path, destination) if name is not None}
        if not names:
            return pending, {}
        try:
            allowed, unresolved = self.policy.allowed(names)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.gap("unavailable", len(pending))
            return [], {}
        if unresolved:
            self.gap("unavailable", unresolved)
        screened = []
        for op, path, destination, tracker in pending:
            path = path if path in allowed else None
            destination = destination if destination in allowed else None
            if path or destination or op in ("from", "to") and tracker is not None:
                screened.append((op, path, destination, tracker))
        return screened, allowed

    def changes(self, pending):
        pending, allowed = self.screen(pending)
        finalized = []
        moves = {}
        changes = {}
        for op, path, destination, tracker in pending:
            if op in ("from", "to"):
                if tracker is None:
                    if path is not None:
                        self.gap("unavailable")
                    continue
                previous = moves.pop(tracker, None)
                if previous is None:
                    moves[tracker] = (op, path)
                    continue
                direction, other = previous
                if direction == op:
                    self.gap("unavailable", 2)
                    continue
                path, destination = (other, path) if op == "to" else (path, other)
                op = "rename"
            if op == "rename":
                self.rename(changes, finalized, path, destination)
            elif path is not None:
                previous = changes.get(path, {})
                if op == "renamed":
                    # FSEvents observes the pathname change without identifying
                    # an endpoint. Report a surviving path update with a gap.
                    self.gap("unavailable")
                    if not allowed[path]:
                        if previous.get("operation") == "create":
                            changes.pop(path)
                        continue
                    op = "modify"
                previous_op = previous.get("operation")
                if op == "modify" and previous_op in ("create", "rename"):
                    continue
                if op == "delete" and previous_op == "create":
                    changes.pop(path)
                    continue
                if previous_op == "rename":
                    finalized.append(previous)
                changes[path] = dict(operation=op, path=path)
        unresolved = sum(path is not None for _, path in moves.values())
        if unresolved:
            self.gap("unavailable", unresolved)
        return [*finalized, *changes.values()]

    @staticmethod
    def rename(changes, finalized, path, destination):
        if path is not None:
            previous = changes.pop(path, {})
            if previous.get("operation") == "rename":
                path = previous.get("path")
            elif previous.get("operation") == "create" and destination is not None:
                # A temporary path created and replaced within this window.
                # The destination was observed, but its previous state is unknown.
                path = None
        if path is None and destination is None:
            return
        change = dict(operation="rename")
        if path is not None:
            change["path"] = path
        if destination is not None:
            change["destination"] = destination
        key = destination or path
        prior = changes.get(key, {})
        if prior.get("operation") == "rename":
            finalized.append(prior)
        changes[key] = change

    def flush(self, now, *, ambiguous=False, since=None):
        pending, self.pending = self.pending.values(), {}
        self.sequence = 0
        self.pending_bytes = 0
        self.last.clear()
        self.pressure_checks = 0
        self.next_flush = self.clock() + self.seconds
        events = []
        if ambiguous and pending:
            self.gap("unattributed", len(pending))
            pending = []
        batch = []
        size = 0
        for change in self.changes(pending):
            weight = len(json.dumps(change)) + 2
            if batch and (size + weight > MAX_PAYLOAD or len(batch) == MAX_CHANGES):
                events.append(("file_batch", {"changes": batch}))
                batch, size = [], 0
            batch.append(change)
            size += weight
        if batch:
            events.append(("file_batch", {"changes": batch}))
        if self.partial_coverage:
            self.gaps.setdefault("unavailable", 1)
        for reason, count in self.gaps.items():
            events.append(("coverage_gap", {"count": count, "reason": reason,
                                            "from": min(now, since if since is not None else now),
                                            "to": now}))
        self.gaps.clear()
        return events


def request_flush(path, deadline):
    if not path:
        return True
    deadline = min(deadline, time.monotonic() + 1.6)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(remaining)
            connection.connect(path)
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            answer = connection.recv(1)
            return {b"1": True, b"0": False}.get(answer)
    except OSError:
        return None


class Capture:
    """Own the watcher, its timer and the local flush barrier for one host run."""

    def __init__(self, binary, workspace, env, outbox, run, *, real_git=None):
        git = real_git or shutil.which("git", path=env.get("PATH", os.defpath))
        if git is None:
            raise ValueError("Git executable is unavailable")
        git_env = probe_environment(env)
        self.root = metadata_path(git, workspace, git_env, "--show-toplevel")
        git_directory = metadata_path(git, workspace, git_env, "--absolute-git-dir")
        metadata = self.root.stat()
        self.identity = metadata.st_dev, metadata.st_ino
        self.command = [binary, "activity-watch-files", self.root, "--git-dir", git_directory]
        self.outbox, self.run = outbox, run
        self.batches = Batches(interval(self.root, git, git_env),
                               PathPolicy(self.root, git, git_env))
        self.since = int(time.time())
        self.lost_since = self.failed_since = None
        self.deferred = None
        self.final_enqueued = False
        self.retry_at = None
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.collect, daemon=True)
        self.process = self.presence = self.control = self.directory = None
        self.buffer = bytearray()
        try:
            self.presence = RunPresence(outbox.path.parent, "files-" + outbox.worktree,
                                        outbox.worktree, run)
            self.epoch = self.presence.snapshot()[1]
            if self.epoch[1] == 1:
                with outbox.database() as db:
                    previous = db.execute("""
                        SELECT prior.observed_at, runs.outcome,
                               json_extract(prior.body, '$.generation') =
                                   json_extract(current.body, '$.generation')
                        FROM runs JOIN queue AS prior
                            ON prior.run = runs.id AND prior.kind = 'registration'
                        JOIN queue AS current ON current.run = ? AND current.kind = 'registration'
                        WHERE runs.id != current.run ORDER BY runs.rowid DESC LIMIT 1
                    """, (run,)).fetchone()
                if previous is not None and previous[1] is None:
                    if previous[2]:
                        self.since = min(self.since, previous[0])
                    self.batches.gap("restarted")
            # The directory is private and short enough for macOS sockaddr_un.
            self.directory = tempfile.TemporaryDirectory(prefix="tix-files-", dir="/tmp")
            self.control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            address = str(Path(self.directory.name) / "flush")
            self.control.bind(address)
            os.chmod(address, 0o600)
            self.control.listen(4)
            self.spawn()
            env[CONTROL] = address
            print(f"Tixology file activity interval is {self.batches.seconds} seconds.", file=sys.stderr)
        except BaseException:
            self.cleanup()
            raise

    def spawn(self):
        metadata = self.root.stat()
        if (metadata.st_dev, metadata.st_ino) != self.identity:
            raise OSError("enrolled worktree is unavailable")
        self.process = subprocess.Popen(
            self.command, cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env={}, bufsize=0, start_new_session=True,
        )
        self.batches.partial_coverage = False
        if self.read_until("ready", timeout=1) is None:
            self.retire_watcher()
            raise OSError("native file watcher unavailable")

    def watcher_failed(self):
        if self.failed_since is None:
            self.failed_since = self.since
        self.batches.gap("unavailable")
        self.retire_watcher()
        self.retry_at = time.monotonic() + RESTART_SECONDS

    def restart_if_due(self):
        if self.retry_at is None or time.monotonic() < self.retry_at:
            return
        try:
            self.spawn()
        except OSError:
            self.retire_watcher()
            self.retry_at = time.monotonic() + RESTART_SECONDS
            return
        self.retry_at = None
        self.batches.gap("restarted")
        if self.failed_since is not None:
            self.since = min(self.since, self.failed_since)
        self.failed_since = None
        self.store()

    def cleanup(self):
        self.retire_watcher()
        try:
            if self.presence is not None:
                self.presence.close()
        finally:
            if self.control is not None:
                self.control.close()
            if self.directory is not None:
                self.directory.cleanup()

    def close(self):
        self.stopped.set()
        try:
            if self.thread.ident is not None:
                self.thread.join()
            else:
                self.final_enqueued = self.finish_collection()
        finally:
            self.cleanup()
        return self.final_enqueued

    def read_watcher(self):
        data = os.read(self.process.stdout.fileno(), 16384)
        if not data:
            raise EOFError
        self.buffer.extend(data)

    def process_frames(self, stop_at=None):
        while (end := self.buffer.find(b"\n")) >= 0:
            if end > MAX_LINE:
                raise ValueError("oversized watcher frame")
            message = json.loads(bytes(self.buffer[:end]))
            del self.buffer[:end + 1]
            if not isinstance(message, dict):
                raise ValueError("invalid watcher frame")
            if message.get("ready") is True or message.get("flushed") is True:
                if stop_at and message.get(stop_at) is True:
                    return message  # Leave frames after the fence for the next window.
            else:
                self.batches.observe(message)
        if len(self.buffer) > MAX_LINE:
            raise ValueError("oversized watcher frame")
        return None

    def read_until(self, marker, *, timeout):
        deadline = time.monotonic() + timeout
        try:
            while True:
                message = self.process_frames(marker)
                if message is not None:
                    return message
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                    return None
                self.read_watcher()
        except (EOFError, ValueError):
            return None

    def finish_window(self):
        ack = None
        if self.process is not None:
            try:
                self.process.stdin.write(b"flush\n")
                ack = self.read_until("flushed", timeout=FENCE_TIMEOUT)
            except OSError:
                pass
            if ack is None:
                self.watcher_failed()
        if not self.store():
            return None
        return ack is not None and ack.get("fenced", True) is True

    def retire_watcher(self):
        self.buffer.clear()
        if self.process is not None:
            self.process.stdin.close()
            self.process.stdout.close()
            try:
                self.process.wait(timeout=0.15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None

    def store(self):
        now = int(time.time())
        try:
            metadata = self.root.stat()
            if (metadata.st_dev, metadata.st_ino) != self.identity:
                raise ValueError("worktree identity changed")
            epoch = self.presence.snapshot()[1]
        except (OSError, ValueError):
            self.batches.gap("unavailable", max(1, len(self.batches.pending)))
            self.batches.pending.clear()
            epoch = self.epoch
        events = self.batches.flush(now, ambiguous=epoch != self.epoch or epoch[1] > 1,
                                    since=self.since)
        try:
            after = self.presence.snapshot()[1]
        except OSError:
            after = None
        if after != epoch:
            count = sum(len(payload["changes"]) for kind, payload in events if kind == "file_batch")
            if count:
                events = [(kind, payload) for kind, payload in events if kind != "file_batch"]
                events.append(("coverage_gap", {"count": count, "reason": "unattributed",
                                                "from": min(now, self.since), "to": now}))
        self.epoch = after or epoch
        self.since = now
        enqueued = True
        if self.deferred is not None:
            try:
                enqueued = self.outbox.record(self.run, *self.deferred)
            except (OSError, sqlite3.Error):
                if events and self.lost_since is None:
                    self.lost_since = now
                return False
            self.deferred = None
        if self.lost_since is not None:
            events.insert(0, ("coverage_gap", {"count": 1, "reason": "unavailable",
                                               "from": min(self.lost_since, now), "to": now}))
            self.lost_since = None
        try:
            return self.outbox.record(self.run, events, now) and enqueued
        except (OSError, sqlite3.Error):
            self.deferred = events, now
            return False

    def collect(self):
        while not self.stopped.is_set():
            inputs = [self.control]
            if self.process is not None:
                inputs.append(self.process.stdout)
            ready, _, _ = select.select(inputs, [], [], 0.1)
            if self.process is not None:
                try:
                    self.process_frames()
                    if self.process.stdout in ready:
                        self.read_watcher()
                        self.process_frames()
                except (EOFError, OSError, ValueError):
                    self.watcher_failed()
                    self.store()
            if self.control in ready:
                connection, _ = self.control.accept()
                with connection:
                    try:
                        connection.settimeout(IO_TIMEOUT)
                        result = self.finish_window()
                        if result is not None:
                            connection.sendall(b"1" if result else b"0")
                    except OSError:
                        pass
            if self.batches.due():
                self.store()
            if not self.stopped.is_set():
                self.restart_if_due()
        self.final_enqueued = self.finish_collection()

    def finish_collection(self):
        if self.process is None:
            self.batches.gap("unavailable")
            if self.failed_since is not None:
                self.since = min(self.since, self.failed_since)
        result = self.finish_window()
        # A failed SQLite write retains the exact batch for one last attempt.
        if self.deferred is not None:
            return self.store()
        # False is an unfenced watcher with a durably recorded coverage gap.
        return result is not None
