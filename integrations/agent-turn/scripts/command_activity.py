"""Collect redacted completion records from the Codex exec JSONL stream."""

import io
import json
import os
from pathlib import Path
import select
import shlex
import sqlite3
import threading
import time

DEBUG = "TIXOLOGY_DEBUG_COMMAND_HISTORY"
MAX_LINE = 1024 * 1024
MAX_ITEMS = 4096
SHUTDOWN_SECONDS = 2
POLL_SECONDS = 0.05
PROGRAMS = frozenset({
    "bash", "cargo", "cat", "curl", "git", "make", "node", "npm", "python",
    "python3", "rg", "sh", "tix", "uv", "zsh",
})
TIX_OPERATIONS = set("actions approvals claim comments complete credentials graph history list phase "
                 "read ready release review session show status workflow why".split())
SHELLS = frozenset({"bash", "sh", "zsh"})


def enabled(command, env):
    if (env.get(DEBUG) != "1" or Path(command[0]).name != "codex"
            or len(command) < 2 or command[1] not in ("exec", "e")):
        return False
    args = iter(command[2:])
    for arg in args:
        if arg in ("-c", "--config", "-m", "--model", "-s", "--sandbox", "-C", "--cd",
                   "--color", "--enable", "--disable", "-o", "--output-last-message",
                   "-i", "--image", "--output-schema", "--add-dir", "-p", "--profile"):
            next(args, None)
        elif arg == "--json":
            return True
        elif arg == "--" or not arg.startswith("-") or arg == "-":
            break
    return False


def redact(command):
    # Only emit literal labels from the allowlist. Shell syntax, paths, arguments,
    # variable assignments and unknown executable names can all contain secrets.
    if len(command) > 8192:
        return "[redacted]"
    try:
        words = shlex.split(command)
        if len(words) == 3 and Path(words[0]).name in SHELLS and words[1] in ("-c", "-lc"):
            command = words[2]
            words = shlex.split(command)
    except ValueError:
        return "[redacted]"
    # Compound commands report the shell's status, which may belong to another program.
    if (len(words) >= 2 and words[0] == "tix" and words[1] in TIX_OPERATIONS
            and not any(c in command.strip() for c in ";&|<>\n\x60$()")):
        return f"tix {words[1]} [redacted]"
    return f"{words[0]} [redacted]" if words and words[0] in PROGRAMS else "[redacted]"


def descriptor(stream):
    try:
        return stream.fileno()
    except io.UnsupportedOperation:
        return None


class PipeReader(io.RawIOBase):
    def __init__(self, fd, stopped):
        self.fd = fd
        self.stopped = stopped
        self.drain_deadline = None

    def readable(self):
        return True

    def readinto(self, buffer):
        while True:
            if self.stopped.is_set():
                # A descendant can keep the pipe open after the host exits.
                now = time.monotonic()
                if self.drain_deadline is None:
                    self.drain_deadline = now + SHUTDOWN_SECONDS
                if now >= self.drain_deadline:
                    raise TimeoutError("Codex stdout did not reach EOF")
            if select.select([self.fd], [], [], POLL_SECONDS)[0]:
                break
            if self.stopped.is_set():
                raise TimeoutError("Codex stdout did not reach EOF")
        data = os.read(self.fd, len(buffer))
        buffer[:len(data)] = data
        return len(data)


class Capture:
    def __init__(self, outbox, run, source, output, *, clock=lambda: time.time_ns() // 1_000_000):
        self.outbox = outbox
        self.run = run
        self.source = source
        self.output = output
        self.clock = clock
        self.seen = set()
        self.missing = 0
        self.first_missed = None
        self.last_missed = None
        self.complete = None
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.observe, daemon=True)

    def record(self, kind, payload, now, *, retry_until=0):
        while True:
            try:
                return self.outbox.record(self.run, [(kind, payload)], now)
            except sqlite3.Error as error:
                # SQLite rolls back a transaction that fails with writer contention.
                code = getattr(error, "sqlite_errorcode", None)
                busy = ((code & 0xff) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                        if code is not None else str(error) in
                        ("database is locked", "database table is locked"))
                if not busy or time.monotonic() >= retry_until:
                    return False
                time.sleep(POLL_SECONDS)
            except OSError:
                return False

    def command(self, raw, collecting):
        try:
            event = json.loads(raw)
        except (ValueError, RecursionError):
            return False
        if not isinstance(event, dict) or event.get("type") != "item.completed":
            return True
        item = event.get("item")
        if not isinstance(item, dict) or item.get("type") != "command_execution":
            return True
        if item.get("status") == "declined":
            return True
        identifier = item.get("id")
        if (item.get("status") not in ("completed", "failed")
                or not isinstance(identifier, str) or not 0 < len(identifier) <= 64):
            return False
        if identifier in self.seen:
            return True
        if len(self.seen) >= MAX_ITEMS:
            return False
        code = item.get("exit_code")
        signal = item.get("signal")
        if type(code) is int and 0 <= code <= 2**31 - 1 and signal is None:
            outcome = {"exit_code": code}
        elif type(signal) is int and 0 < signal <= 2**32 - 1 and code is None:
            outcome = {"signal": signal}
        else:
            return False
        command = item.get("command")
        if not isinstance(command, str) or not command.strip():
            return False
        self.seen.add(identifier)
        completed = self.clock()
        if collecting and not self.stopped.is_set():
            payload = {"command": redact(command), "completed_at_ms": completed, **outcome}
            if self.record("command_execution", payload, completed // 1000):
                return True
        self.miss(completed // 1000)
        return True

    def miss(self, now):
        if self.first_missed is None:
            self.first_missed = self.last_missed = now
        else:
            self.first_missed = min(self.first_missed, now)
            self.last_missed = max(self.last_missed, now)
        self.missing = min(self.missing + 1, 2**32 - 1)

    def relay(self, chunk, fd):
        if fd is None:
            self.output.write(chunk)
            self.output.flush()
            return True
        pending = memoryview(chunk)
        while pending and not self.stopped.is_set():
            if select.select([], [fd], [], POLL_SECONDS)[1]:
                try:
                    # Write at most PIPE_BUF after polling a blocking pipe.
                    written = os.write(fd, pending[:select.PIPE_BUF])
                except BlockingIOError:
                    continue
                pending = pending[written:]
        return not pending

    def observe(self):
        skipping = False
        relaying = True
        try:
            with self.source:
                fd = descriptor(self.source)
                source = (io.BufferedReader(PipeReader(fd, self.stopped))
                          if fd is not None else self.source)
                output_fd = descriptor(self.output)
                while chunk := source.readline(MAX_LINE + 1):
                    ends_line = chunk.endswith(b"\n")
                    if not skipping and (len(chunk) > MAX_LINE or not self.command(chunk, relaying)):
                        self.miss(self.clock() // 1000)
                    skipping = not ends_line
                    if relaying and not self.stopped.is_set():
                        try:
                            relaying = self.relay(chunk, output_fd)
                        except OSError:
                            # The rest of the input still supplies an exact count.
                            relaying = False
        except OSError:
            # The unread tail is unknown. Count one unavailable interval.
            self.miss(self.clock() // 1000)

    def close(self):
        if self.complete is not None:
            return self.complete
        self.thread.join(SHUTDOWN_SECONDS)
        if self.thread.is_alive():
            self.stopped.set()
            # Settle any in-flight write and count the remaining input before run_end.
            self.thread.join()
        self.complete = not self.missing or self.record("coverage_gap", {
            "reason": "unavailable", "count": self.missing,
            "from": self.first_missed, "to": self.last_missed,
        }, self.last_missed, retry_until=time.monotonic() + SHUTDOWN_SECONDS)
        return self.complete
