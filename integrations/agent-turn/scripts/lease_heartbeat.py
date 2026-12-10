"""Renew one signed lease for the lifetime of its attached agent process."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import time

from process_identity import process_start
from tix_command import probe_options, workspace_directory
from turn_binding import read_binding


LEASE_SECONDS = 900
RENEW_INTERVAL = 60
PROBE_TIMEOUT = 5
RETRY_INTERVAL = 5
DEADLINE_MARGIN = 30
POLL_INTERVAL = 0.1
ATTACHED_FD = "TIXOLOGY_ATTACHED_FD"
PROCESS_UNREAD = object()


def exec_ready(env):
    """Signal successful attachment, then close the descriptor on host exec."""
    raw = env.pop(ATTACHED_FD, None)
    if raw is not None:
        fd = int(raw)
        os.set_inheritable(fd, False)
        os.write(fd, b"1")


def exit_receipt(path):
    return path.with_suffix(path.suffix + ".exit.json")


@contextmanager
def lock_host(path):
    lock_path = path.with_suffix(path.suffix + ".host.lock")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("host lock must be a private, user-owned regular file")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("this binding already has a bound host launcher") from error
        yield lock_path
    finally:
        os.close(descriptor)


def require_idle_host(path, *, recovery_binding=None):
    try:
        descriptor = os.open(exit_receipt(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if recovery_binding is not None:
            raise ValueError("attended recovery requires the retained original host receipt")
        return
    with os.fdopen(descriptor, encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("host receipt must be a private, user-owned regular file")
        receipt = json.load(stream)
    if not isinstance(receipt, dict):
        raise ValueError("invalid bound host receipt")
    if recovery_binding is not None and (
            receipt.get("binding") != recovery_binding
            or receipt.get("state") not in {"running", "review_required"}
            or type(receipt.get("pid")) is not int or receipt["pid"] <= 0):
        raise ValueError("the retained original host receipt differs from the recovery binding")
    if receipt.get("state") == "running":
        identity = process_start(receipt.get("pid"))
        expected = receipt.get("process_start")
        if identity is None or (identity and (not expected or identity == expected)):
            raise ValueError("this binding already has a bound host launcher or live host")


class LeaseHeartbeat:
    def __init__(self, binary, env, binding):
        self.binary = binary
        self.env = env.copy()
        self.env.pop("TIXOLOGY_LEASE_TOKEN", None)
        self.path = Path(env["TIXOLOGY_TURN_BINDING"])
        self.binding = binding
        self.renewal = "not_attempted"
        self.last_renewed_at = None
        self.host_identity = PROCESS_UNREAD

    def unchanged(self):
        try:
            return read_binding(self.path, activity=True) == self.binding
        except (OSError, ValueError, AttributeError):
            return False

    def record(self, state, pid, status=None):
        if self.host_identity is PROCESS_UNREAD:
            self.host_identity = process_start(pid) or None
        if state == "review_required" and not self.unchanged():
            self.renewal = "binding_changed"
        payload = {"state": state, "pid": pid, "supervisor_pid": os.getpid(),
                   "binding": self.binding, "renewal": self.renewal,
                   "last_renewed_at": self.last_renewed_at, "process_start": self.host_identity}
        if status is not None:
            payload["exit_status"] = status if status >= 0 else 128 - status
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False) as stream:
                temporary = Path(stream.name)
                try:
                    json.dump(payload, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                    os.replace(temporary, exit_receipt(self.path))
                finally:
                    temporary.unlink(missing_ok=True)
        except OSError:
            print("Could not save the tix host receipt. Check signed tix status.", file=sys.stderr)
            return False
        return True

    def renew(self, child, snapshot):
        env = {**self.env, "TIXOLOGY_TURN_BINDING": str(snapshot)}
        options = probe_options(timeout=PROBE_TIMEOUT, env=env)
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        try:
            descriptor = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "a") as lock:
                # Share the Stop hook's delivery lock so its completion cannot
                # retire local credentials midway through a heartbeat.
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return "deferred"
                if child.poll() is not None:
                    return "exited"
                if not self.unchanged():
                    return "binding_changed"
                result = subprocess.run(
                    [self.binary, "heartbeat", self.binding["ticket"], "--lease-seconds", str(LEASE_SECONDS)],
                    cwd=workspace_directory(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True, **options,
                )
        except subprocess.TimeoutExpired:
            return "uncertain"
        except OSError:
            return "unconfirmed"
        if result.returncode == 0:
            return "confirmed"
        return "uncertain" if result.returncode == 3 else "unconfirmed"

    def wait(self, child, read_fd):
        # Reusing the mutable host binding would create a check/use race in
        # the CLI. Send only the original reference, even if the file changes.
        with tempfile.TemporaryDirectory(prefix="heartbeat-", dir=self.path.parent) as directory:
            snapshot = Path(directory) / "binding.json"
            snapshot.write_text(json.dumps(self.binding), encoding="utf-8")
            attached = False
            while child.poll() is None:
                if not self.unchanged():
                    self.renewal = "binding_changed"
                    return child.wait()
                if select.select([read_fd], [], [], POLL_INTERVAL)[0]:
                    message = os.read(read_fd, 1)
                    if not message:
                        break
                    attached = message == b"1"
            if not attached:
                return child.wait()
            # Let promptly exiting hosts finish before making a service write.
            next_probe = time.monotonic() + 1
            retry_until = next_probe + 3 * RETRY_INTERVAL
            while child.poll() is None:
                if not self.unchanged():
                    self.renewal = "binding_changed"
                    break
                delay = next_probe - time.monotonic()
                if delay <= 0:
                    result = self.renew(child, snapshot)
                    if result == "exited":
                        break
                    self.renewal = result
                    if result == "confirmed":
                        self.last_renewed_at = int(time.time())
                        self.record("running", child.pid)
                        retry_until = next_probe + LEASE_SECONDS - DEADLINE_MARGIN
                        delay = RENEW_INTERVAL
                    elif result in {"deferred", "uncertain"} and time.monotonic() + RETRY_INTERVAL < retry_until:
                        delay = RETRY_INTERVAL
                    else:
                        break
                    next_probe = time.monotonic() + delay
                try:
                    return child.wait(timeout=max(POLL_INTERVAL, min(delay, 1)))
                except subprocess.TimeoutExpired:
                    continue
            if self.renewal in {"binding_changed", "deferred", "unconfirmed", "uncertain"}:
                print("Tix lease renewal stopped. Check the signed tix status before handoff.", file=sys.stderr)
            return child.wait()
