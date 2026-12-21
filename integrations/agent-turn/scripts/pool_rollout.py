"""Coordinate an update with the private claim boundary of a local pool slot."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import stat
import sys
import tempfile
import time
import uuid

RESTART = 75
GENERATION = "TIXOLOGY_POOL_GENERATION"
INTERVAL = .25
POLL = 15
MODES = ("drain", "immediate")


def managed(loop):
    return loop.name == "loop" and loop.parent.parent.name in ("build-pool", "native-pool")


def private(loop):
    info = loop.lstat()
    if (not loop.is_absolute() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("pool loop must be an absolute, private, owner-controlled directory")


@contextmanager
def lock(loop, name="admission"):
    private(loop)
    path = loop / (".pool-" + name + ".lock")
    with os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("unsafe pool lock")
        deadline = time.monotonic() + (30 if name == "admission" else 0)
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError("pool slot is busy")
                time.sleep(.02)
        yield


def write(loop, name, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=loop, delete=False) as tmp:
        try:
            json.dump(value, tmp)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, loop / name)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def read(loop, name):
    try:
        with os.fdopen(os.open(loop / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > 2048):
                raise ValueError("unsafe pool record")
            value = json.load(f)
            if value is None:
                raise ValueError("invalid pool record")
            return value
    except FileNotFoundError:
        return None


def taint(loop):
    value = read(loop, ".pool-taint")
    if value is not None and value not in MODES:
        raise ValueError("invalid pool taint")
    return value


def request(loop, mode):
    if mode not in MODES:
        raise ValueError("unknown restart policy")
    with lock(loop):
        if taint(loop) != "immediate":
            write(loop, ".pool-taint", mode)


class Fingerprint:
    """Hash only on file identity changes. Equal replacement bytes do not drain."""
    def __init__(self, binary):
        self.binary = Path(binary)
        self.cache = {}

    def current(self):
        scripts = Path(__file__).parent
        digests = []
        state = Path(os.getenv("CODEX_HOME") or Path.home() / ".codex") / "tixology-releases"
        files = [self.binary, scripts.parent / "plugin.json", *sorted(scripts.glob("*.py"))]
        # Watch staging, never the registry's per-process reference writes.
        for name in ("pending.json", "local.json"):
            marker = state / name
            try:
                info = marker.lstat()
            except FileNotFoundError:
                continue
            digests.append(f"{name}:{info.st_ino}:{info.st_ctime_ns}".encode())
        for path in files:
            info = path.stat()
            key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if self.cache.get(path, (None,))[0] != key:
                with path.open("rb") as f:
                    self.cache[path] = (key, hashlib.file_digest(f, "sha256").digest())
            digests.append(self.cache[path][1])
        return hashlib.sha256(b"".join(digests)).hexdigest()


class Gate:
    def __init__(self, loop, binary):
        self.loop = loop
        self.allow_recovery = os.getenv("TIXOLOGY_POOL_INITIAL") == "1"
        self.generation, self.initial = os.environ[GENERATION].split(":")
        self.fingerprint = Fingerprint(binary)

    def draining(self, completed):
        if taint(self.loop) or self.fingerprint.current() != self.initial:
            write(self.loop, ".pool-drained", [self.generation, completed])
            return True
        return False

    def ready(self, completed):
        warned = False
        while True:
            with lock(self.loop):
                if self.draining(completed):
                    return False
                if not ((self.loop / ".pool-claiming").exists()
                        or any(self.loop.glob("claim-*/binding.json"))):
                    return True
            if not warned:
                print(f"Reconcile interrupted claim in {self.loop} before new work", file=sys.stderr)
                warned = True
            time.sleep(INTERVAL)

    def claim(self, acquire, completed):
        # Reserve admission before the POST. An operator can always taint a
        # stalled request. An interrupted POST is never silently retried.
        next_poll = 0
        while True:
            if time.monotonic() >= next_poll and self.ready(completed):
                with lock(self.loop):
                    if self.draining(completed):
                        return None
                    write(self.loop, ".pool-claiming", [self.generation, completed + 1])
                result = acquire()
                with lock(self.loop):
                    if result is not None:
                        write(self.loop, ".pool-admitted", [self.generation, completed + 1])
                    (self.loop / ".pool-claiming").unlink()
                if result is not None:
                    return result
                next_poll = time.monotonic() + POLL
            with lock(self.loop):
                if self.draining(completed):
                    return None
            time.sleep(INTERVAL)


def terminate(child):
    # The leader is our unreaped child. Never signal a PID from a state file.
    if os.getpgid(child.pid) != child.pid:
        raise ValueError("worker has no dedicated process group")
    def live():
        states = subprocess.check_output(
            ["/bin/ps", "-A", "-o", "pgid=,stat="], text=True, timeout=5)
        return any(group == str(child.pid) and not state.startswith("Z")
                   for group, state in (line.split() for line in states.splitlines()))

    for sig, grace in ((signal.SIGTERM, 1), (signal.SIGKILL, 3)):
        try:
            os.killpg(child.pid, sig)
        except (PermissionError, ProcessLookupError):
            # Darwin can return EPERM if only the unreaped leader remains.
            if live():
                raise
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if not live():
                child.wait(timeout=3)
                return
            time.sleep(.05)
    raise ValueError("worker descendants did not stop")


def watch(child, loop):
    # Keep the launcher's normal cancellation and signal forwarding.
    while child.poll() is None:
        try:
            mode = taint(loop)
        except (ValueError, OSError):
            terminate(child)
            raise
        if mode == "immediate":
            terminate(child)
            return RESTART
        time.sleep(INTERVAL)
    return child.returncode


def count(record, generation):
    if (not isinstance(record, list) or len(record) != 2 or record[0] != generation
            or type(record[1]) is not int or record[1] < 0):
        raise ValueError("invalid pool generation receipt")
    return record[1]


def supervise(loop, binary, launch, limit=None):
    if sys.version_info < (3, 11):
        raise ValueError("managed pools require Python 3.11 or newer")
    with lock(loop, "supervisor"):
        first = True
        fingerprint = Fingerprint(binary)
        while True:
            generation = uuid.uuid4().hex
            with lock(loop):
                initial = fingerprint.current()
                # All requests up to this point precede the fresh generation.
                taint(loop)
                (loop / ".pool-admitted").unlink(missing_ok=True)
                (loop / ".pool-taint").unlink(missing_ok=True)
                (loop / ".pool-drained").unlink(missing_ok=True)
            env = dict(os.environ, **{GENERATION: generation + ":" + initial})
            if limit is not None:
                env["TIXOLOGY_POOL_REMAINING"] = str(limit)
            env["TIXOLOGY_POOL_INITIAL"] = "1" if first else "0"
            first = False
            result = launch(env)
            if result != RESTART:
                return result
            with lock(loop):
                receipt = read(loop, ".pool-drained")
                if receipt is not None:
                    used = count(receipt, generation)
                elif taint(loop) == "immediate":
                    admitted = read(loop, ".pool-admitted")
                    used = count(admitted, generation) if admitted is not None else 0
                    pending = read(loop, ".pool-claiming")
                    if pending and pending[0] == generation:
                        used = max(used, count(pending, generation))
                else:
                    raise ValueError("restart without a matching drain receipt")
                if limit is not None:
                    limit -= used
                    if limit <= 0:
                        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("path", type=Path, help="absolute loop directory or pool root")
    args = parser.parse_args()
    root = args.path
    if not root.is_absolute() or root.is_symlink():
        parser.error("provide an absolute pool root or slot loop directory")
    paths = [root] if root.name == "loop" else sorted(
        slot / "loop" for slot in root.iterdir()
        if not slot.is_symlink() and (slot / "loop").is_dir())
    if not paths:
        parser.error("no pool slots found")
    for loop in paths:
        request(loop, args.mode)
        print(f"{loop}: {args.mode} requested")


if __name__ == "__main__":
    main()
