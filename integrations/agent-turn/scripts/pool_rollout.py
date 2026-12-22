"""Coordinate an update with the private claim boundary of a local pool slot."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import shutil
import subprocess
import stat
import sys
import tempfile
import time
import uuid

# A verified release cannot acquire extra files, even during a child re-exec.
if __name__ == "__main__":
    sys.dont_write_bytecode = True

# Isolated Python omits even the installed script's own directory.
if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from codex_release_launch import public_scope

RESTART = 75
ADMISSION_INTERRUPTED = 76
SESSION_RUN = "TIXOLOGY_POOL_SESSION_RUN"
SESSION_OWNER = "TIXOLOGY_POOL_SESSION_OWNER"
SESSION_RESPAWN = "TIXOLOGY_POOL_SESSION_RESPAWN"
ADMISSION = "managed-claim-admission-v1"
OPERATION = re.compile(r"[1-9][0-9]{0,18}-[a-f0-9]{32}")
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


def sync_directory(loop):
    fd = os.open(loop, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(loop, name, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=loop, delete=False) as tmp:
        try:
            json.dump(value, tmp)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, loop / name)
            sync_directory(loop)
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


def admission_request(binary, method, route):
    response = subprocess.run([binary, "request", method, route], check=True,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    return json.loads(response.stdout)


def admission_scope(binary, protocols):
    if ADMISSION not in protocols or not all(os.environ.get(key) for key in (
            "TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY")):
        return None
    try:
        if admission_request(binary, "GET", "/tasks/claim-admission") == {"protocol": ADMISSION}:
            return public_scope(binary, os.environ)
    except (OSError, ValueError, subprocess.SubprocessError):
        # Without positive protocol and scope evidence, retain the legacy fence.
        return None
    return None


def scope_digest(scope):
    return hashlib.sha256(json.dumps(scope, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def admission_record(loop):
    fence = read(loop, ".pool-claiming")
    marker = read(loop, ".pool-admission-operation")
    required = {"generation", "count", "operation", "scope_digest"}
    if (not isinstance(marker, dict) or not required <= marker.keys() <= (required | {"run"})
            or fence != [marker["generation"], marker["count"]]
            or not isinstance(marker["operation"], str) or not OPERATION.fullmatch(marker["operation"])):
        raise ValueError("no managed admission operation to reconcile. Preserve the existing marker")
    return marker


def retained_binding(loop):
    return any(loop.glob("claim-*/binding.json"))


def auto_recovery_blocked(loop):
    return (taint(loop) or retained_binding(loop) or read(loop, ".pool-admitted") is not None
            or read(loop, ".pool-drained") is not None)


def recover_admission(loop, binary, expected_run=None):
    with lock(loop, "supervisor"), lock(loop):
        marker = admission_record(loop)
        if retained_binding(loop):
            raise ValueError("reconcile the claim binding before admission recovery")
        if expected_run and (auto_recovery_blocked(loop) or marker.get("run") != expected_run or marker["count"] != 1):
            raise ValueError("automatic admission recovery requires its own first attempt and no taint")
        if scope_digest(public_scope(binary, os.environ)) != marker["scope_digest"]:
            raise ValueError("recovery requires the original signer, project and workspace")
        operation = marker["operation"]
        response = admission_request(binary, "POST", f"/tasks/claim-admission/{operation}/cancel")
        if response != {"operation": operation, "outcome": "unassigned"}:
            raise ValueError("admission may be assigned. Preserve its marker for claim reconciliation")
        receipt = ".pool-unassigned-" + operation
        write(loop, receipt, {"admission": marker, "response": response})
        (loop / ".pool-claiming").unlink()
        (loop / ".pool-admission-operation").unlink()
        sync_directory(loop)



def broker_run(binary, command, env):
    no_prompt = ["--no-prompt"] if sys.platform == "darwin" else []
    arguments = [binary, "session", "run", *no_prompt, "--", *command]
    with subprocess.Popen(arguments, env=env) as child:
        previous = signal.signal(signal.SIGTERM, lambda *_: child.terminate())
        try:
            return child.wait()
        finally:
            signal.signal(signal.SIGTERM, previous)


def run_session(loop, binary, command):
    if not managed(loop):
        raise ValueError("select a managed build-pool or native-pool slot")
    if not command or os.environ.get("TIXOLOGY_SESSION_SOCKET") or os.environ.get("TIXOLOGY_SESSION_CAPABILITY"):
        raise ValueError("start the managed slot from outside any signing session")
    binary = shutil.which(binary)
    if binary is None:
        raise ValueError("managed slot signing CLI is unavailable")
    run = uuid.uuid4().hex
    # The broker starts a new interpreter, which does not inherit Python's -B.
    env = {**os.environ, SESSION_RUN: run, SESSION_OWNER: str(os.getpid()),
           "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop(SESSION_RESPAWN, None)
    with lock(loop, "session-supervisor"):
        with lock(loop, "supervisor"), lock(loop):
            # A sidecar without a fence precedes the POST or follows a settled
            # attempt. Historical receipts and stale sidecars never prove recovery.
            if read(loop, ".pool-claiming") is not None or retained_binding(loop):
                raise ValueError("reconcile the retained admission or binding before relaunch")
        result = broker_run(binary, command, env)
        if result != ADMISSION_INTERRUPTED:
            return result
        with lock(loop, "supervisor"), lock(loop):
            try:
                marker = admission_record(loop)
            except ValueError:
                return result
            if marker.get("run") != run or marker["count"] != 1 or auto_recovery_blocked(loop):
                return result
        recovery = [sys.executable, "-B", __file__, "recover-admission", str(loop),
                    "--binary", binary, "--expected-run", run]
        if broker_run(binary, recovery, env):
            return result
        operation = marker["operation"]
        with lock(loop, "supervisor"), lock(loop):
            expected = {"admission": marker, "response": {"operation": operation, "outcome": "unassigned"}}
            if (read(loop, ".pool-unassigned-" + operation) != expected or auto_recovery_blocked(loop)
                    or read(loop, ".pool-claiming") is not None):
                return result
        return broker_run(binary, command, {**env, SESSION_RESPAWN: "1"})


class AdmissionInterrupted(RuntimeError):
    pass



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
        # Register the outer process from inside the no-prompt broker. Its
        # lifetime spans the gap between the first broker and recovery.
        if self.allow_recovery and os.getenv(SESSION_RUN) and not os.getenv(SESSION_RESPAWN):
            owner = os.getenv(SESSION_OWNER, "")
            if not owner.isascii() or not owner.isdecimal() or not os.getenv("TIXOLOGY_SESSION_SOCKET"):
                raise ValueError("missing managed signing supervisor")
            subprocess.run([binary, "credentials", "attach", "--pid", owner, "--require-worker"],
                           check=True, timeout=10, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL)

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
                print(f"Reconcile interrupted claim in {self.loop} before new work. "
                      "For an interrupted managed admission without a binding, stop the slot and "
                      "run pool_rollout.py recover-admission in a fresh session for its enrolled signer.",
                      file=sys.stderr)
                warned = True
            time.sleep(INTERVAL)

    def claim(self, acquire, completed, scope=None):
        # Reserve admission before the POST. An operator can always taint a
        # stalled request. An interrupted POST is never silently retried.
        next_poll = 0
        while True:
            if time.monotonic() >= next_poll and self.ready(completed):
                with lock(self.loop):
                    if self.draining(completed):
                        return None
                    operation = f"{int(time.time()) + 900}-{uuid.uuid4().hex}" if scope else None
                    if scope:
                        write(self.loop, ".pool-admission-operation", {
                            "generation": self.generation, "count": completed + 1,
                            "operation": operation, "scope_digest": scope_digest(scope),
                            "run": (os.getenv(SESSION_RUN) if self.allow_recovery and
                                    os.getenv("TIXOLOGY_POOL_REMAINING") == "1" else None),
                        })
                    else:
                        (self.loop / ".pool-admission-operation").unlink(missing_ok=True)
                    write(self.loop, ".pool-claiming", [self.generation, completed + 1])
                try:
                    result = acquire(operation) if scope else acquire()
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    if scope:
                        raise AdmissionInterrupted("managed admission was interrupted") from error
                    raise
                with lock(self.loop):
                    if result is not None:
                        write(self.loop, ".pool-admitted", [self.generation, completed + 1])
                    (self.loop / ".pool-claiming").unlink()
                    if scope:
                        (self.loop / ".pool-admission-operation").unlink()
                        sync_directory(self.loop)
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
                if first and os.getenv(SESSION_RESPAWN) == "1" and (
                        auto_recovery_blocked(loop) or read(loop, ".pool-claiming") is not None):
                    return ADMISSION_INTERRUPTED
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


def slot_status(loop):
    """Observe local markers only. Never infer a lease or a running process."""
    private(loop)
    names = set()
    binding = False
    for entry in loop.iterdir():
        names.add(entry.name)
        if entry.name.startswith("claim-"):
            if not stat.S_ISDIR(entry.lstat().st_mode):
                raise ValueError("unsafe pool claim directory")
            binding |= any(item.name == "binding.json" for item in entry.iterdir())
    return {
        "loop": str(loop),
        "taint": taint(loop),
        "claiming": ".pool-claiming" in names,
        "operation_record": ".pool-admission-operation" in names,
        "binding": binding,
        "admitted_record": ".pool-admitted" in names,
        "drained_record": ".pool-drained" in names,
    }


def main():
    if sys.argv[1:2] == ["run-session"]:
        parser = argparse.ArgumentParser(description="Start a managed slot with one verified admission recovery")
        parser.add_argument("--binary", default="tix")
        parser.add_argument("path", type=Path)
        parser.add_argument("command", nargs=argparse.REMAINDER)
        args = parser.parse_args(sys.argv[2:])
        if args.path.name != "loop":
            parser.error("select one private slot loop")
        try:
            raise SystemExit(run_session(args.path, args.binary, args.command))
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            parser.exit(1, f"Hold managed slot: {error}\n")
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Use status PATH for a read-only local snapshot. Start one slot with "
               "%(prog)s run-session /absolute/slot/loop -- COMMAND outside a signing session.",
    )
    parser.add_argument("mode", choices=(*MODES, "recover-admission", "status"))
    parser.add_argument("path", type=Path, help="absolute loop directory or pool root")
    parser.add_argument("--binary")
    parser.add_argument("--expected-run", help=argparse.SUPPRESS)
    args = parser.parse_args()
    root = args.path
    if not root.is_absolute() or root.is_symlink():
        parser.error("provide an absolute pool root or slot loop directory")
    if args.mode == "status":
        if args.binary is not None or args.expected_run is not None:
            parser.error("status only accepts a local path")
        try:
            if root.name == "loop":
                paths = [root]
            else:
                paths = []
                for slot in sorted(root.iterdir()):
                    if slot.is_symlink():
                        raise ValueError("unsafe pool slot link")
                    if slot.name.startswith("slot-") or (slot / "loop").is_dir():
                        paths.append(slot / "loop")
            if not paths:
                parser.error("no pool slots found")
            slots = [slot_status(loop) for loop in paths]
        except (OSError, ValueError) as error:
            parser.exit(1, f"Cannot inspect pool: {error}\n")
        print(json.dumps({"format": "local-pool-markers-v1", "slots": slots}))
        return
    if args.mode == "recover-admission":
        if root.name != "loop":
            parser.error("select one private slot loop for recovery")
        try:
            recover_admission(root, args.binary if args.binary is not None else "tix", args.expected_run)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            parser.exit(1, f"Hold admission recovery: {error}\n")
        print(f"{root}: signed unassigned admission confirmed")
        return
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
