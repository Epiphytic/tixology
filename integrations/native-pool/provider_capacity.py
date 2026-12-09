"""Bound read-only provider probes and one exact-claim recovery launch."""

from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import sqlite3
import stat
import subprocess
import tempfile
import time

PROBE_INTERVAL = 300
PROBE_TIMEOUT = 12
MAX_FRAME = 256 * 1024
READ_ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError, AssertionError, AttributeError,
               sqlite3.Error, subprocess.SubprocessError)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077):
            raise ValueError("invalid private provider record")
        data = stream.read(MAX_FRAME + 1)
        if len(data) > MAX_FRAME:
            raise ValueError("provider record exceeds bound")
    return json.loads(data)


def permitted(result, account_hash, now):
    """Require positive backend permission for the exact ordinary Codex bucket."""
    try:
        if (result["ordinaryUsageAllowed"] is not True
                or digest(result["accountId"].encode()) != account_hash):
            return False
        bucket = result["rateLimits"]
        by_id = result.get("rateLimitsByLimitId")
        if by_id is not None and (set(by_id) != {"codex"} or by_id["codex"] != bucket):
            return False
        if (bucket["limitId"] != "codex" or bucket["rateLimitReachedType"] is not None
                or bucket["spendControlReached"] is True):
            return False
        windows = [bucket["primary"]]
        if bucket["secondary"] is not None:
            windows.append(bucket["secondary"])
        return all(type(window["usedPercent"]) in (int, float)
                   and 0 <= window["usedPercent"] < 100
                   and type(window["resetsAt"]) is int and window["resetsAt"] > now
                   for window in windows)
    except (TypeError, KeyError, AttributeError):
        return False


class Readback:
    def __init__(self, process, deadline):
        self.process = process
        self.deadline = deadline
        self.buffer = b""

    def send(self, method, *, request=None, params=None):
        packet = {"method": method}
        if request is not None:
            packet["id"] = request
        if params is not None:
            packet["params"] = params
        self.process.stdin.write(json.dumps(packet).encode() + b"\n")
        self.process.stdin.flush()

    def result(self, request):
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            for _ in range(64):
                while b"\n" not in self.buffer:
                    remaining = self.deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError("provider readback timed out")
                    chunk = os.read(self.process.stdout.fileno(), 4096)
                    if not chunk:
                        raise ValueError("provider readback closed")
                    self.buffer += chunk
                    if len(self.buffer) > MAX_FRAME:
                        raise ValueError("provider readback frame exceeds bound")
                line, self.buffer = self.buffer.split(b"\n", 1)
                packet = json.loads(line)
                if type(packet.get("id")) is int and packet["id"] == request:
                    if "error" in packet:
                        raise ValueError("provider readback rejected")
                    return packet["result"]
                if "id" in packet or not isinstance(packet.get("method"), str):
                    raise ValueError("unexpected provider readback request or response")
        raise ValueError("provider readback notification limit exceeded")


def probe(config, worktree):
    """Use the registered binary and home and request account capacity only."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env["CODEX_HOME"] = config["home"]
    with subprocess.Popen([config["binary"], "app-server"], cwd=worktree, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as process:
        try:
            rpc = Readback(process, time.monotonic() + PROBE_TIMEOUT)
            rpc.send("initialize", request=1, params={
                "clientInfo": {"name": "tixology_capacity", "version": "1"},
            })
            rpc.result(1)
            rpc.send("initialized")
            rpc.send("account/rateLimits/read", request=2)
            return permitted(rpc.result(2), config["account_sha256"], time.time())
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def recheck(slot, generation, observe, read_capacity, resume, *, clock=time.time):
    """Persist the probe before I/O and consume approval before one launch."""
    if not re.fullmatch(r"[0-9a-f]{64}", generation):
        return
    try:
        lock = os.open(slot / "provider-capacity.lock",
                       os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(lock, "rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            database = slot / "provider-capacity.sqlite3"
            with closing(sqlite3.connect(database, timeout=2)) as db:
                db.execute("CREATE TABLE IF NOT EXISTS probes (at INTEGER NOT NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS launches (generation TEXT PRIMARY KEY)")
                last = db.execute("SELECT MAX(at) FROM probes").fetchone()[0]
                now = int(clock())
                if last is not None and now < last + PROBE_INTERVAL:
                    return
                if db.execute("SELECT 1 FROM launches WHERE generation = ?",
                              (generation,)).fetchone():
                    return
                before = observe()
                if before is None:
                    return
                with db:
                    db.execute("DELETE FROM probes")
                    db.execute("INSERT INTO probes VALUES (?)", (now,))
                if read_capacity(before) is not True or before != observe():
                    return
                with db:
                    db.execute("INSERT INTO launches VALUES (?)", (generation,))
                try:
                    resume()
                except (OSError, subprocess.SubprocessError):
                    # A failed start still consumes its launch reservation.
                    pass
                return True
    except READ_ERRORS:
        return


def sole_recovery_process(slot):
    """The registered broker owns this group and has only its recovery child."""
    broker = int((slot / "supervisor.pid").read_text())
    if broker != os.getppid() or broker != os.getpgrp():
        return None
    with subprocess.Popen(["ps", "-axo", "pid=,pgid=,stat=,lstart="],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          text=True) as reader:
        try:
            output, _ = reader.communicate(timeout=4)
        except subprocess.TimeoutExpired:
            reader.kill()
            reader.communicate()
            raise
        if reader.returncode:
            return None
        members = {}
        for line in output.splitlines():
            pid, group, state, birth = line.split(maxsplit=3)
            if int(group) == broker and int(pid) != reader.pid and not state.startswith("Z"):
                members[int(pid)] = birth
    if set(members) == {broker, os.getpid()}:
        return members
    return None


def denial_record(slot, exact):
    """Find the private denial record for the exact retained claim."""
    try:
        config = private_json(slot / "provider-capacity.json")
        if (type(config["schema"]) is int and config["schema"] == 1
                and config["reason"] == "usage_limit_reached"
                and all(config[key] == exact[key] for key in ("ticket", "claim", "generation", "owner"))):
            return config
    except READ_ERRORS:
        pass
    return None


def selected_host(slot, exact, context_path):
    """Read the operator's attestation for this denial and registered host."""
    config = denial_record(slot, exact)
    if (not config or config["profile"] != "registered-codex-nonproject"
            or file_digest(slot.parent / "launch.py") != config["launcher_sha256"]
            or ("wrapper_sha256" in config and
                file_digest(slot.parent / "bin/codex") != config["wrapper_sha256"])
            or not re.fullmatch(r"[a-f0-9]{64}", config.get("account_sha256", ""))
            or file_digest(context_path) != config["context_sha256"]):
        return None
    binary = Path(config["binary"])
    home = Path(config["home"])
    if (not binary.is_absolute() or not home.is_absolute()
            or binary != binary.resolve(strict=True) or home != home.resolve(strict=True)
            or not binary.is_file() or not os.access(binary, os.X_OK) or not home.is_dir()
            or file_digest(binary) != config["binary_sha256"]
            or file_digest((home / "config.toml")) != config["config_sha256"]):
        return None
    return config


def pending_handoff(binding):
    database = binding.with_suffix(".json.sqlite3")
    if not database.exists():
        return False
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        return bool(db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='handoff'"
        ).fetchone() and db.execute("SELECT 1 FROM handoff LIMIT 1").fetchone())


EVENT_LIMIT = 8 * 1024 * 1024
DENIAL_PREFIX = "You’ve hit your usage limit."
BINDING_FIELDS = ("project", "ticket", "claim", "generation", "signer")


def save_private(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as stream:
        scratch = Path(stream.name)
        try:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
            scratch.replace(path)
        finally:
            scratch.unlink(missing_ok=True)


def owned_event_stream(metadata):
    return (stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid()
            and not metadata.st_mode & 0o022)


def capture_launch(slot, binary, binding, environment, output):
    """Record the private output boundary before the registered wrapper execs."""
    try:
        binding = binding.resolve(strict=True)
        context = binding.with_name("context.json")
        if (binding.name != "binding.json" or binding.parent.parent != slot / "loop"
                or Path(environment["TIXOLOGY_CLAIM_CONTEXT"]).resolve(strict=True) != context):
            return
        launch_binding = private_json(binding)
        events = slot / "events.jsonl"
        descriptor = os.fstat(output.fileno())
        if not owned_event_stream(descriptor) or not os.path.samestat(descriptor, events.lstat()):
            return
        home = Path(environment["CODEX_HOME"]).resolve(strict=True)
        binary = binary.resolve(strict=True)
        launch = {
            **{key: launch_binding[key] for key in BINDING_FIELDS},
            "binding": str(binding), "pid": os.getpid(), "supervisor": os.getpgrp(),
            "device": descriptor.st_dev, "inode": descriptor.st_ino,
            "offset": descriptor.st_size, "home": str(home), "binary": str(binary),
            "context_sha256": file_digest(context),
            "config_sha256": file_digest(home / "config.toml"),
            "launcher_sha256": file_digest(slot.parent / "launch.py"),
            "wrapper_sha256": file_digest(slot.parent / "bin/codex"),
            "binary_sha256": file_digest(binary),
        }
        try:
            account = private_json(slot / "provider-capacity-profile.json")["account_sha256"]
            if re.fullmatch(r"[a-f0-9]{64}", account):
                launch["account_sha256"] = account
        except READ_ERRORS:
            pass
        save_private(slot / "provider-capacity-launch.json", launch)
    except READ_ERRORS:
        # Capacity evidence is optional. The ordinary host still starts.
        return


def failed_with_limit(events, launch, session):
    """Classify only one complete terminal pair in the bound stdout window."""
    fd = os.open(events, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not owned_event_stream(before) or (before.st_dev, before.st_ino) !=
                (launch["device"], launch["inode"])):
            return False
        offset = launch["offset"]
        if type(offset) is not int or not 0 < before.st_size - offset <= EVENT_LIMIT or offset < 0:
            return False
        if offset:
            stream.seek(offset - 1)
            if stream.read(1) != b"\n":
                return False
        data = stream.read(EVENT_LIMIT + 1)
        after = os.fstat(stream.fileno())
        if (len(data) != before.st_size - offset or not data.endswith(b"\n")
                or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns):
            return False
    thread_started = turn_started = False
    message = None
    lines = data.splitlines()
    for index, raw in enumerate(lines):
        if len(raw) > MAX_FRAME:
            return False
        row = json.loads(raw)
        kind = row.get("type")
        if kind == "thread.started":
            if index or row.get("thread_id") != session:
                return False
            thread_started = True
        elif kind == "turn.started":
            if not thread_started or turn_started:
                return False
            turn_started = True
        elif kind == "error":
            message = row.get("message")
            if (not turn_started or index != len(lines) - 2
                    or not isinstance(message, str) or not message.startswith(DENIAL_PREFIX)):
                return False
        elif kind == "turn.failed":
            return (message is not None and index == len(lines) - 1
                    and row["error"].get("message") == message)
        elif kind == "turn.completed":
            return False
    return False


def record_denial(slot, binding, exact, supervisor, read_intake, read_head):
    """Convert a trusted wrapper launch and terminal receipt into hold evidence."""
    try:
        launch = private_json(slot / "provider-capacity-launch.json")
        original = private_json(binding)
        if (launch["binding"] != str(binding) or launch["supervisor"] != supervisor
                or any(launch[key] != original[key] for key in BINDING_FIELDS)
                or any(launch[key] != exact[key] for key in ("ticket", "claim", "generation"))
                or launch["signer"] != exact["owner"]):
            return None
        exit_record = private_json(binding.with_suffix(".json.exit.json"))
        session = private_json(binding.with_suffix(".json.session.json"))
        session_id = session.get("session")
        if (exit_record["state"] != "review_required" or exit_record["pid"] != launch["pid"]
                or type(exit_record["exit_status"]) is not int or exit_record["exit_status"] <= 0
                or any(exit_record["binding"][key] != original[key] for key in BINDING_FIELDS)
                or session["host"] != "codex" or not isinstance(session_id, str)
                or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", session_id)
                or any(session["binding"][key] != original[key] for key in ("project", "ticket", "claim"))
                or not failed_with_limit(slot / "events.jsonl", launch, session_id)):
            return None
        context_path = binding.with_name("context.json")
        if file_digest(context_path) != launch["context_sha256"]:
            return None
        context = private_json(context_path)
        if context["task"]["id"] != exact["ticket"]:
            return None
        record = {
            **{key: launch[key] for key in ("ticket", "claim", "generation", "home", "binary",
                   "context_sha256", "config_sha256", "launcher_sha256", "wrapper_sha256",
                   "binary_sha256")},
            "schema": 1, "reason": "usage_limit_reached", "owner": exact["owner"],
            "profile": "registered-codex-nonproject", "host_pid": launch["pid"],
        }
        try:
            local_profile = private_json(slot / "provider-capacity-profile.json")
            account = launch["account_sha256"]
            intake = read_intake()
            if (account == local_profile["account_sha256"] and intake["ticket"] == exact["ticket"]
                    and intake["project"] == original["project"] and intake["claim_id"] == exact["claim"]
                    and intake["revision"] == context["revision"] and intake["pending_revision"] is None
                    and re.fullmatch(r"[a-f0-9]{64}", intake["scope_digest"])):
                record.update(account_sha256=account, scope_digest=intake["scope_digest"], head=read_head())
        except READ_ERRORS:
            pass
        save_private(slot / "provider-capacity.json", record)
        return record
    except READ_ERRORS:
        return None
