"""Read the deployed native pool and return summary-only evidence."""

from concurrent.futures import ThreadPoolExecutor
import ctypes
from datetime import datetime
import importlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from supervision import BINDING_FIELDS, exact_binding, read_json, utc

DEV = ("https://tix.dev.epiphytic.org", "tixology")
TICKET = re.compile(r"[A-Za-z0-9_-]{1,128}")
KEY = re.compile(r"[a-f0-9]{64}")
TASK_PATH = re.compile(r"/task/(?:[A-Za-z0-9_.-]+/)+")
OBSERVATION_ERRORS = (OSError, KeyError, TypeError, ValueError, RuntimeError, AssertionError,
                      subprocess.SubprocessError)
PROBED_ENV = {b"TIXOLOGY_TURN_BINDING", b"TIXOLOGY_CLAIM_CONTEXT", b"TIXOLOGY_ACTIVITY_RUN",
              b"CODEX_HOME", b"TIXOLOGY_IDENTITY_FILE"}
TRACE_BYTES = 1024 * 1024


def run(args, **options):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=8, check=True, **options).stdout


def process_arguments(pid):
    """Read exec data without writing it to logs or snapshots."""
    if sys.platform == "darwin":
        libc = ctypes.CDLL(None, use_errno=True)
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
        libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                                ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
        size = ctypes.c_size_t()
        if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or not 4 < size.value <= 1024 * 1024:
            raise OSError("host arguments unavailable")
        buf = ctypes.create_string_buffer(size.value)
        if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            raise OSError("host environment unavailable")
        argc = int.from_bytes(buf.raw[:4], sys.byteorder, signed=True)
        payload = buf.raw[4:size.value]
        executable_end = payload.index(b"\0")
        fields = payload[executable_end:].lstrip(b"\0").split(b"\0")
        if not 0 < argc <= len(fields):
            raise ValueError("unexpected process arguments")
        return [os.fsdecode(field) for field in fields[:argc]], fields[argc:]
    proc = Path("/proc") / str(pid)
    args = proc.joinpath("cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    return [os.fsdecode(field) for field in args], proc.joinpath("environ").read_bytes().split(b"\0")


def command_environment(pid):
    """Keep only the values required to verify the host binding."""
    _, env = process_arguments(pid)
    kept = {}
    for field in env:
        name, delimiter, value = field.partition(b"=")
        if delimiter and name in PROBED_ENV:
            key = os.fsdecode(name)
            if key in kept:
                raise ValueError("ambiguous process environment")
            kept[key] = os.fsdecode(value)
    binding = kept.get("TIXOLOGY_TURN_BINDING")
    context = kept.get("TIXOLOGY_CLAIM_CONTEXT")
    return {"binding": binding, "context": bool(binding and context and
            Path(binding).parent == Path(context).parent and Path(context).name == "context.json"),
            "identity": kept.get("TIXOLOGY_IDENTITY_FILE"), "run": kept.get("TIXOLOGY_ACTIVITY_RUN"),
            "home": kept.get("CODEX_HOME")}


def process_ids(name):
    if sys.platform == "darwin":
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
        count = libproc.proc_listpids(1, 0, None, 0)  # PROC_ALL_PIDS
        if count <= 0:
            raise OSError("process list unavailable")
        pids = (ctypes.c_int * (count // ctypes.sizeof(ctypes.c_int) + 256))()
        length = libproc.proc_listpids(1, 0, pids, ctypes.sizeof(pids))
        if not 0 < length < ctypes.sizeof(pids):
            raise OSError("process list incomplete")
        for pid in pids[:length // ctypes.sizeof(ctypes.c_int)]:
            buf = ctypes.create_string_buffer(256)
            if pid > 1 and libproc.proc_name(pid, buf, len(buf)) > 0 and os.fsdecode(buf.value) == name:
                yield pid
    elif sys.platform.startswith("linux"):
        for proc in Path("/proc").iterdir():
            if not proc.name.isdecimal():
                continue
            try:
                if proc.joinpath("comm").read_text().rstrip("\n") == name:
                    yield int(proc.name)
            except FileNotFoundError:
                continue
    else:
        raise OSError("unsupported process platform")


def process_info(pid):
    if type(pid) is not int or pid <= 1:
        raise ValueError("invalid process ID")
    if sys.platform == "darwin":
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        info = ctypes.create_string_buffer(136)
        size = libproc.proc_pidinfo(pid, 3, ctypes.c_uint64(0), info, len(info))  # PROC_PIDTBSDINFO
        if size <= 0:
            if ctypes.get_errno() == 3:  # ESRCH
                return None
            raise OSError("process identity unavailable")
        if size != len(info):
            raise OSError("process identity layout unavailable")
        value = lambda offset, width=4: int.from_bytes(info.raw[offset:offset + width], sys.byteorder)
        status, parent, uid, group = value(4), value(16), value(20), value(100)
        if status == 5:  # SZOMB
            return None
        birth = value(120, 8) + value(128, 8) / 1_000_000
        path = ctypes.create_string_buffer(4096)
        if libproc.proc_pidpath(pid, path, len(path)) <= 0:
            raise OSError("process executable unavailable")
        executable = os.fsdecode(path.value)
    elif sys.platform.startswith("linux"):
        directory = Path("/proc") / str(pid)
        try:
            fields = (directory / "stat").read_text().rsplit(")", 1)[1].split()
            if fields[0] == "Z":
                return None
            parent, group = int(fields[1]), int(fields[2])
            uid = directory.stat().st_uid
            ticks = os.sysconf("SC_CLK_TCK")
            boot = next(int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines()
                        if line.startswith("btime "))
            birth = boot + int(fields[19]) / ticks
            executable = os.readlink(directory / "exe")
        except FileNotFoundError:
            return None
    else:
        raise OSError("unsupported process platform")
    return dict(pid=pid, birth=birth, parent=parent, uid=uid, executable=executable, group=group)


def verify_host(processes, broker_pid, receipt, binding, binding_path, environment,
                executable, uid, previous, now):
    if not isinstance(receipt, dict) or exact_binding(receipt.get("binding")) != exact_binding(binding):
        return "unknown", None, {}
    host = processes.get(receipt.get("pid"))
    if host is None:
        return "dead", None, {}
    if (receipt.get("state") != "running" or host["uid"] != uid or host["executable"] != executable
            or host["parent"] != receipt.get("supervisor_pid")):
        return "unknown", None, {}
    if previous and host["pid"] == previous["pid"] and host["birth"] != previous["birth"]:
        return "unknown", None, {}
    node = host
    visited = set()
    while node["pid"] != broker_pid:
        if node["pid"] in visited:
            return "unknown", None, {}
        visited.add(node["pid"])
        parent = processes.get(node["parent"])
        if not parent or parent["uid"] != uid or parent["birth"] > node["birth"] or parent["pid"] == node["pid"]:
            return "unknown", None, {}
        node = parent
    renewal = receipt.get("last_renewed_at")
    written_at = receipt.get("written_at")
    if (Path(node["executable"]).name != "tix" or type(renewal) is not int
            or not host["birth"] < renewal + 1 <= now + 1
            or written_at is not None and not host["birth"] <= written_at <= now):
        return "unknown", None, {}
    actual = environment(host["pid"])
    if actual.get("binding") != binding_path or not actual.get("context"):
        return "unbound", None, {}
    return "live", host, actual


def work_command(command):
    """Exclude lease and status polling, including compound polling commands."""
    if isinstance(command, list) and all(isinstance(part, str) for part in command):
        command = shlex.join(command)
    if not isinstance(command, str):
        return False
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        words = list(lexer)
    except ValueError:
        return False
    if not words:
        return False
    exe = Path(words[0]).name
    if exe in {"bash", "sh", "zsh"} and len(words) == 3 and words[1] in {"-c", "-lc"}:
        return work_command(words[2])
    # Treat only a direct invocation as evidence. A polling wrapper may launch
    # many commands, and its output cannot determine which one ran.
    if any(word and all(c in ";&|()" for c in word) for word in words):
        return False
    if exe == "git":
        args = words[1:]
        while len(args) >= 2 and args[0] in {"-C", "-c", "--git-dir", "--work-tree"}:
            args = args[2:]
        return bool(args and args[0] in {"add", "apply", "checkout", "cherry-pick", "commit",
                                        "fetch", "merge", "rebase", "restore", "switch"})
    if exe in {"python", "python3", "node"}:
        args = words[1:]
        if args[:1] == ["-B"]:
            args = args[1:]
        if args[:2] in (["-m", "unittest"], ["-m", "pytest"]):
            return True
        if not args or not args[0].endswith((".py", ".js", ".mjs")):
            return False
        return not re.search(r"activity|heartbeat|lease|observe|operator|progress|supervision|review.status|turn.update",
                             Path(args[0]).name, re.I)
    if exe == "cargo":
        return len(words) > 1 and words[1] in {"build", "check", "clippy", "fmt", "test", "bench", "run"}
    return exe in {"rustc", "pytest", "make", "npm", "pnpm", "bun", "go", "terraform",
                   "diff", "patch", "apply_patch", "just", "cmake", "ninja"}


def signed_command_activity(events, binding, run_id):
    stamps = []
    for event in events:
        target = event.get("binding") or {}
        if (target.get("project") == binding["project"] and target.get("task") == binding["ticket"]
                and target.get("generation") == binding["generation"] and target.get("reporter") == binding["signer"]
                and target.get("run_id") == run_id and event.get("type") == "git_command"
                and work_command(["git", (event.get("payload") or {}).get("operation", "")])
                and type(event.get("observed_at")) is int):
            stamps.append(event["observed_at"] / 1_000_000)
    return max(stamps, default=None)


def transcript_activity(path):
    with path.open("rb") as stream:
        end = stream.seek(0, os.SEEK_END)
        start = stream.seek(max(end - TRACE_BYTES, 0))
        lines = stream.read(TRACE_BYTES).split(b"\n")[bool(start):-1]
    latest = None
    for line in lines:
        try:
            event = json.loads(line)
            payload = event["payload"]
            if event["type"] != "event_msg" or payload["type"] != "item_completed":
                continue
            item = payload["item"]
            if (item["type"] == "CommandExecution" and item["status"] in {"completed", "failed"}
                    and type(item.get("exit_code")) is int and 0 <= item["exit_code"] < 126
                    and work_command(item.get("command"))):
                stamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp()
                latest = max(latest or 0, stamp)
        except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
            continue
    return latest


def open_transcript(pid, home):
    if not home or not Path(home).is_absolute():
        return None
    directory = (Path(home) / "sessions").resolve()
    if sys.platform == "darwin":
        tool = "/usr/sbin/lsof"
        result = run([tool, "-a", "-p", str(pid), "-Fn"], text=True)
        names = [line[1:] for line in result.splitlines() if line.startswith("n")]
    else:
        names = []
        for fd in (Path("/proc") / str(pid) / "fd").iterdir():
            try:
                names.append(os.readlink(fd))
            except FileNotFoundError:
                continue
    matches = {Path(name) for name in names if name.endswith(".jsonl")
               and Path(name).name.startswith("rollout-") and directory in Path(name).parents}
    return matches.pop() if len(matches) == 1 else None


def slot_transcript(host, home, events, worktree, now):
    """Match the slot's untimestamped thread marker to the live host rollout."""
    if not home or not Path(home).is_absolute():
        return None
    pid = host["pid"]
    if sys.platform == "darwin":
        result = run(["/usr/sbin/lsof", "-a", "-d", "1", "-p", str(pid), "-Fin"], text=True)
        names = [line[1:] for line in result.splitlines() if line.startswith("n")]
        inodes = [line[1:] for line in result.splitlines() if line.startswith("i")]
        if names != [str(events.resolve())] or inodes != [str(events.stat().st_ino)]:
            return None
    elif not os.path.samefile(f"/proc/{pid}/fd/1", events):
        return None

    with events.open("rb") as stream:
        end = stream.seek(0, os.SEEK_END)
        start = stream.seek(max(0, end - 4 * TRACE_BYTES))
        lines = stream.read(4 * TRACE_BYTES).split(b"\n")[bool(start):-1]
    thread = None
    for line in reversed(lines):
        if b'"thread.started"' not in line:
            continue
        try:
            event = json.loads(line)
            if event.get("type") == "thread.started":
                thread = event.get("thread_id")
                break
        except (AttributeError, ValueError):
            continue
    if not isinstance(thread, str) or not re.fullmatch(r"[0-9a-f-]{36}", thread):
        return None
    directory = Path(home) / "sessions"
    matches = list(directory.glob(f"*/*/*/rollout-*-{thread}.jsonl"))
    if len(matches) != 1:
        return None
    trace = matches[0]
    with trace.open("rb") as stream:
        record = json.loads(stream.readline(TRACE_BYTES))
    meta = record["payload"]
    stamp = datetime.fromisoformat(meta["timestamp"].replace("Z", "+00:00")).timestamp()
    if (record["type"] == "session_meta" and meta["id"] == thread
            and Path(meta["cwd"]).resolve() == worktree.resolve() and host["birth"] <= stamp <= now):
        return trace
    return None


def binding_summary(value, scope=DEV):
    if (not exact_binding(value) or (value["origin"], value["project"]) != scope
            or not TICKET.fullmatch(value["ticket"])
            or any(not KEY.fullmatch(value[field]) for field in ("signer", "generation", "claim"))):
        raise ValueError("binding outside scope")
    return {field: value[field] for field in BINDING_FIELDS}


def eligible_queue(read):
    ready = []
    paths = set()
    args = ("ready",)
    for _ in range(10):
        batch = read(*args)
        if not isinstance(batch, list) or len(batch) > 100:
            raise ValueError("unexpected ready response")
        for node in batch:
            if (not TICKET.fullmatch(node["id"]) or not TASK_PATH.fullmatch(node["path"])
                    or node.get("status") != "ready" or node["path"] in paths):
                raise ValueError("invalid ready row")
            paths.add(node["path"])
            ready.append(node["id"])
        if len(batch) < 100:
            return ready
        args = ("ready", "--after", batch[-1]["path"])
    raise ValueError("ready queue coverage incomplete")


class Pool:
    def __init__(self, state, root, executable="/opt/homebrew/bin/codex"):
        self.state = state
        self.root = root.resolve()
        self.executable = str(Path(executable).resolve())
        sys.path.insert(0, str(self.root))
        try:
            self.guardian = importlib.import_module("guardian")
        finally:
            sys.path.remove(str(self.root))
        if Path(self.guardian.__file__).resolve() != self.root / "guardian.py":
            raise ValueError("unexpected guardian module")
        self.config = read_json(state / "supervision-config.json", {})

    def check_signer(self, identity):
        binary, env = self.guardian.runtime(identity)
        args = [binary, "--origin", DEV[0], "--project", DEV[1], *self.guardian.scoped_selector(identity),
                "session", "run", "--no-prompt", "--", binary, "pubkey"]
        if run(args, env=env, text=True).strip() != identity["public_key"]:
            raise ValueError("signing session differs from enrolled identity")

    def signed_status(self, read, ticket):
        signed = read("status", ticket)
        if signed["id"] != ticket or not TASK_PATH.fullmatch(signed.get("path", "")):
            raise ValueError("unexpected signed task scope")
        return {k: signed[k] for k in ("id", "path", "status", "claimant", "generation", "expires_at") if k in signed}

    def signed_settlement(self, read, signed, binding):
        ticket = binding["ticket"]
        if signed["status"] == "completed":
            revision = read("request", "GET", f"/tasks/{ticket}/revision/effective")
            completion = revision.get("completion") if revision else None
            if (isinstance(completion, dict) and completion.get("owner") == binding["signer"]
                    and completion.get("generation") == binding["generation"]):
                return {**binding, "kind": "completed"}
        if signed["status"] in {"open", "claimed", "awaiting_review", "reviewing", "held", "accepted"}:
            release = self.guardian.signed_release(binding, lambda path: read("request", "GET", path))
            if release:
                kind = "released"
                if signed["status"] == "held" and release["state"] == "held" and self.human_block(read, binding):
                    kind = "human_blocked"
                return {**binding, "kind": kind}
        return None

    def human_block(self, read, binding):
        # Only the configured maintainer can classify an exact signed hold as human-only.
        authority = self.config.get("human_block_author")
        if not isinstance(authority, str) or not KEY.fullmatch(authority):
            return False
        held = False
        cursor = 0
        for _ in range(10):
            page = read("comments", binding["ticket"], "--after", str(cursor))
            for update in page["updates"]:
                if update.get("task_id") != binding["ticket"] or update.get("owner") != authority:
                    continue
                for line in (update.get("comment") or "").splitlines():
                    if line == "HOURLY HUMAN ONLY " + binding["generation"]:
                        held = True
                    if line == "HOURLY HUMAN RESUMED " + binding["generation"]:
                        held = False
            end = page["next_cursor"]
            if end is None:
                return held
            if type(end) is not int or end <= cursor:
                break
            cursor = end
        return False

    def activity(self, read, host, actual, binding, slot):
        command_at = None
        try:
            trace = open_transcript(host["pid"], actual.get("home"))
            if trace:
                command_at = transcript_activity(trace)
        except OBSERVATION_ERRORS:
            pass
        if command_at is None:
            try:
                trace = slot_transcript(host, actual.get("home"), slot / "events.jsonl", slot / "work", time.time())
                if trace:
                    command_at = transcript_activity(trace)
            except OBSERVATION_ERRORS:
                pass
        run_id = actual.get("run")
        if not run_id or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            return command_at
        try:
            page = read("request", "GET", f"/tasks/{binding['ticket']}/actions?run_id={run_id}&limit=100")
            for _ in range(10):
                event_time = signed_command_activity(page["actions"], binding, run_id)
                if event_time is not None:
                    command_at = max(command_at or 0, event_time)
                if not page["has_more"]:
                    break
                cursor = page["next_cursor"]
                if not re.fullmatch(r"[a-f0-9]{32}", cursor):
                    break
                page = read("request", "GET", f"/tasks/{binding['ticket']}/actions?run_id={run_id}&limit=100&after={cursor}")
        except OBSERVATION_ERRORS:
            pass
        return command_at

    def observe_slot(self, number, pool_hosts, previous, pending):
        slot = self.root / f"slot-{number}"
        row = dict(slot=slot.name, host_pids=[], last_worker_event_age_seconds=None, ready=None, host_state="unknown")
        settled = []
        try:
            identity = self.guardian.selected(slot, number)
            row["owner"] = identity["public_key"]
            if not KEY.fullmatch(row["owner"]):
                raise ValueError("invalid slot owner")
            self.check_signer(identity)
            read = lambda *args: self.guardian.signed_command(identity, *args)
            row["ready"] = eligible_queue(read)
            ledger = read_json(slot / "guardian-slot.json", {})
            broker_pid = int((slot / "supervisor.pid").read_text())
            paths = sorted((slot / "loop").glob("claim-*/binding.json"), key=lambda path: path.stat().st_mtime_ns)
            observed = {Path(path): live for path, live in pool_hosts.items()
                        if path and slot / "loop" in Path(path).parents}
            local_pids = {worker["pid"] for members in observed.values() for worker in members}
            if any(worker["group"] == broker_pid and worker["pid"] not in local_pids
                   for members in pool_hosts.values() for worker in members):
                row["host_state"] = "unbound"
                return row, settled
            candidates = set(observed)
            if paths:
                candidates.add(paths[-1])
            if ledger.get("binding") and Path(ledger["binding"]) in paths:
                candidates.add(Path(ledger["binding"]))
            if candidates and not candidates.issubset(paths):
                row["host_state"] = "unbound"
                return row, settled
            active = []
            known = []
            status_cache = {}
            for path in sorted(candidates, key=lambda item: item.stat().st_mtime_ns, reverse=True):
                binding = binding_summary(read_json(path))
                ticket = binding["ticket"]
                if ticket not in status_cache:
                    status_cache[ticket] = self.signed_status(read, ticket)
                signed = status_cache[ticket]
                known.append((path, binding, signed))
                if path in observed or signed["status"] == "claimed" and (
                    signed.get("claimant") == binding["signer"] and signed.get("generation") == binding["generation"]
                ):
                    active.append((path, binding, signed))
            for binding in pending + [item[1] for item in known]:
                ticket = binding["ticket"]
                if ticket not in status_cache:
                    status_cache[ticket] = self.signed_status(read, ticket)
                current_status = status_cache[ticket]
                receipt = self.signed_settlement(read, current_status, binding)
                if receipt:
                    settled.append(receipt)
                if current_status["status"] in {"awaiting_review", "reviewing", "held", "accepted"} and (
                    not receipt or receipt["kind"] != "human_blocked"
                ):
                    row.setdefault("outstanding_roles", []).append(binding)
            # Multiple retained files for one generation are expected after
            # recovery. Multiple live processes on those files are a conflict.
            keys = {exact_binding(item[1]) for item in active}
            if len(keys) > 1 or len(observed) > 1:
                row["other_active"] = [item[1]["ticket"] for item in active[1:]] or ["unbound"]
            preferred = next((item for item in active if item[0] in observed), None)
            target = preferred or next(iter(active or known), None)
            row["scope_verified"] = True
            if target is None:
                row["host_state"] = "idle"
                return row, settled
            path, binding, signed = target
            row.update(binding=binding, ticket=binding["ticket"], signed=signed, status=signed["status"],
                       same_generation=signed.get("generation") == binding["generation"],
                       lease_expires=signed.get("expires_at"))
            row["active_claim"] = signed["status"] == "claimed" or bool(observed)
            row["human_block"] = any(item["kind"] == "human_blocked" for item in settled)
            if signed["status"] in {"awaiting_review", "reviewing", "held", "accepted"} and not row["human_block"]:
                row["role_work"] = signed["status"]
            if not row["active_claim"]:
                row["host_state"] = "idle"
                if not any(exact_binding(item) == exact_binding(binding) for item in settled):
                    # Reopened work can still be ready. The vanished claim needs
                    # reconciliation, even when another ticket can be started.
                    row["active_claim"] = True
                    row["host_state"] = "dead"
                return row, settled
            receipt_path = path.with_suffix(".json.exit.json")
            try:
                with receipt_path.open() as stream:
                    receipt = json.load(stream)
                    receipt["written_at"] = os.fstat(stream.fileno()).st_mtime_ns / 1_000_000_000
            except FileNotFoundError:
                receipt = None
            processes = {}
            if isinstance(receipt, dict):
                pid = receipt.get("pid")
                while type(pid) is int and pid > 1 and pid not in processes:
                    proc = process_info(pid)
                    if proc is None:
                        break
                    processes[pid] = proc
                    pid = proc["parent"]
            row["host_state"], host, actual = verify_host(
                processes, broker_pid, receipt, binding, str(path), command_environment,
                self.executable, os.getuid(),
                previous.get("host") if previous.get("binding") == binding else None, time.time())
            if host:
                args, _ = process_arguments(broker_pid)
                native_launchers = {str(self.root / script) for script in ("launch.py", "recover-slot.py")}
                pairs = set(zip(args, args[1:]))
                scoped = (any((launcher, str(number)) in pairs for launcher in native_launchers)
                          and {("--origin", DEV[0]), ("--project", DEV[1]), ("session", "run")} <= pairs
                          and tuple(self.guardian.scoped_selector(identity)) in pairs and "--no-prompt" in args)
                if not scoped:
                    row["host_state"] = "unknown"
                    return row, settled
                row["command_at"] = self.activity(read, host, actual, binding, slot)
                # Re-read both the signed claim and the process after collecting
                # activity. Avoid certifying a process that changed during a read.
                signed = self.signed_status(read, binding["ticket"])
                row.update(signed=signed, status=signed["status"], lease_expires=signed.get("expires_at"),
                           same_generation=signed.get("generation") == binding["generation"])
                if (process_info(host["pid"]) != host or command_environment(host["pid"]) != actual
                        or binding_summary(read_json(path)) != binding
                        or int((slot / "supervisor.pid").read_text()) != broker_pid):
                    row["host_state"] = "unknown"
                else:
                    age = None if row["command_at"] is None else int(time.time() - row["command_at"])
                    row.update(host=host, host_pids=[str(host["pid"])], last_worker_event_age_seconds=age)
            elif observed and row["host_state"] == "dead":
                row["host_state"] = "unbound"
        except OBSERVATION_ERRORS as error:
            row.update(scope_verified=False, status_error=type(error).__name__)
        return row, settled

    def hosts(self):
        hosts = {}
        for pid in process_ids("codex"):
            try:
                proc = process_info(pid)
                if not proc or proc["uid"] != os.getuid():
                    continue
                try:
                    path = command_environment(pid).get("binding")
                except OBSERVATION_ERRORS:
                    path = None
                hosts.setdefault(path or "", []).append(proc)
            except OBSERVATION_ERRORS:
                continue
        return hosts

    def roles(self):
        """Read pending approval work using the existing role identities."""
        role_issues = []
        for role in self.config.get("approval_roles", ["implementation", "operations", "ontology", "tix"]):
            try:
                if not TICKET.fullmatch(role):
                    raise ValueError("invalid role")
                path = self.root / "review" / role
                identity = dict(read_json(path / "identity.json"), pointer=str(path / "identity.json"), detached=True)
                self.check_signer(identity)
                page = self.guardian.signed_command(identity, "approvals", "list")
                detached = self.guardian.signed_command(identity, "request", "GET", "/tasks/detached-review/queue")
                if (not isinstance(page["proposals"], list) or "next" not in page
                        or not isinstance(detached["reviews"], list) or "next" not in detached):
                    raise ValueError("invalid role queue")
                if page["proposals"] or page["next"] is not None or detached["reviews"] or detached["next"] is not None:
                    # The hourly operator must reconcile eligible proposals and
                    # their signed decisions. An occupied queue cannot prove idle.
                    role_issues.append(role)
            except OBSERVATION_ERRORS:
                role_issues.append(role)
        return role_issues

    def observe(self):
        previous = {row["slot"]: row for row in read_json(self.state / "observed-post.json", {"slots": []})["slots"]}
        issues = read_json(self.state / "latest-check.json", {}).get("issues", [])
        try:
            hosts = self.hosts()
        except OBSERVATION_ERRORS:
            return dict(sampled_at=time.time(), utc=utc(time.time()), slots=[], role_issues=["pool_process_scan"])
        with ThreadPoolExecutor(max_workers=4) as executor:
            role = executor.submit(self.roles)
            futures = [executor.submit(
                self.observe_slot, number, hosts, previous.get(slot, {}),
                [item["binding"] for item in issues if item["slot"] == slot and exact_binding(item.get("binding"))],
            ) for number in (1, 2, 3) for slot in [f"slot-{number}"]]
            rows, receipts = zip(*(future.result() for future in futures))
            role_issues = role.result()
        for row in rows:
            duplicates = any(len(pids) > 1 for path, pids in hosts.items()
                             if self.root / row["slot"] in Path(path).parents)
            if duplicates:
                row["other_active"] = [row.get("ticket", "unbound")]
        now = time.time()
        return dict(sampled_at=now, utc=utc(now), slots=list(rows), settled=sum(receipts, []), role_issues=role_issues)
