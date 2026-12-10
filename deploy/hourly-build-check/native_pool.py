"""Read the deployed native pool and return summary-only evidence."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ctypes
from datetime import datetime, timezone
import errno
from hashlib import sha256
from urllib.parse import unquote, urlsplit
import importlib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import signal
import stat
import subprocess
import sys
import time

from supervision import (
    BINDING_FIELDS, COMMAND_WINDOW, DEV, OBSERVATION_ERRORS, QUEUE_WINDOW, exact_binding, read_json, utc,
    valid_queue_counts,
)

QUEUE_CLI = Path.home() / ".local/bin/tix"
QUEUE_ROUTE = "/tasks/queue-summary"
QUEUE_TIMEOUT = QUEUE_WINDOW
# First-page limits of the approvals and detached review endpoints.
ROLE_QUEUE_LIMITS = {"approvals": 20, "detached_review": 50}
PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
BUILDER_CAPACITY = 3
TICKET = re.compile(r"[A-Za-z0-9_-]{1,128}")
KEY = re.compile(r"[a-f0-9]{64}")
TASK_PATH = re.compile(r"/task/(?:[A-Za-z0-9_.-]+/)+")
PROBED_ENV = {b"TIXOLOGY_TURN_BINDING", b"TIXOLOGY_CLAIM_CONTEXT", b"TIXOLOGY_ACTIVITY_RUN",
              b"CODEX_HOME", b"TIXOLOGY_IDENTITY_FILE", b"TIXOLOGY_ACTIVITY_WORKTREE"}
TRACE_BYTES = 1024 * 1024
ENROLLMENT_BYTES = 64 * 1024
ENROLLMENT_FILE = Path("/private/etc" if sys.platform == "darwin" else "/etc") / "tixology/enrolled-checkouts.json"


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
            "home": kept.get("CODEX_HOME"), "worktree": kept.get("TIXOLOGY_ACTIVITY_WORKTREE")}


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



def process_checkout(pid):
    """Read the operating system working directory without inspecting command output."""
    if sys.platform.startswith("linux"):
        return Path(os.readlink(Path("/proc") / str(pid) / "cwd")).resolve(strict=True)
    if sys.platform != "darwin":
        raise OSError("unsupported process platform")
    fields = run(["/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                 text=True).splitlines()
    directories = [field[1:] for field in fields if field.startswith("n")]
    if len(directories) != 1:
        raise ValueError("ambiguous process working directory")
    return Path(directories[0]).resolve(strict=True)



def matching_receipt_birth(receipt, host):
    stamp = datetime.fromtimestamp(host["birth"], timezone.utc)
    weekday = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[stamp.weekday()]
    month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[stamp.month - 1]
    expected = [str(host["uid"]), weekday, month, str(stamp.day),
                stamp.strftime("%H:%M:%S"), str(stamp.year)]
    recorded = receipt.get("process_start")
    return isinstance(recorded, str) and recorded.split() == expected


def retained_receipt_unchanged(path, receipt):
    latest = read_json(path)
    return isinstance(latest, dict) and all(latest.get(key) == receipt.get(key) for key in (
        "binding", "pid", "supervisor_pid", "process_start", "state",
    ))

def retained_broker(slot, binding, path, processes, receipt, identity, guardian, now):
    """Resolve a retained host through the protected exact-claim enrollment."""
    checkout = enrolled_checkout(slot.name, binding)
    if checkout is None or checkout == (slot / "work").resolve():
        return None
    if path.resolve(strict=True) != path or path.name != "binding.json":
        return None
    host = processes.get(receipt.get("pid"))
    if (not host or host["parent"] != receipt.get("supervisor_pid")
            or not matching_receipt_birth(receipt, host)):
        return None
    broker = processes.get(host["group"])
    if not broker or broker["group"] != broker["pid"] or broker["uid"] != os.getuid():
        return None
    if not broker["birth"] <= host["birth"] <= now or binding["signer"] != identity["public_key"]:
        return None
    binary, _ = guardian.runtime(identity)
    if Path(broker["executable"]).resolve() != Path(binary).resolve():
        return None
    args, _ = process_arguments(broker["pid"])
    selector = guardian.scoped_selector(identity)
    expected = ["--origin", DEV[0], "--project", DEV[1], *selector, "session", "run", "--no-prompt", "--"]
    if (args[1:1 + len(expected)] != expected
            or process_checkout(host["pid"]) != checkout
            or process_checkout(broker["pid"]) != checkout):
        return None
    return broker, checkout

def direct_command_words(command):
    if isinstance(command, list) and all(isinstance(part, str) for part in command):
        command = shlex.join(command)
    if not isinstance(command, str):
        return None
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split = True
        words = list(lexer)
    except ValueError:
        return None
    if not words:
        return None
    exe, args = Path(words[0]).name, words[1:]
    if exe in {"bash", "sh", "zsh"} and len(args) == 2 and args[0] in {"-c", "-lc"}:
        return direct_command_words(args[1])
    return words


def work_command(command, worktree=None):
    """Return the category of a direct build, test, or diagnostic command."""
    words = direct_command_words(command)
    if not words:
        return None
    exe, args = Path(words[0]).name, words[1:]
    for arg in args:
        if (re.search(r"[$`\n]", arg) or arg and all(c in ";&|()<>" for c in arg)
                or arg in {"--version", "--help", "-V", "-h"}):
            return None
        target = Path(arg.split("=", 1)[-1])
        if ".." in target.parts or (worktree and target.is_absolute()
                                    and not target.resolve().is_relative_to(worktree)):
            return None

    if exe == "cargo":
        return {"build": "build", "test": "test", "check": "diagnostic",
                "clippy": "diagnostic", "bench": "test"}.get(next(iter(args), None))
    if exe in {"python", "python3"}:
        if args[:1] == ["-B"]:
            args = args[1:]
        return "test" if args[:2] in (["-m", "unittest"], ["-m", "pytest"]) else None
    if exe in {"npm", "pnpm", "bun"}:
        if args[:1] == ["run"]:
            args = args[1:]
        return {"build": "build", "test": "test", "typecheck": "diagnostic"}.get(next(iter(args), None))
    if exe in {"go", "node"}:
        return "test" if args[:1] in (["test"], ["--test"]) else None
    if exe == "pytest":
        return "test"
    if exe == "git" and args[:2] == ["diff", "--check"]:
        return "diagnostic"
    return None


OUTPUT = {
    "test": re.compile(r"(?im)^\s*(?:running [1-9]\d* tests?\b|Ran [1-9]\d* tests?\b|"
                       r"collected [1-9]\d* items?\b|tests [1-9]\d*\s*$|"
                       r"test result: (?:ok|FAILED)\. [1-9]\d* (?:passed|failed)|"
                       r"(?:ok|FAIL)\s+\S+\s+\d+(?:\.\d+)?s\b|"
                       r"Test Suites:\s+[1-9]\d*|Tests\s+[1-9]\d*\s+(?:passed|failed))"),
    "build": re.compile(r"(?im)^\s*(?:Compiling \S+|Finished `[^`]+` profile|"
                        r"vite v[\d.]+ building|[✓✔] built in \d)"),
    "diagnostic": re.compile(r"(?im)^\s*(?:Checking \S+|Finished `[^`]+` profile|"
                             r"--> [A-Za-z0-9_-][\w./-]*:\d+:\d+|"
                             r"[A-Za-z0-9_-][\w./-]*:\d+: (?:trailing whitespace|new blank line at EOF))"),
}


def edit_path(path):
    if not isinstance(path, str) or not path:
        return False
    relative = Path(path)
    return (not relative.is_absolute() and not any(part.startswith(".") for part in relative.parts)
            and relative.suffix in {".rs", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs",
                                    ".go", ".c", ".h", ".cpp", ".sql", ".sh", ".lean",
                                    ".toml", ".yaml", ".yml", ".md", ".ttl", ".json", ".html", ".css"})


def signed_command_activity(events, binding, run_id, worktree_id, birth, now):
    """The service reports action times in Unix seconds, including received_at."""
    latest = None
    for event in events:
        target = event.get("binding") if isinstance(event, dict) else None
        if (not isinstance(target, dict) or target.get("project") != binding["project"]
                or target.get("task") != binding["ticket"]
                or target.get("generation") != binding["generation"] or target.get("reporter") != binding["signer"]
                or target.get("run_id") != run_id or target.get("worktree_id") != worktree_id
                or target.get("host") != "codex" or type(event.get("version")) is not int
                or event["version"] != 1 or event.get("future_clock") is not False):
            continue
        stamp, received = event.get("observed_at"), event.get("received_at")
        if (type(stamp) is not int or type(received) is not int
                or not max(birth, now - COMMAND_WINDOW) <= stamp <= received <= now):
            continue
        if event.get("type") == "run_end":
            return None
        payload = event.get("payload")
        if event.get("type") != "file_batch" or not isinstance(payload, dict):
            continue
        changes = payload.get("changes")
        if not isinstance(changes, list):
            continue
        if any(isinstance(change, dict) and change.get("operation") in {"create", "modify", "delete", "rename"}
               and (edit_path(change.get("path")) or edit_path(change.get("destination")))
               for change in changes):
            latest = max(latest or 0, stamp)
    return {"command_at": latest, "operation": "edit"} if latest is not None else None


def trace_time(value):
    if not isinstance(value, str):
        raise ValueError("invalid trace timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("trace timestamp has no timezone")
    return parsed.timestamp()


def transcript_checkout(value):
    # Native Codex serializes cwd as a local file URI on macOS.
    if not isinstance(value, str):
        return None
    location = urlsplit(value)
    if location.scheme:
        if (location.scheme != "file" or location.netloc not in ("", "localhost")
                or location.query or location.fragment):
            return None
        value = unquote(location.path, errors="strict")
    path = Path(value)
    return path if path.is_absolute() else None


def transcript_activity(path, worktree, birth, now, enrolled=None):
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
            stamp = trace_time(event["timestamp"])
            started, finished = payload.get("started_at_ms"), payload.get("completed_at_ms")
            if (type(started) is not int or type(finished) is not int
                    or not max(birth, now - COMMAND_WINDOW) <= started / 1000 <= finished / 1000 <= stamp <= now):
                continue
            item = payload["item"]
            if (item["type"] != "CommandExecution" or item["status"] not in {"completed", "failed"}
                    or type(item.get("exit_code")) is not int or not 0 <= item["exit_code"] < 126):
                continue
            cwd = transcript_checkout(item["cwd"])
            if cwd is None:
                continue
            resolved = cwd.resolve()
            if resolved == worktree:
                checkout = worktree
            elif cwd == enrolled == resolved:
                checkout = enrolled
            else:
                continue
            operation = work_command(item["command"], checkout)
            output = item.get("aggregated_output")
            if (operation and isinstance(output, str) and OUTPUT[operation].search(output)
                    and (latest is None or stamp > latest["command_at"])):
                latest = {"command_at": stamp, "operation": operation}
                if operation == "test" and item["status"] == "completed" and item["exit_code"] == 0:
                    command = shlex.join(direct_command_words(item["command"]))
                    latest.update(test_sha256=sha256(command.encode()).hexdigest(), test_started_at=started / 1000)
        except (AttributeError, KeyError, OverflowError, OSError, TypeError, ValueError):
            continue
    return latest


def worktree_activity_id(worktree):
    # Match the launcher's marker to this checkout's Git directory without enrolling it.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    directory = Path(run(["git", "-C", str(worktree), "rev-parse", "--absolute-git-dir"],
                         env=env, text=True).strip())
    metadata = directory.stat()
    fd = os.open(directory / "tixology-activity-worktree", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as marker:
        info = os.fstat(marker.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("invalid worktree marker")
        identifier, device, inode = marker.read(128).split()
    if (device != str(metadata.st_dev) or inode != str(metadata.st_ino)
            or not re.fullmatch(r"[a-f0-9]{32}", identifier)):
        raise ValueError("worktree marker does not match")
    return identifier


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
    stamp = trace_time(meta["timestamp"])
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


def operator_owned(fd, file_type, uid=0):
    info = os.fstat(fd)
    if stat.S_IFMT(info.st_mode) != file_type or info.st_uid != uid or info.st_mode & 0o022:
        return False
    if sys.platform != "darwin":
        return True

    # macOS extended ACLs can grant writes independently of the mode bits.
    libc = ctypes.CDLL(None, use_errno=True)
    get_acl = libc.acl_get_fd_np
    get_acl.argtypes = (ctypes.c_int, ctypes.c_int)
    get_acl.restype = ctypes.c_void_p
    acl = get_acl(fd, 0x100)  # ACL_TYPE_EXTENDED
    if acl:
        libc.acl_free.argtypes = (ctypes.c_void_p,)
        libc.acl_free(acl)
        return False
    return ctypes.get_errno() == errno.ENOENT


def enrolled_checkout(slot, binding, *, expected_git_dir=None):
    """Read the operator's enrollment for this exact slot and claim."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as descriptors:
        directory = os.open("/", directory_flags)
        descriptors.callback(os.close, directory)
        # Keep every no-follow directory descriptor. An absent optional registry
        # needs no enrollment. When a file is present, validate its entire ancestry
        # through those same descriptors before consuming any registry bytes.
        parents = [directory]
        try:
            for component in ENROLLMENT_FILE.parts[1:-1]:
                directory = os.open(component, directory_flags, dir_fd=directory)
                descriptors.callback(os.close, directory)
                parents.append(directory)
            fd = os.open(ENROLLMENT_FILE.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            if not all(operator_owned(parent, stat.S_IFDIR) for parent in parents):
                raise ValueError("invalid retained checkout registry directory")
            if not operator_owned(stream.fileno(), stat.S_IFREG):
                raise ValueError("invalid retained checkout registry file")
            contents = stream.read(ENROLLMENT_BYTES + 1)
    if len(contents) > ENROLLMENT_BYTES:
        raise ValueError("retained checkout registry exceeds its limit")
    records = json.loads(contents)
    if not isinstance(records, list):
        raise ValueError("invalid retained checkout registry")
    matches = [record for record in records if isinstance(record, dict)
               and record.get("slot") == slot and record.get("binding") == binding]
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError("ambiguous retained checkout enrollment")
    record = matches[0]
    checkout, git_dir = Path(record["checkout"]), Path(record["git_dir"])
    if (expected_git_dir is not None and git_dir != expected_git_dir
            or not checkout.is_absolute() or checkout.resolve(strict=True) != checkout
            or not git_dir.is_absolute() or git_dir.resolve(strict=True) != git_dir
            or (checkout / ".git").is_symlink()):
        raise ValueError("invalid retained checkout paths")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    paths = run(["git", "-C", str(checkout), "rev-parse", "--show-toplevel", "--absolute-git-dir"],
                env=env, text=True).splitlines()
    if paths != [str(checkout), str(git_dir)]:
        raise ValueError("retained worktree Git directory differs")
    metadata = git_dir.stat()
    device, inode = record["git_device"], record["git_inode"]
    if (type(device) is int and type(inode) is int and stat.S_ISDIR(metadata.st_mode)
            and (device, inode) == (metadata.st_dev, metadata.st_ino)):
        return checkout
    raise ValueError("retained worktree identity differs")


COORDINATOR_RESERVATION = "coordinator-reservation.json"
HELD_RESERVATION = "detached-reassignment-reservation.json"
HELD_LOGICAL_SLOT = "slot-3"
HELD_PHYSICAL_SLOT = "slot-6"
HELD_POLICY = "held_alias_policy.py"
RESERVATION_SAMPLE_MAX_AGE = 60
RESERVATION_MAX_WRAPPERS = 8


def private_data(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if (not operator_owned(stream.fileno(), stat.S_IFREG, os.getuid())
                or os.fstat(stream.fileno()).st_mode & 0o077):
            raise ValueError("unprotected reservation evidence")
        contents = stream.read(ENROLLMENT_BYTES + 1)
    if len(contents) > ENROLLMENT_BYTES:
        raise ValueError("reservation evidence exceeds its limit")
    return contents


def private_json(path):
    value = json.loads(private_data(path), object_pairs_hook=unique_fields)
    if not isinstance(value, dict):
        raise ValueError("invalid reservation evidence")
    return value


def reserved_process(binding, path, receipt, checkout, identity, guardian, now):
    host = process_info(receipt["pid"])
    launcher = process_info(receipt["supervisor_pid"])
    if not host or not launcher or launcher["pid"] == host["pid"]:
        return None
    broker = process_info(host["group"])
    if (not broker or broker["pid"] != broker["group"] or broker["uid"] != os.getuid()
            or launcher["group"] != broker["pid"] or Path(host["executable"]).name != "codex"):
        return None
    binary, _ = guardian.runtime(identity)
    if broker["executable"] != str(Path(binary).resolve()):
        return None
    args, _ = process_arguments(broker["pid"])
    scope = ["--origin", DEV[0], "--project", DEV[1], *guardian.scoped_selector(identity),
             "session", "run", "--no-prompt", "--"]
    if (args[1:1 + len(scope)] != scope
            or any(process_checkout(row["pid"]) != checkout for row in (broker, launcher, host))):
        return None
    processes = {row["pid"]: row for row in (broker, launcher, host)}
    wrappers = []
    node = launcher
    while node["parent"] != broker["pid"]:
        parent_pid = node["parent"]
        if parent_pid <= 1 or parent_pid in processes or len(wrappers) >= RESERVATION_MAX_WRAPPERS:
            return None
        parent = process_info(parent_pid)
        if not parent or parent["pid"] != parent_pid or parent["group"] != broker["pid"]:
            return None
        processes[parent_pid] = parent
        wrappers.append(parent)
        node = parent
    state, _, actual = verify_host(
        processes, broker["pid"], receipt, binding, str(path), command_environment,
        host["executable"], os.getuid(), None, now,
    )
    if state != "live" or ("process_start" in receipt and not matching_receipt_birth(receipt, host)):
        return None
    return broker, launcher, host, actual, wrappers


def observe_coordinator_reservation(slot, select_identity, guardian, read_status, clock=None):
    """Return a verified reservation, an empty result for uncertainty, or None if absent."""
    clock = time.time if clock is None else clock
    marker = slot / COORDINATOR_RESERVATION
    try:
        marker.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        return {}

    def local():
        reservation = private_json(marker)
        loop, work = Path(reservation["loop"]), Path(reservation["work"])
        if (reservation["slot"] != slot.name or loop.name != "loop" or work.name != "work"
                or loop.parent != work.parent or not loop.is_absolute()
                or loop.resolve(strict=True) != loop or work.resolve(strict=True) != work
                or not loop.is_dir() or not work.is_dir()
                or loop.parent.is_relative_to(slot) or slot.is_relative_to(loop.parent)):
            raise ValueError("invalid reserved checkout and loop")
        return reservation_local(slot, reservation, loop, work, select_identity, guardian, clock)

    return sample_reservation(local, read_status, clock)


def reservation_local(slot, reservation, loop, work, select_identity, guardian, clock, *, git_dir=None):
    identity = select_identity()
    if reservation["signer"] != identity["public_key"]:
        raise ValueError("reserved signer differs from selected signer")
    path = max(loop.glob("claim-*/binding.json"),
               key=lambda entry: (entry.stat().st_mtime_ns, entry), default=None)
    if path is None or path.resolve(strict=True) != path:
        raise ValueError("invalid reserved binding path")
    bound = private_json(path)
    binding = binding_summary(bound)
    if (binding["signer"] != identity["public_key"]
            or enrolled_checkout(slot.name, binding, expected_git_dir=git_dir) != work):
        raise ValueError("reserved checkout enrollment differs")
    receipt = private_json(path.with_suffix(".json.exit.json"))
    if exact_binding(receipt.get("binding")) != exact_binding(binding) or receipt.get("state") != "running":
        raise ValueError("receipt does not identify the running reserved claim")
    process = reserved_process(binding, path, receipt, work, identity, guardian, clock())
    if not process:
        raise ValueError("reserved host is unverified")
    return dict(reservation=reservation, identity=identity, path=path, binding=binding,
                checkout=work, process=process), bound, receipt


def sample_reservation(local, read_status, clock):

    try:
        started = clock()
        before, _, _ = local()
        binding = before["binding"]
        signed = read_status(before["identity"], binding["ticket"])
        if (signed["id"] != binding["ticket"] or signed["status"] != "claimed"
                or signed.get("claimant") != binding["signer"] or signed.get("generation") != binding["generation"]
                or type(signed.get("expires_at")) is not int or before != local()[0]):
            return {}
        now = clock()
        if signed["expires_at"] > now and 0 <= now - started <= RESERVATION_SAMPLE_MAX_AGE:
            broker, launcher, host, actual, wrappers = before.pop("process")
            before.pop("identity")
            return dict(before, signed=signed, broker=broker, launcher=launcher, host=host,
                        actual=actual, wrappers=wrappers)
    except OBSERVATION_ERRORS:
        pass
    return {}


def held_policy_source():
    return Path(__file__).resolve().parents[2] / "integrations" / "native-pool" / HELD_POLICY


def held_alias_process(evidence, bound, receipt, pool, slot, approval, home, plugin):
    broker, launcher, host, actual, wrappers = evidence["process"]
    supervisor = private_json(slot / "held-provider-supervisor.json")
    pid, group = supervisor["pid"], broker["pid"]
    ancestor = next((row for row in (launcher, *wrappers) if row["pid"] == pid), None)
    if type(pid) is not int or ancestor is None:
        raise ValueError("held alias supervisor is outside the live process ancestry")
    marker = {"pid": pid, "started": supervisor["started"]}
    arguments, _ = process_arguments(group)
    host_arguments, _ = process_arguments(host["pid"])
    supervisor_arguments, _ = process_arguments(pid)
    command = arguments[arguments.index("--") + 1:]
    worker = supervisor_arguments[supervisor_arguments.index("--") + 1:]
    if (set(supervisor) != {"reservation", "group", "pid", "lock", "started"}
            or type(supervisor["lock"]) is not int or supervisor["lock"] < 3
            or supervisor["group"] != group or host["group"] != group
            or supervisor["reservation"] != evidence["reservation"]
            or private_json(slot / "held-alias-ready.json") != marker
            or private_json(slot / "held-alias-confirmed.json") != marker
            or private_data(slot / "supervisor.pid") != f"{group}\n".encode()
            or not marker["started"]
            or run(["/bin/ps", "-o", "lstart=", "-p", str(pid)], text=True).strip() != marker["started"]
            or any(os.getsid(row["pid"]) != group for row in (broker, launcher, host, *wrappers))
            or broker["executable"] != approval["binary"]
            or len(command) != 4 or command[1:] != ["-B", str(pool / "launch-held.py"), "6"]
            or supervisor_arguments[1:8] != [
                str(plugin / "scripts/agent-launch.py"), "--loop", str(slot / "loop"),
                "--max-tickets", "1", "--expected-signer", bound["signer"],
            ]
            or worker[:4] != [str(pool / "held-bin/codex"), "-a", "never", "exec"]
            or host_arguments[1:4] != ["-a", "never", "exec"]
            or not matching_receipt_birth(receipt, host)
            or actual.get("home") != str(home)
            or private_json(slot / "held-provider-probe.json") != evidence["reservation"]
            or private_json(slot / "held-provider-bound-probe.json") != bound
            or private_json(slot / "held-provider-rollover.json") != {"binding": bound, "wrapper": host["pid"]}):
        raise ValueError("held alias provider process differs from its admission")
    return supervisor


def observe_held_reservation(pool, select_identity, guardian, read_status, executable):
    logical, slot = pool / HELD_LOGICAL_SLOT, pool / HELD_PHYSICAL_SLOT
    installed_policy = Path(__file__).resolve().with_name(HELD_POLICY)
    policy = runpy.run_path(str(installed_policy if installed_policy.is_file() else held_policy_source()))

    def local():
        builder_numbers = getattr(guardian, "builder_numbers", None)
        if builder_numbers is None or tuple(builder_numbers(pool)) != tuple(range(1, 6)):
            raise ValueError("held alias requires the five-slot native roster")
        approval = policy["verify_route"](pool, slot)
        home, plugin, _ = policy["verify_plugin"](slot, approval)
        reservation = private_json(logical / HELD_RESERVATION)
        if (approval["original_slot"] != 3 or approval["destination"] != slot.name
                or private_json(slot / HELD_RESERVATION) != reservation
                or private_json(slot / "detached-reassignment-launch.json") != reservation
                or any(type(reservation.get(key)) is not type(approval[key])
                       or reservation[key] != approval[key] for key in policy["FIELDS"])
                or not KEY.fullmatch(reservation["held_launch_sha256"])
                or reservation["successor_head"] != approval["checkpoint"]
                or not KEY.fullmatch(reservation["original_claim"])
                or any(os.path.lexists(path / COORDINATOR_RESERVATION) for path in (logical, slot))):
            raise ValueError("held alias reservations differ from the exact authorization")
        loop, work = slot / "loop", slot / "work"
        if any(path.resolve(strict=True) != path or not path.is_dir() for path in (logical, loop, work)):
            raise ValueError("held alias checkout or loop is not canonical")
        evidence, bound, receipt = reservation_local(
            logical, reservation, loop, work, select_identity, guardian, time.time,
            git_dir=Path(approval["worktree"]),
        )
        binding = evidence["binding"]
        if (binding["ticket"] == reservation["ticket"] or binding["generation"] == reservation["generation"]
                or binding["claim"] == reservation["original_claim"]
                or evidence["process"][2]["executable"] != executable):
            raise ValueError("held alias does not have a distinct bound worker")
        evidence["provider"] = held_alias_process(evidence, bound, receipt, pool, slot, approval, home, plugin)
        evidence["approval"] = approval
        return evidence, bound, receipt

    return sample_reservation(local, read_status, time.time)


def reservation_hosts(pool_hosts, path, group):
    loop = path.parents[1]
    return [member for bound, hosts in pool_hosts.items() for member in hosts
            if (bound and loop in Path(bound).parents) or member["group"] == group]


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


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate summary key")
    return fields


def request_status(trace):
    """Get the HTTP status from the request invocation, before any error body."""
    invocation = None
    status = None
    for line in trace.splitlines():
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("command") != ["request"]:
            continue
        kind = event.get("kind")
        if invocation is None and kind == "invocation_start":
            invocation = event.get("invocation_id")
        if not invocation or event.get("invocation_id") != invocation:
            continue
        if kind == "request" and event.get("request_method") == "GET":
            status = event.get("http_status")
        if kind == "invocation":
            return status
    return None


def queue_readback(state, reader, *, binary=QUEUE_CLI, expected_target=DEV):
    """Read the project summary with a single, explicitly selected signer."""
    def unknown(reason):
        return {"state": "unknown", "reason": reason}

    if reader is None:
        return unknown("reader_not_configured")
    if not isinstance(reader, dict) or (reader.get("origin"), reader.get("project")) != expected_target:
        return unknown("reader_configuration")
    profile, key = reader.get("profile"), reader.get("public_key")
    if not (isinstance(profile, str) and PROFILE.fullmatch(profile)
            and isinstance(key, str) and KEY.fullmatch(key)):
        return unknown("reader_configuration")

    selection = ["--origin", reader["origin"], "--project", reader["project"]]
    # Verify the selected signer inside the same target-bound session as the GET.
    # Keep the config values out of the shell program.
    verify_then_read = """
expected=$1
route=$2
shift 2
actual=$("$@" pubkey) || exit 78
[ "$actual" = "$expected" ] || exit 78
exec "$@" --debug request GET "$route"
"""
    args = [binary, *selection, "--profile", profile, "session", "run", "--no-prompt", "--",
            "/bin/sh", "-c", verify_then_read, "queue-summary", key, QUEUE_ROUTE, binary, *selection]
    env = {name: value for name, value in os.environ.items() if not name.startswith(("TIXOLOGY_", "GIT_"))}
    observed_at = time.time()
    try:
        with subprocess.Popen(args, cwd=state, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True) as process:
            try:
                output, errors = process.communicate(timeout=QUEUE_TIMEOUT)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                return unknown("timeout")
            code = process.returncode
    except OSError:
        return unknown("request_failed")
    if code == 78:
        return unknown("signer_unverified")
    status = request_status(errors.decode(errors="replace"))
    if type(status) is not int:
        return unknown("request_failed")
    if status in (401, 403):
        return unknown("permission_denied")
    if status == 404:
        return unknown("endpoint_unavailable")
    if code != 0 or status != 200:
        return unknown("request_failed")
    try:
        summary = json.loads(output, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return unknown("invalid_summary")
    if (not isinstance(summary, dict) or summary.keys() != {"scope", "total", "completed", "remaining"}
            or not valid_queue_counts(summary)):
        return unknown("invalid_summary")
    return dict(summary, source="signed_queue_summary", origin=reader["origin"], project=reader["project"],
                observed_at=observed_at, state="incomplete" if summary["remaining"] else "complete")


def latest_milestone(readiness, assignments):
    """Return the timestamp and digest at the end of one signed chain."""
    sequence = readiness.get("sequence")
    stamp = readiness.get("recorded_at")
    if type(sequence) is not int or type(stamp) is not int:
        return None
    matches = [
        (item, marker, fields[1:])
        for item, marker, fields in assignments
        if fields[:1] == [readiness["turn_id"]]
    ]
    if any(type(item.get("sequence")) is not int for item, _, _ in matches):
        return None
    matches.sort(key=lambda match: match[0]["sequence"])
    milestones, digests = set(), set()
    for item, marker, fields in matches:
        if not milestones:
            if marker != "MILESTONE" or len(fields) != 2:
                return None
        else:
            if marker != "MILESTONE-NEXT" or len(fields) != 3 or fields[0] != str(sequence):
                return None
            fields = fields[1:]
        milestone, digest = fields
        next_sequence, next_stamp = item["sequence"], item.get("recorded_at")
        if (next_sequence <= sequence or type(next_stamp) is not int or next_stamp < stamp
                or not TICKET.fullmatch(milestone) or not KEY.fullmatch(digest)
                or milestone in milestones or digest in digests):
            return None
        milestones.add(milestone)
        digests.add(digest)
        sequence, stamp = next_sequence, next_stamp
    return (stamp, digest) if milestones else None


def waiting_for_review(read, binding, since, *, authority=None, activity=None, now=None):
    """Check the exact current structured readiness and the legacy signed marker."""
    cursor = 0
    readiness = None
    legacy = False
    assignments = []
    for _ in range(10):
        page = read("comments", binding["ticket"], "--after", str(cursor))
        if not isinstance(page["updates"], list):
            raise ValueError("invalid signed comments")
        for item in page["updates"]:
            if item.get("task_id") != binding["ticket"]:
                continue
            if (isinstance(authority, str) and KEY.fullmatch(authority) and item.get("owner") == authority
                    and authority != binding["signer"] and item.get("kind") == "comment"):
                for line in (item.get("comment") or "").splitlines():
                    fields = line.split()
                    if len(fields) >= 2 and fields[0] == "HOURLY" and fields[1] in {"MILESTONE", "MILESTONE-NEXT"}:
                        assignments.append((item, fields[1], fields[2:]))
            if item.get("owner") != binding["signer"]:
                continue
            if ((item.get("review_ready") or {}).get("generation") == binding["generation"]
                    and item.get("claim_id") == binding["claim"]):
                readiness = item
            if (item.get("kind") == "comment" and type(item.get("recorded_at")) is int
                    and item["recorded_at"] >= since
                    and re.match(r"^READY FOR REVIEW(?:\s|$)", item.get("comment") or "")):
                legacy = True
        end = page["next_cursor"]
        if end is None:
            break
        if type(end) is not int or end <= cursor:
            raise ValueError("invalid comments cursor")
        cursor = end
    else:
        raise ValueError("signed comments coverage incomplete")
    if readiness is None:
        return legacy
    readiness_id = readiness["turn_id"]
    if not re.fullmatch(r"review-ready:[a-f0-9]{64}", readiness_id):
        raise ValueError("invalid review readiness ID")
    receipt = read("request", "GET", f"/tasks/{binding['ticket']}/review-readiness/{readiness_id}")
    if (receipt["task_id"], receipt["owner"], receipt["claim_id"], receipt["generation"],
            receipt["turn_id"]) != (binding["ticket"], binding["signer"], binding["claim"],
                                    binding["generation"], readiness_id):
        raise ValueError("review readiness mismatch")
    if receipt.get("current") is not True:
        raise ValueError("review readiness changed")
    disposition = receipt["disposition"]
    if disposition is not None:
        return disposition.get("decision") != "changes_requested"
    if legacy or not activity or now is None:
        return True
    milestone = latest_milestone(readiness, assignments)
    if milestone is None:
        return True
    stamp, digest = milestone
    started, finished = activity.get("test_started_at"), activity.get("command_at")
    return not (
        type(started) in (int, float) and type(finished) in (int, float)
        and max(stamp + 1, since, now - COMMAND_WINDOW) <= started <= finished <= now
        and activity.get("test_sha256") == digest
    )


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

    def signed_settlement(self, read, signed, binding, *, path=None):
        binding = binding_summary(binding)
        ticket = binding["ticket"]
        if signed["id"] != ticket:
            return None
        status = signed["status"]
        completion_kind = None
        if status == "completed":
            revision = read("request", "GET", f"/tasks/{ticket}/revision/effective") or {}
            completion = revision.get("completion")
            task = revision.get("task")
            if (isinstance(task, dict) and task.get("id") == ticket and isinstance(completion, dict)
                    and KEY.fullmatch(completion.get("owner") or "")
                    and KEY.fullmatch(completion.get("generation") or "")):
                if completion["generation"] != binding["generation"]:
                    completion_kind = "successor_completed"
                elif completion["owner"] == binding["signer"]:
                    completion_kind = "completed"

        exact = binding
        try:
            if path is not None:
                armed = self.guardian.armed(path, binding)
                if armed:
                    exact = {**binding, "operation_id": armed["operation_id"], "revision": armed["revision"]}
            release = self.guardian.signed_release(exact, lambda route: read("request", "GET", route))
        except OBSERVATION_ERRORS:
            if completion_kind is None:
                raise
            release = None
        if completion_kind:
            return {**binding, "kind": completion_kind}
        if (release and release.get("task_id") == ticket and release.get("claim_id") == binding["claim"]
                and release.get("owner") == binding["signer"] and release.get("generation") == binding["generation"]):
            kind = "released"
            if status == "held" and release["state"] == "held" and self.human_block(read, binding):
                kind = "human_blocked"
            return {**binding, "kind": kind}
        if (status == "claimed" and KEY.fullmatch(signed.get("claimant") or "")
                and KEY.fullmatch(signed.get("generation") or "") and signed["generation"] != binding["generation"]
                and type(signed.get("expires_at")) is int
                and signed["expires_at"] > time.time()):
            return {**binding, "kind": "successor_claimed"}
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

    def activity(self, read, host, actual, binding, slot, retained=None):
        activity = None
        worktree = retained or (slot / "work").resolve()
        enrolled = None
        try:
            enrolled = enrolled_checkout(slot.name, binding)
        except OBSERVATION_ERRORS:
            pass
        signature = Path(actual["binding"]).parent / "context.started"
        # A new process can reopen a transcript. Its birth and current claim
        # must bound every observation, including when work began.
        birth = host["birth"]
        if signature.is_file():
            birth = max(birth, signature.stat().st_mtime)
        try:
            trace = open_transcript(host["pid"], actual.get("home"))
            if trace:
                activity = transcript_activity(trace, worktree, birth, time.time(), enrolled)
        except OBSERVATION_ERRORS:
            pass
        if activity is None and retained is None:
            try:
                trace = slot_transcript(host, actual.get("home"), slot / "events.jsonl", worktree, time.time())
                if trace:
                    activity = transcript_activity(trace, worktree, birth, time.time(), enrolled)
            except OBSERVATION_ERRORS:
                pass
        run_id = actual.get("run")
        if not run_id or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            return activity
        try:
            worktree_id = worktree_activity_id(worktree)
            if actual.get("worktree") != worktree_id:
                return activity
            route = f"/tasks/{binding['ticket']}/actions?run_id={run_id}&limit=100"
            page = read("request", "GET", route)
            events, cursors = [], set()
            for _ in range(10):
                if not isinstance(page["actions"], list) or type(page["has_more"]) is not bool:
                    break
                events.extend(page["actions"])
                if not page["has_more"]:
                    signed = signed_command_activity(events, binding, run_id, worktree_id, birth, time.time())
                    if signed and (activity is None or signed["command_at"] > activity["command_at"]):
                        activity = signed
                    break
                cursor = page["next_cursor"]
                if not re.fullmatch(r"[a-f0-9]{32}", cursor) or cursor in cursors:
                    break
                cursors.add(cursor)
                page = read("request", "GET", route + f"&after={cursor}")
        except OBSERVATION_ERRORS:
            pass
        return activity

    def observe_slot(self, number, pool_hosts, previous, pending):
        slot = self.root / f"slot-{number}"
        row = dict(slot=slot.name, host_pids=[], last_worker_event_age_seconds=None, ready=None, host_state="unknown")
        settled = []
        if not slot.is_dir():
            row["host_state"] = "missing"
            return row, settled
        try:
            identity = self.guardian.selected(slot, number)
            row["owner"] = identity["public_key"]
            if not KEY.fullmatch(row["owner"]):
                raise ValueError("invalid slot owner")
            self.check_signer(identity)
            read = lambda *args: self.guardian.signed_command(identity, *args)
            row["ready"] = eligible_queue(read)
            ledger = read_json(slot / "guardian-slot.json", {})
            try:
                broker_pid = int((slot / "supervisor.pid").read_text())
            except (ValueError, OSError):
                (slot / COORDINATOR_RESERVATION).lstat()
                broker_pid = None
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
            retained = {exact_binding(binding): (path, binding) for path, binding, _ in reversed(known)}
            historical = {exact_binding(binding): binding for binding in pending}
            missing = historical.keys() - retained.keys()
            for path in reversed(paths):
                if not missing:
                    break
                if path in candidates:
                    continue
                try:
                    old = binding_summary(read_json(path))
                except OBSERVATION_ERRORS:
                    continue
                key = exact_binding(old)
                if key in missing:
                    retained[key] = (path, old)
                    missing.remove(key)
            for key in dict.fromkeys((*historical, *retained)):
                path, binding = retained[key] if key in retained else (None, historical[key])
                ticket = binding["ticket"]
                if ticket not in status_cache:
                    status_cache[ticket] = self.signed_status(read, ticket)
                current_status = status_cache[ticket]
                receipt = self.signed_settlement(read, current_status, binding, path=path)
                if receipt:
                    settled.append(receipt)
                if current_status["status"] in {"awaiting_review", "reviewing", "held", "accepted"} and (
                    not receipt or receipt["kind"] != "human_blocked"
                ):
                    row.setdefault("outstanding_roles", []).append(binding)
            def reservation_sample():
                return observe_coordinator_reservation(
                    slot, lambda: self.guardian.selected(slot, number), self.guardian,
                    lambda identity, ticket: self.signed_status(
                        lambda *args: self.guardian.signed_command(identity, *args), ticket),
                )

            reservation = reservation_sample()
            if reservation is not None:
                row["ready"] = []
                if not reservation or reservation["binding"]["signer"] != row["owner"]:
                    return row, settled
                return self.observe_reserved(
                    row, reservation, reservation_sample, active, pool_hosts, read, slot,
                ), settled
            if broker_pid is None:
                row["ready"] = []
                return row, settled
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
            row["active_claim"] = bool(observed) or (
                signed["status"] == "claimed" and signed.get("claimant") == binding["signer"]
                and signed.get("generation") == binding["generation"]
            )
            row["human_block"] = any(item["kind"] == "human_blocked" and exact_binding(item) == exact_binding(binding)
                                     for item in settled)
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
            retained = None
            if isinstance(receipt, dict) and path in observed and any(
                    worker["pid"] == receipt.get("pid") for worker in observed[path]
            ) and (signed["status"] == "claimed"
                    and signed.get("claimant") == binding["signer"] == row["owner"]
                    and signed.get("generation") == binding["generation"]
                    and type(signed.get("expires_at")) is int and signed["expires_at"] > time.time()):
                retained = retained_broker(slot, binding, path, processes, receipt,
                                           identity, self.guardian, time.time())
            selected_broker = retained[0]["pid"] if retained else broker_pid
            row["host_state"], host, actual = verify_host(
                processes, selected_broker, receipt, binding, str(path), command_environment,
                self.executable, os.getuid(),
                previous.get("host") if previous.get("binding") == binding else None, time.time())
            if host:
                args, _ = process_arguments(selected_broker)
                native_launchers = {str(self.root / script) for script in ("launch.py", "recover-slot.py")}
                pairs = set(zip(args, args[1:]))
                scoped = (any((launcher, str(number)) in pairs for launcher in native_launchers)
                          and {("--origin", DEV[0]), ("--project", DEV[1]), ("session", "run")} <= pairs
                          and tuple(self.guardian.scoped_selector(identity)) in pairs and "--no-prompt" in args)
                if not scoped and not retained:
                    row["host_state"] = "unknown"
                    return row, settled
                activity = self.activity(read, host, actual, binding, slot,
                                         retained=retained[1] if retained else None)
                if activity:
                    row.update(command_at=activity["command_at"], operation=activity["operation"])
                    authority = self.config.get("milestone_assignment_author")
                    if waiting_for_review(read, binding, host["birth"],
                                          authority=authority,
                                          activity=activity, now=time.time()):
                        row["role_work"] = "claim_review_pending"
                # Re-read both the signed claim and the process after collecting
                # activity. Avoid certifying a process that changed during a read.
                signed = self.signed_status(read, binding["ticket"])
                row.update(signed=signed, status=signed["status"], lease_expires=signed.get("expires_at"),
                           same_generation=signed.get("generation") == binding["generation"])
                if (process_info(host["pid"]) != host or command_environment(host["pid"]) != actual
                        or binding_summary(read_json(path)) != binding
                        or int((slot / "supervisor.pid").read_text()) != broker_pid
                        or retained is not None and (
                            signed["status"] != "claimed" or signed.get("claimant") != binding["signer"]
                            or signed.get("generation") != binding["generation"]
                            or signed.get("expires_at", 0) <= time.time()
                            or process_info(selected_broker) != retained[0]
                            or not retained_receipt_unchanged(receipt_path, receipt)
                            or retained_broker(slot, binding, path, processes, receipt,
                                               identity, self.guardian, time.time()) != retained
                        )):
                    row["host_state"] = "unknown"
                else:
                    age = int(time.time() - row["command_at"]) if activity else None
                    row.update(retained_checkout=retained is not None, host=host, host_pids=[str(host["pid"])], last_worker_event_age_seconds=age)
            elif observed and row["host_state"] == "dead":
                row["host_state"] = "unbound"
        except OBSERVATION_ERRORS as error:
            row.update(scope_verified=False, status_error=type(error).__name__)
        return row, settled

    def observe_reserved(self, row, evidence, resample, active, pool_hosts, read, slot):
        binding, host, path = (evidence[key] for key in ("binding", "host", "path"))
        group = evidence["broker"]["group"]
        members = reservation_hosts(pool_hosts, path, group)
        if active or members != [host] or pool_hosts.get(str(path)) != [host]:
            row["other_active"] = [item[1]["ticket"] for item in active] or ["unbound"]
            return row
        checkout = evidence["checkout"]
        activity = self.activity(read, host, evidence["actual"], binding, slot, retained=checkout)
        if activity:
            authority = self.config.get("milestone_assignment_author")
            pending = waiting_for_review(read, binding, host["birth"], authority=authority,
                                         activity=activity, now=time.time())
        current = resample()
        if not current or any(current[key] != value for key, value in evidence.items() if key != "signed"):
            return row
        signed = current["signed"]
        row.update(scope_verified=True, active_claim=True, same_generation=True,
                   binding=binding, ticket=binding["ticket"], signed=signed, status="claimed",
                   lease_expires=signed["expires_at"], retained_checkout=True, host_state="live",
                   host=host, host_pids=[str(host["pid"])], last_worker_event_age_seconds=(
                       max(0, int(time.time() - activity["command_at"])) if activity else None))
        if activity:
            row.update(command_at=activity["command_at"], operation=activity["operation"])
            if pending:
                row["role_work"] = "claim_review_pending"
        return row

    def observe_held_alias(self, ordinary, pool_hosts, previous):
        logical = self.root / HELD_LOGICAL_SLOT
        if not os.path.lexists(logical / HELD_RESERVATION):
            return ordinary
        slot = self.root / HELD_PHYSICAL_SLOT
        row = dict(ordinary, scope_verified=False, host_state="unknown")
        try:
            reservation = private_json(logical / HELD_RESERVATION)
            if reservation["destination"] != slot.name:
                return ordinary
            if (ordinary.get("other_active") or ordinary.get("active_claim", bool(ordinary.get("binding")))
                    or not ordinary.get("scope_verified") or ordinary["host_state"] not in {"idle", "dead"}):
                return row
            def select():
                return self.guardian.selected(slot, 6)

            identity = select()
            if identity["public_key"] != ordinary["owner"]:
                return row
            self.check_signer(identity)
            read = lambda *args: self.guardian.signed_command(identity, *args)

            def no_logical_host(hosts):
                try:
                    group = int((logical / "supervisor.pid").read_text())
                except FileNotFoundError:
                    group = None
                return not any((path and logical in Path(path).parents) or member["group"] == group
                               for path, members in hosts.items() for member in members)

            def resample():
                return observe_held_reservation(
                    self.root, select, self.guardian,
                    lambda selected, ticket: self.signed_status(
                        lambda *args: self.guardian.signed_command(selected, *args), ticket),
                    self.executable,
                )

            if not no_logical_host(pool_hosts):
                return row
            evidence = resample()
            if not evidence or evidence["binding"]["signer"] != identity["public_key"]:
                return row
            old_host = previous.get("host") or {}
            host = evidence["host"]
            if old_host.get("pid") == host["pid"] and old_host.get("birth") != host["birth"]:
                return row
            candidate = dict(slot=logical.name, physical_slot=slot.name, owner=identity["public_key"],
                             ready=eligible_queue(read), host_state="unknown", host_pids=[],
                             last_worker_event_age_seconds=None,
                             outstanding_roles=ordinary.get("outstanding_roles", []))
            candidate = self.observe_reserved(candidate, evidence, resample, [], pool_hosts, read, logical)
            if candidate["host_state"] != "live":
                return row
            fresh = self.hosts()
            path = evidence["path"]
            if (no_logical_host(fresh) and reservation_hosts(fresh, path, host["group"]) == [host]
                    and fresh.get(str(path)) == [host] and select() == identity):
                return candidate
        except OBSERVATION_ERRORS:
            pass
        return row

    def retained_occupied(self, number, binding_path):
        slot = self.root / f"slot-{number}"
        bound = binding_summary(read_json(binding_path))
        if not enrolled_checkout(slot.name, bound):
            return False
        hosts = self.hosts()
        row, _ = self.observe_slot(number, hosts, {}, [])
        if (row.get("retained_checkout") is True and row.get("host_state") == "live"
                and row.get("binding") == bound and not row.get("other_active")):
            return True
        if (row.get("scope_verified") is True and row.get("binding") == bound
                and row.get("host_state") == "dead" and not row.get("other_active")
                and not hosts.get(str(binding_path)) and not hosts.get("")):
            return False
        return None

    def hosts(self):
        hosts = {}
        for pid in process_ids("codex"):
            try:
                proc = process_info(pid)
            except OSError:
                # Missing executable metadata cannot certify a host. Keep its
                # group so the owning slot reports any unverified member.
                try:
                    group = os.getpgid(pid)
                except ProcessLookupError:
                    continue
                hosts.setdefault("", []).append({"pid": pid, "group": group})
                continue
            if not proc or proc["uid"] != os.getuid():
                continue
            try:
                path = command_environment(pid).get("binding")
            except OBSERVATION_ERRORS:
                path = None
            hosts.setdefault(path or "", []).append(proc)
        return hosts

    def roles(self):
        """Summarize both signed queue pages for each verified role."""
        role_issues = []
        role_queues = []
        for role in self.config.get("approval_roles", ["implementation", "operations", "ontology", "tix"]):
            try:
                if not TICKET.fullmatch(role):
                    raise ValueError("invalid role")
                path = self.root / "review" / role
                identity = dict(read_json(path / "identity.json"), pointer=str(path / "identity.json"), detached=True)
                self.check_signer(identity)
                approvals = self.guardian.signed_command(identity, "approvals", "list")
                detached = self.guardian.signed_command(identity, "request", "GET", "/tasks/detached-review/queue")
                summaries = []
                for queue, rows, cursor in (
                    ("approvals", approvals["proposals"], approvals["next"]),
                    ("detached_review", detached["reviews"], detached["next"]),
                ):
                    if (not isinstance(rows, list) or len(rows) > ROLE_QUEUE_LIMITS[queue]
                            or any(not isinstance(row, dict) for row in rows)
                            or cursor is not None and (not isinstance(cursor, str) or not cursor)):
                        raise ValueError("invalid role queue")
                    summaries.append(dict(role=role, queue=queue, visible_count=len(rows), has_more=cursor is not None))
                role_queues.extend(summaries)
            except OBSERVATION_ERRORS:
                role_issues.append(role)
        return role_issues, role_queues

    def observe(self):
        capacity = self.config.get("builder_capacity", BUILDER_CAPACITY)
        if type(capacity) is not int or capacity < 1:
            raise ValueError("invalid builder capacity")
        roster = [f"slot-{number}" for number in range(1, capacity + 1)]
        previous = {row["slot"]: row for row in read_json(self.state / "observed-post.json", {"slots": []})["slots"]}
        issues = read_json(self.state / "latest-check.json", {}).get("issues", [])
        reader = self.config.get("queue_reader")
        try:
            hosts = self.hosts()
        except OBSERVATION_ERRORS:
            queue = queue_readback(self.state, reader)
            now = time.time()
            return dict(sampled_at=now, utc=utc(now), configured_slots=roster, slots=[],
                        role_issues=["pool_process_scan"], role_queues=[], queue=queue)
        with ThreadPoolExecutor(max_workers=4) as executor:
            role_observation = executor.submit(self.roles)
            futures = [executor.submit(
                self.observe_slot, number, hosts, previous.get(slot, {}),
                [item["binding"] for item in issues if item["slot"] == slot and exact_binding(item.get("binding"))],
            ) for number, slot in enumerate(roster, 1)]
            rows, receipts = zip(*(future.result() for future in futures))
            role_issues, role_queues = role_observation.result()
        queue = queue_readback(self.state, reader)
        rows = list(rows)
        if capacity == 5:
            index = roster.index(HELD_LOGICAL_SLOT)
            rows[index] = self.observe_held_alias(rows[index], hosts, previous.get(HELD_LOGICAL_SLOT, {}))
        for row in rows:
            duplicates = any(len(pids) > 1 for path, pids in hosts.items()
                             if self.root / row["slot"] in Path(path).parents)
            if duplicates:
                row["other_active"] = [row.get("ticket", "unbound")]
            if row.get("host_state") == "live":
                try:
                    if process_info(row["host"]["pid"]) != row["host"]:
                        row["host_state"] = "unknown"
                except OBSERVATION_ERRORS:
                    row["host_state"] = "unknown"
        now = time.time()
        return dict(sampled_at=now, utc=utc(now), configured_slots=roster, slots=rows,
                    settled=sum(receipts, []), role_issues=role_issues, role_queues=role_queues, queue=queue)
