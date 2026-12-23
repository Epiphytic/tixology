"""References for immutable Codex releases. The launcher can embed this module."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile
from time import monotonic
from urllib.parse import urlsplit
import uuid

SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"[a-f0-9]{64}")
REFERENCE = re.compile(r"[a-f0-9]{32}")
SESSION = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
SEGMENT = re.compile(r"[a-zA-Z0-9_.-]+")
PROJECT = re.compile(r"[a-zA-Z0-9_-]{1,128}")
RELEASE_RECORD = {"format", "status", "tag", "commit", "plugin_version", "bundle_sha256",
                  "candidate", "marketplace"}
SELECTION_RECORD = {"format", "reference", "home", "scope", "commit", "manifest_sha256"}
MAX_REGISTRY = 2 * 1024 * 1024
MAX_BUNDLE = 16 * 1024 * 1024
MAX_INSPECTIONS = 128
INSPECTION_WINDOW = 1.0


@dataclass(frozen=True)
class LaunchSelection:
    receipt: dict
    options: tuple
    plugin_id: str
    hook_path: Path
    reference: str
    pending: bool = False


def matches(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def directory(path, private=False):
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if (not path.is_absolute() or path.resolve(strict=True) != path
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or mode & 0o022 or (private and mode != 0o700)):
        raise ValueError("release path must be a canonical owner-controlled directory")


def file_bytes(path, mode, limit, *, native_cache=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        actual = stat.S_IMODE(info.st_mode)
        # Native installation can mask group/other permissions. Keep owner
        # permissions exact and never allow additional bits or relax staging.
        masked = native_cache and actual & 0o700 == mode & 0o700 and not actual & ~mode
        if (not stat.S_ISREG(info.st_mode) or (actual != mode and not masked)
                or info.st_uid != os.getuid() or info.st_size > limit):
            raise ValueError("invalid managed release file")
        data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError("managed release file exceeds its limit")
        return data


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked(home):
    home = Path(home)
    directory(home)
    state = home / "tixology-releases"
    if not os.path.lexists(state):
        yield None
        return
    directory(state, private=True)
    fd = os.open(state / "stage.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.getuid()):
            raise ValueError("invalid release state lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield state
    finally:
        os.close(fd)


def process_start(pid):
    """Return the UID and start time, empty for a dead process, None if unknown."""
    if type(pid) is not int or pid <= 0:
        return None
    ps = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
    try:
        result = subprocess.run(
            [ps, "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(pid)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return None
    fields = result.stdout.split()
    if result.returncode == 1 and not fields and not result.stderr.strip():
        return ""
    if result.returncode or len(fields) != 7 or not fields[1].isascii() or not fields[1].isdigit():
        return None
    if fields[0].startswith("Z"):
        return ""
    return " ".join(fields[1:])


def process(pid):
    started = process_start(pid)
    if not started or not started.startswith(f"{os.getuid()} "):
        raise ValueError("cannot verify managed release process identity")
    return {"pid": pid, "start": started}


def valid_process(row):
    return (isinstance(row, dict) and set(row) == {"pid", "start"}
            and type(row["pid"]) is int and row["pid"] > 0
            and isinstance(row["start"], str) and row["start"].startswith(f"{os.getuid()} ")
            and len(row["start"]) <= 128)


def scope_fields(scope):
    return (isinstance(scope, dict) and set(scope) == {"origin", "project", "signer", "workspace"}
            and matches(PROJECT, scope["project"]) and matches(DIGEST, scope["signer"])
            and isinstance(scope["workspace"], str) and len(scope["workspace"]) <= 4096
            and Path(scope["workspace"]).is_absolute()
            and isinstance(scope["origin"], str) and len(scope["origin"]) <= 1024)


def check_scope(scope):
    if not scope_fields(scope):
        raise ValueError("invalid managed release launch scope")
    origin = urlsplit(scope["origin"])
    if (origin.geturl() != scope["origin"] or not origin.hostname or origin.username is not None
            or origin.path or origin.query or origin.fragment
            or (origin.scheme != "https" and not (origin.scheme == "http"
                    and origin.hostname in ("127.0.0.1", "localhost", "::1")))):
        raise ValueError("invalid managed release origin")
    workspace = Path(scope["workspace"])
    if str(workspace) != scope["workspace"] or not workspace.is_dir() or workspace.resolve(strict=True) != workspace:
        raise ValueError("managed release workspace must be canonical")


def selection_record(row, home):
    return (isinstance(row, dict) and set(row) == SELECTION_RECORD and row["format"] == 1
            and row["home"] == str(home) and matches(REFERENCE, row["reference"])
            and matches(SHA, row["commit"]) and matches(DIGEST, row["manifest_sha256"])
            and scope_fields(row["scope"]))


def registry(state):
    blank = {"format": 1, "active": None, "previous": None, "rejected": [], "refs": {}, "sessions": {}}
    try:
        value = json.loads(file_bytes(state / "registry.json", 0o600, MAX_REGISTRY))
    except FileNotFoundError:
        return blank
    if (not isinstance(value, dict) or set(value) != set(blank) or value["format"] != 1
            or any(value[key] is not None and not matches(SHA, value[key]) for key in ("active", "previous"))
            or not isinstance(value["rejected"], list) or any(not matches(SHA, sha) for sha in value["rejected"])
            or not isinstance(value["refs"], dict) or not isinstance(value["sessions"], dict)):
        raise ValueError("invalid managed release registry")
    for key, row in value["refs"].items():
        if (not isinstance(row, dict) or set(row) != {"receipt", "launcher", "host", "retained"}
                or not selection_record(row["receipt"], state.parent) or row["receipt"]["reference"] != key
                or not valid_process(row["launcher"]) or type(row["retained"]) is not bool
                or (row["host"] is not None and not valid_process(row["host"]))):
            raise ValueError("invalid managed release reference")
    if any(not matches(SESSION, session) or not matches(REFERENCE, key) or key not in value["refs"]
           for session, key in value["sessions"].items()):
        raise ValueError("invalid managed release session")
    return value


def write_registry(state, value):
    data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(data) > MAX_REGISTRY:
        raise ValueError("managed release registry is full")
    fd, temp = tempfile.mkstemp(prefix=".registry-", dir=state)
    try:
        with os.fdopen(fd, "wb") as target:
            os.fchmod(target.fileno(), 0o600)
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temp, state / "registry.json")
        sync_directory(state)
    finally:
        Path(temp).unlink(missing_ok=True)


def alias(sha):
    return "tixology-release-" + sha[:12]


def release_record(row, pinned=False):
    return (isinstance(row, dict) and set(row) == (RELEASE_RECORD | {"manifest_sha256", "marketplace_sha256"}
                                                   if pinned else RELEASE_RECORD)
            and row["format"] == 1 and row["status"] == "pending" and matches(SHA, row["commit"])
            and row["candidate"] == "release-" + row["commit"] and row["marketplace"] == alias(row["commit"])
            and isinstance(row["tag"], str)
            and ((row["tag"].startswith("v") and matches(VERSION, row["tag"][1:]))
                 or (re.fullmatch(r"local-[a-f0-9]{40}", row["tag"])
                     and hashlib.sha256(row["tag"].encode()).hexdigest()[:40] == row["commit"]))
            and matches(VERSION, row["plugin_version"])
            and matches(DIGEST, row["bundle_sha256"])
            and (not pinned or all(matches(DIGEST, row[key]) for key in ("manifest_sha256", "marketplace_sha256"))))


def pending(state, rejected=()):
    local = read_pending(state, "local.json")
    if local and local["commit"] not in rejected:
        return local
    return read_pending(state, "pending.json") or local


def read_pending(state, name):
    try:
        row = json.loads(file_bytes(state / name, 0o600, 4096))
    except FileNotFoundError:
        return None
    if not release_record(row) or (name == "local.json") != row["tag"].startswith("local-"):
        raise ValueError("invalid pending release")
    return row


def anchor(state, sha):
    row = json.loads(file_bytes(state / f"release-{sha}.json", 0o600, 4096))
    if not release_record(row, pinned=True) or row["commit"] != sha:
        raise ValueError("invalid staged release anchor")
    return row


def approved_path(name):
    path = PurePosixPath(name)
    return (bool(path.parts) and str(path) == name and not path.is_absolute()
            and all(part not in (".", "..") and matches(SEGMENT, part) for part in path.parts))


def raise_walk_error(error):
    raise error


def inventory(root, files, *, native_cache=False):
    expected = {str(parent) for name in files for parent in PurePosixPath(name).parents
                if parent != PurePosixPath(".")}
    count = 0
    total = 0
    for current, directories, entries in os.walk(root, onerror=raise_walk_error):
        current = Path(current)
        for name in directories:
            path = current / name
            directory(path)
            relative = path.relative_to(root).as_posix()
            if native_cache and name == "__pycache__":
                continue
            if relative not in expected:
                raise ValueError("staged release has an extra directory")
            expected.remove(relative)
        for name in entries:
            path = current / name
            if native_cache and current.name == "__pycache__" and path.suffix == ".pyc" and not path.is_symlink():
                continue
            record = files.get(path.relative_to(root).as_posix())
            if not record:
                raise ValueError("staged release has an extra file")
            data = file_bytes(path, record["mode"], MAX_BUNDLE - total, native_cache=native_cache)
            if hashlib.sha256(data).hexdigest() != record["sha256"]:
                raise ValueError("staged release file differs from its digest")
            total += len(data)
            count += 1
    if expected or count != len(files):
        raise ValueError("staged release inventory is incomplete")


def verify(state, row, codex_version=None):
    root = state / row["candidate"]
    directory(root, private=True)
    raw = file_bytes(root / "manifest.json", 0o600, MAX_BUNDLE)
    if hashlib.sha256(raw).hexdigest() != row["manifest_sha256"]:
        raise ValueError("staged release manifest differs from its digest anchor")
    manifest = json.loads(raw)
    if (not isinstance(manifest, dict) or manifest.keys() !=
            {"format", "tag", "commit", "plugin_version", "codex_versions", "files"}
            or manifest["format"] != 1 or any(manifest[key] != row[key] for key in ("tag", "commit", "plugin_version"))
            or not isinstance(manifest["codex_versions"], list)
            or not all(matches(VERSION, version) for version in manifest["codex_versions"])
            or (codex_version is not None and codex_version not in manifest["codex_versions"])
            or not isinstance(manifest["files"], dict) or len(manifest["files"]) > 512
            or not {"plugin.json", "hooks/hooks.json"} <= manifest["files"].keys()):
        raise ValueError("staged release manifest or compatible Codex version is invalid")
    files = {"manifest.json": {"mode": 0o600, "sha256": row["manifest_sha256"]},
             ".agents/plugins/marketplace.json": {"mode": 0o644, "sha256": row["marketplace_sha256"]}}
    for name, record in manifest["files"].items():
        if (not approved_path(name) or not isinstance(record, dict) or record.keys() != {"mode", "sha256"}
                or record["mode"] not in (0o644, 0o755) or not matches(DIGEST, record["sha256"])):
            raise ValueError("staged release has an invalid inventory entry")
        files["integrations/agent-turn/" + name] = record
    inventory(root, files)
    return root, manifest["files"]


HOOK_MARKETPLACE = json.dumps({
    "name": "tixology",
    "plugins": [{"name": "agent-turn", "source": {"source": "local", "path": "./integrations/agent-turn"},
                 "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"}}],
}, sort_keys=True).encode()


def verify_hook_copy(root, row):
    verify(root.parent, dict(row, candidate=root.name,
                             marketplace_sha256=hashlib.sha256(HOOK_MARKETPLACE).hexdigest()))


def hook_marketplace(home, source):
    """Only a stable, verified Tix copy can follow releases from a local marketplace."""
    if set(source) != {"source_type", "source"} or source["source_type"] != "local":
        return False
    state = home / "tixology-releases"
    path = Path(source["source"])
    sha = path.name.removeprefix("hook-marketplace-")
    if not matches(SHA, sha) or source["source"] != str(state / ("hook-marketplace-" + sha)):
        return False
    directory(state, private=True)
    row = anchor(state, sha)
    if not row["tag"].startswith("v") or sha in registry(state)["rejected"]:
        return False
    verify_hook_copy(path, row)
    return True


def cache_paths(state, row):
    return (state / "native-cache" / row["commit"],
            state.parent / "plugins/cache" / row["marketplace"])


def exact_link(path, target):
    return path.is_symlink() and os.readlink(path) == str(target)


def runtime_layout(row, files):
    package = f"cache/agent-turn/{row['plugin_version']}"
    metadata = (json.dumps({
        "name": row["marketplace"],
        "plugins": [{"name": "agent-turn", "source": {"source": "local", "path": "./" + package},
                     "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"}}],
    }, sort_keys=True) + "\n").encode()
    inventory_files = {f"{package}/{path}": record for path, record in files.items()}
    inventory_files[".agents/plugins/marketplace.json"] = {
        "mode": 0o600, "sha256": hashlib.sha256(metadata).hexdigest(),
    }
    return package, metadata, inventory_files


def add_cache(state, root, row, files):
    cache, link = cache_paths(state, row)
    for path in (cache.parent, link.parent.parent, link.parent):
        path.mkdir(mode=0o700, exist_ok=True)
        directory(path)
    package, metadata, expected = runtime_layout(row, files)
    if not os.path.lexists(cache):
        with tempfile.TemporaryDirectory(prefix=".cache-", dir=cache.parent) as temp:
            child = Path(temp) / "candidate"
            child.mkdir(mode=0o700)
            destination = child / package
            destination.parent.parent.mkdir(mode=0o700)
            destination.parent.mkdir(mode=0o700)
            shutil.copytree(root / "integrations/agent-turn", destination, symlinks=True)
            descriptor = child / ".agents/plugins/marketplace.json"
            descriptor.parent.parent.mkdir(mode=0o700)
            descriptor.parent.mkdir(mode=0o700)
            fd = os.open(descriptor, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(metadata)
            inventory(child, expected)
            for current, _, names in os.walk(child, topdown=False, onerror=raise_walk_error):
                for name in names:
                    with (Path(current) / name).open("rb") as source:
                        os.fsync(source.fileno())
                sync_directory(Path(current))
            os.rename(child, cache)
            sync_directory(cache.parent)
    directory(cache, private=True)
    inventory(cache, expected)
    target = cache / "cache"
    if not os.path.lexists(link):
        link.symlink_to(target, target_is_directory=True)
        sync_directory(link.parent)
    if not exact_link(link, target):
        raise ValueError("foreign Codex marketplace alias")
    return cache, cache / package / "hooks/hooks.json"


def get_reference(value, reference):
    if not matches(REFERENCE, reference) or reference not in value["refs"]:
        raise ValueError("unrecognized managed release reference")
    return value["refs"][reference]


def reserve(codex_home, *, scope, codex_version, resume=None, follow=False, pin=None):
    """Reverify the release and publish a durable reference before native startup."""
    check_scope(scope)
    if not matches(VERSION, codex_version):
        raise ValueError("invalid Codex version")
    with locked(codex_home) as state:
        if state is None:
            if resume is not None or pin is not None:
                raise ValueError("managed release pin state is unavailable")
            return None
        value = registry(state)
        staged = pending(state, value["rejected"])
        if resume is not None:
            if not selection_record(resume, state.parent) or resume["scope"] != scope:
                raise ValueError("managed release receipt scope does not match this launch")
            if get_reference(value, resume["reference"])["receipt"] != resume:
                raise ValueError("managed release receipt does not match its reference")
            if resume["manifest_sha256"] != anchor(state, resume["commit"])["manifest_sha256"]:
                raise ValueError("managed release receipt pin differs from its digest anchor")
        if pin is not None:
            if resume is not None or follow or not isinstance(pin, str):
                raise ValueError("release pin requires a fresh launch")
            sha, _, digest = pin.partition(":")
            if not matches(SHA, sha) or not matches(DIGEST, digest):
                raise ValueError("expected a commit:manifest_sha256 release pin")
            try:
                pinned = anchor(state, sha)
            except FileNotFoundError:
                raise ValueError("release pin is not installed") from None
            if pinned["manifest_sha256"] != digest:
                raise ValueError("release pin differs from its digest anchor")
        elif resume is not None and not follow:
            sha = resume["commit"]
        else:
            sha = staged["commit"] if staged and staged["commit"] not in value["rejected"] else value["active"]
        if sha is None and staged is None:
            return None
        if sha is None or sha in value["rejected"]:
            raise ValueError("managed release is rejected and no usable rollback is selected")
        row = anchor(state, sha)
        if staged and staged["commit"] == sha and any(row[key] != staged[key] for key in RELEASE_RECORD):
            raise ValueError("pending release differs from its digest anchor")
        root, files = verify(state, row, codex_version)
        reference = uuid.uuid4().hex
        receipt = {"format": 1, "reference": reference, "home": str(state.parent), "scope": dict(scope),
                   "commit": sha, "manifest_sha256": row["manifest_sha256"]}
        value["refs"][reference] = {"receipt": receipt, "launcher": process(os.getpid()),
                                     "host": None, "retained": False}
        write_registry(state, value)
        try:
            runtime, hook_path = add_cache(state, root, row, files)
        except (OSError, ValueError):
            del value["refs"][reference]
            write_registry(state, value)
            raise
        marketplace = row["marketplace"]
        plugin_id = f"agent-turn@{marketplace}"
        settings = ("plugins.agent-turn@tixology.enabled=false", f"plugins.{plugin_id}.enabled=true",
                    f"marketplaces.{marketplace}.source={json.dumps(str(runtime))}",
                    f'marketplaces.{marketplace}.source_type="local"')
        options = tuple(item for setting in settings for item in ("-c", setting))
        awaiting_activation = staged is not None and staged["commit"] == sha and value["active"] != sha
        return LaunchSelection(receipt, options, plugin_id, hook_path, reference, awaiting_activation)


def bind(codex_home, reference, pid, *, retained=False):
    """Bind the exact host process before the launcher can lose custody of it."""
    if type(retained) is not bool:
        raise ValueError("invalid retention flag")
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        value = registry(state)
        row = get_reference(value, reference)
        if row["launcher"] != process(os.getpid()):
            raise ValueError("only the reserving launcher can bind the managed host")
        host = process(pid)
        if row["host"] is not None and row["host"] != host:
            raise ValueError("managed release reference already binds a different host")
        row["host"] = host
        row["retained"] |= retained
        write_registry(state, value)


def remember_session(codex_home, reference, session, *, previous=None):
    """Record a native session ID after confirmed startup and retain its release."""
    if not matches(SESSION, session):
        raise ValueError("invalid Codex session ID")
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        value = registry(state)
        row = get_reference(value, reference)
        prior = value["sessions"].get(session)
        if previous and prior not in (previous, reference):
            raise ValueError("Codex session changed during release selection")
        if prior is not None:
            before, after = value["refs"][prior]["receipt"], row["receipt"]
            keys = {"home", "scope"} if previous == prior else SELECTION_RECORD - {"reference"}
            if any(before[key] != after[key] for key in keys):
                raise ValueError("Codex session is already pinned to a different managed release")
            if prior == reference:
                return
        value["sessions"][session] = reference
        write_registry(state, value)


def session_receipt(codex_home, session):
    if not matches(SESSION, session):
        raise ValueError("invalid Codex session ID")
    with locked(codex_home) as state:
        if state is None:
            return None
        value = registry(state)
        reference = value["sessions"].get(session)
        return value["refs"][reference]["receipt"] if reference else None


def managed_link(path):
    return path.is_symlink() and re.fullmatch(r"release-[a-f0-9]{40}", os.readlink(path))


def publish_current(state, value):
    """Mirror the registry while holding stage.lock. Never select a release through this link."""
    link = state / "current"
    existing = None
    if os.path.lexists(link):
        if not managed_link(link):
            raise ValueError("current is not a managed release link")
        existing = os.readlink(link)
    sha = value["active"]
    if sha is None:
        if existing:
            link.unlink()
            sync_directory(state)
        return None
    if sha in value["rejected"]:
        raise ValueError("current release is rejected")
    root, _ = verify(state, anchor(state, sha))
    if existing != root.name:
        temporary = state / (".current-" + uuid.uuid4().hex)
        temporary.symlink_to(root.name, target_is_directory=True)
        try:
            os.replace(temporary, link)
            sync_directory(state)
        finally:
            temporary.unlink(missing_ok=True)
    return str(root)


def repair_current(codex_home):
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        return publish_current(state, registry(state))


def refresh_current(state, value):
    # A mirror failure must never undo a committed rejection or activation.
    try:
        publish_current(state, value)
    except (OSError, ValueError, TypeError) as error:
        import sys
        link = state / "current"
        try:
            if managed_link(link) and os.readlink(link)[8:] in value["rejected"]:
                link.unlink()
                sync_directory(state)
        except OSError as cleanup:
            print(f"tix: Could not remove rejected current link: {cleanup}", file=sys.stderr)
        print(f"tix: Could not refresh current release link: {error}", file=sys.stderr)


def mark_good(codex_home, reference):
    """Promote only the current nonrejected candidate after startup verification."""
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        value = registry(state)
        receipt = get_reference(value, reference)["receipt"]
        sha = receipt["commit"]
        if sha in value["rejected"]:
            raise ValueError("rejected release cannot become active")
        if value["active"] == sha:
            try:
                if exact_link(state / "current", "release-" + sha):
                    return True
            except OSError:
                pass
            refresh_current(state, value)
            return True
        staged = pending(state, value["rejected"])
        if staged is None or staged["commit"] != sha:
            return False
        row = anchor(state, sha)
        if row["manifest_sha256"] != receipt["manifest_sha256"]:
            raise ValueError("managed release pin changed")
        _, files = verify(state, row)
        cache, alias_path = cache_paths(state, row)
        directory(cache, private=True)
        _, _, runtime_files = runtime_layout(row, files)
        inventory(cache, runtime_files)
        if not exact_link(alias_path, cache / "cache"):
            raise ValueError("managed release alias changed")
        value["previous"], value["active"] = value["active"], sha
        write_registry(state, value)
        refresh_current(state, value)
        return True


def reject(codex_home, reference):
    """Block future launches of a failed release and select its previous good pin."""
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        value = registry(state)
        sha = get_reference(value, reference)["receipt"]["commit"]
        if sha in value["rejected"]:
            refresh_current(state, value)
            return
        value["rejected"].append(sha)
        if value["active"] == sha:
            value["active"], value["previous"] = value["previous"], None
        elif value["previous"] == sha:
            value["previous"] = None
        write_registry(state, value)
        refresh_current(state, value)


def process_status(identity):
    started = process_start(identity["pid"])
    if started is None:
        return "unknown"
    return "live" if started == identity["start"] else "exited"


def reference_status(row, session_pin, observed, deadline):
    if row["retained"] or session_pin:
        return "retained handoff or session"
    identity = row["host"] or row["launcher"]
    key = identity["pid"], identity["start"]
    if key not in observed and len(observed) < MAX_INSPECTIONS and monotonic() < deadline:
        observed[key] = process_status(identity)
    result = observed.get(key, "inspection deferred")
    if row["host"] is not None:
        return result
    return "live reservation" if result == "live" else "unknown launch outcome"


def retire(state, row):
    root, files = verify(state, row)
    cache, link = cache_paths(state, row)
    if os.path.lexists(cache):
        directory(cache.parent)
        directory(cache, private=True)
        _, _, expected = runtime_layout(row, files)
        inventory(cache, expected)
    if os.path.lexists(link):
        directory(link.parent.parent)
        directory(link.parent)
        if not exact_link(link, cache / "cache"):
            raise ValueError("foreign alias must remain in place")
        link.unlink()
        sync_directory(link.parent)
    if cache.exists():
        shutil.rmtree(cache)
        sync_directory(cache.parent)
    shutil.rmtree(root)
    sync_directory(state)
    # Keep the immutable anchor. It identifies already retired releases and
    # prevents an attested archive with different bytes from reusing the commit.
    return root.name


def collect_locked(state, value):
    retained = {}
    for key in ("active", "previous"):
        if value[key]:
            retained.setdefault(f"release-{value[key]}", []).append(key + " good selection")
    for name in ("local.json", "pending.json"):
        staged = read_pending(state, name)
        if staged is not None and staged["commit"] not in value["rejected"]:
            retained.setdefault(staged["candidate"], []).append("pending selection")
    session_refs = set(value["sessions"].values())
    stale = []
    observed = {}
    deadline = monotonic() + INSPECTION_WINDOW
    for reference, row in value["refs"].items():
        status = reference_status(row, reference in session_refs, observed, deadline)
        if status == "exited":
            stale.append(reference)
        else:
            release = "release-" + row["receipt"]["commit"]
            retained.setdefault(release, []).append(status)
    if stale:
        for reference in stale:
            del value["refs"][reference]
        write_registry(state, value)
    removed = []
    for path in sorted(state.glob("release-*")):
        sha = path.name.removeprefix("release-")
        if not matches(SHA, sha) or path.name in retained:
            continue
        try:
            row = anchor(state, sha)
            # A live hook can outlast replacement of the pending selection.
            with (path / "manifest.json").open("rb") as lease:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                removed.append(retire(state, row))
        except BlockingIOError:
            retained[path.name] = ["live hook"]
        except (OSError, ValueError):
            retained[path.name] = ["ownership or release inventory could not be verified"]
    for link in state.glob(".current-*"):
        try:
            if re.fullmatch(r"\.current-[a-f0-9]{32}", link.name) and managed_link(link):
                link.unlink()
                sync_directory(state)
                removed.append(link.name)
        except OSError:
            retained[link.name] = ["current link debris could not be safely removed"]
    debris = [(path, True) for path in state.glob(".stage-*")]
    debris.extend((path, False) for path in state.glob(".registry-*"))
    runtime = state / "native-cache"
    if os.path.lexists(runtime):
        try:
            directory(runtime)
            debris.extend((path, True) for path in runtime.glob(".cache-*"))
        except (OSError, ValueError):
            retained["native-cache"] = ["runtime staging ownership could not be verified"]
    for path, is_directory in sorted(debris):
        name = path.relative_to(state).as_posix()
        try:
            if is_directory:
                directory(path, private=True)
                shutil.rmtree(path)
            else:
                file_bytes(path, 0o600, MAX_REGISTRY)
                path.unlink()
            sync_directory(path.parent)
            removed.append(name)
        except (OSError, ValueError):
            retained[name] = ["staging debris could not be safely removed"]
    return {"removed": removed, "retained": retained}


def collect(codex_home):
    """Retire only known managed inventory that has no remaining reference."""
    with locked(codex_home) as state:
        if state is None:
            return {"removed": [], "retained": {}}
        return collect_locked(state, registry(state))


def finish(codex_home, reference, *, retained):
    if type(retained) is not bool:
        raise ValueError("invalid retention flag")
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        value = registry(state)
        if not retained and matches(REFERENCE, reference) and reference not in value["refs"]:
            return collect_locked(state, value)
        row = get_reference(value, reference)
        if retained:
            row["retained"] = True
        elif ((row["host"] is not None and process_status(row["host"]) == "exited")
              or (row["host"] is None and row["launcher"] == process(os.getpid()))):
            del value["refs"][reference]
            value["sessions"] = {session: key for session, key in value["sessions"].items() if key != reference}
        else:
            # A live or uninspectable host retains its reference. An explicit
            # terminal disposition can drop its continuation pin before exit.
            row["retained"] = False
            value["sessions"] = {session: key for session, key in value["sessions"].items() if key != reference}
        write_registry(state, value)
        return collect_locked(state, value)



def cancel(codex_home, reference):
    """Release a reservation when its launcher confirms that it did not start a host."""
    with locked(codex_home) as state:
        if state is None:
            raise ValueError("managed release state is unavailable")
        value = registry(state)
        row = get_reference(value, reference)
        if (row["host"] is not None or row["retained"] or reference in value["sessions"].values()
                or row["launcher"] != process(os.getpid())):
            return False
        del value["refs"][reference]
        write_registry(state, value)
        return True



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("collect", "repair-current"))
    parser.add_argument("codex_home", type=Path)
    args = parser.parse_args()
    try:
        operation = collect if args.command == "collect" else repair_current
        print(json.dumps(operation(args.codex_home), indent=2, sort_keys=True))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Hold managed Codex releases: {error}\n")
