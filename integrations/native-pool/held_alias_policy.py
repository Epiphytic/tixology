"""Verify the exact source closure of an isolated held provider route."""
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

AUTHORIZATION = "held-alias-authorization.json"
LEDGER = ".held-alias-rollback"
FIELDS = ("original_slot", "destination", "ticket", "generation", "signer", "operation")
ALIAS_MODES = {
    "held_alias_policy.py": 0o600,
    "held_alias_provider.py": 0o600,
    "launch-held.py": 0o700,
    "held-bin/codex": 0o700,
    "rollover-held.py": 0o700,
    "recover-held.py": 0o700,
}
SHARED = (
    "launch.py", "bin/codex", "rollover.py", "guardian.py", "builder_roster.py",
    "detached_reassignment.py", "plugin_runtime.py", "detached_release.py",
    "expired_reassignment.py", "recovery-common.py", "provider_capacity.py",
)
KEY = r"[a-f0-9]{64}"


@contextmanager
def opened(path, flags=os.O_RDONLY, mode=0o600, *, mutable=False):
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
        raise ValueError(f"noncanonical held alias path: {path.name}")
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o7022 or not os.path.samestat(info, path.lstat())):
            raise ValueError(f"unsafe held alias file: {path.name}")
        yield fd, info
        after = os.fstat(fd)
        if (not os.path.samestat(info, path.lstat()) or not mutable and
                (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns) !=
                (after.st_mode, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError(f"held alias file changed while open: {path.name}")
    finally:
        os.close(fd)


def contents(path, mode=None, *, limit=None):
    with opened(path) as (fd, info):
        if mode is not None and stat.S_IMODE(info.st_mode) != mode:
            raise ValueError(f"unexpected held alias mode: {path.name}")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read() if limit is None else stream.read(limit + 1)
            if limit is not None and len(data) > limit:
                raise ValueError(f"held alias file is too large: {path.name}")
            return data


def record(path):
    def unique(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate held alias record field")
        return result

    result = json.loads(contents(path, 0o600, limit=65536), object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("invalid held alias record")
    return result


def digest(path, mode=None):
    return sha256(contents(path, mode)).hexdigest()


def plugin_digest(plugin):
    if not plugin.is_dir() or plugin.resolve(strict=True) != plugin:
        raise ValueError("held alias requires a canonical plugin tree")
    manifest = []
    for directory, dirs, files in os.walk(plugin, followlinks=False, onerror=raise_error):
        parent = Path(directory)
        for name in sorted(dirs + files):
            path = parent / name
            info = path.lstat()
            if name == "__pycache__" or name.endswith(".pyc"):
                raise ValueError(f"unexpected bytecode in held alias plugin: {path.relative_to(plugin)}")
            if info.st_uid != os.getuid() or info.st_mode & 0o7022:
                raise ValueError("unsafe held alias plugin entry")
            mode = stat.S_IMODE(info.st_mode)
            value = None if stat.S_ISDIR(info.st_mode) else digest(path, mode)
            manifest.append((str(path.relative_to(plugin)), mode, value))
    return sha256(json.dumps(sorted(manifest), separators=(",", ":")).encode()).hexdigest()


def raise_error(error):
    raise error


def slot_for(pool, name):
    if not isinstance(name, str) or not re.fullmatch(r"slot-[1-9][0-9]*", name):
        raise ValueError("invalid held alias destination")
    slot = pool / name
    if slot.resolve(strict=True) != slot or not slot.is_dir():
        raise ValueError("noncanonical held alias slot")
    info = slot.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("held alias slot must be private")
    return slot


def validate_approval(pool, approval):
    slot = slot_for(pool, approval["destination"])
    if (set(approval) != {*FIELDS, "binary", "plugin", "plugin_path", "plugin_source", "shared", "aliases",
                          "worktree", "checkpoint"}
            or type(approval["original_slot"]) is not int or approval["original_slot"] < 1
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", approval["ticket"])
            or not all(re.fullmatch(KEY, approval[key]) for key in ("signer", "generation", "operation", "plugin"))
            or not re.fullmatch(r"[a-f0-9]{40}", approval["checkpoint"])
            or not isinstance(approval["plugin_source"], str) or not approval["plugin_source"]
            or not all(Path(approval[key]).is_absolute() for key in ("worktree", "binary", "plugin_path"))):
        raise ValueError("invalid exact held alias approval")
    for key, names in (("shared", SHARED), ("aliases", ALIAS_MODES)):
        if set(approval[key]) != set(names) or not all(re.fullmatch(KEY, v) for v in approval[key].values()):
            raise ValueError(f"incomplete held alias {key} digests")
    return slot


def verify_sources(pool, approval):
    if {name: digest(pool / name) for name in SHARED} != approval["shared"]:
        raise ValueError("held alias shared source digests differ")
    if {name: digest(pool / name, mode) for name, mode in ALIAS_MODES.items()} != approval["aliases"]:
        raise ValueError("held alias source digests differ")


def verify_route(pool, slot):
    approval = record(slot / AUTHORIZATION)
    if validate_approval(pool, approval) != slot:
        raise ValueError("held alias approval belongs to another slot")
    ledger = record(pool / LEDGER)
    if ledger != {"approval": digest(slot / AUTHORIZATION, 0o600), "phase": "installed"}:
        raise ValueError("held alias installation is incomplete")
    verify_sources(pool, approval)
    return approval


def verify_entry(source, name):
    path = Path(source)
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.as_posix().endswith("/" + name):
        raise ValueError("noncanonical held alias entry point")


def use_source_imports(slot):
    # Shared helpers can have caches from an ordinary launcher. Read the
    # approved source files without changing or using those caches.
    prefix = slot / ".held-alias-pycache"
    if os.path.lexists(prefix):
        raise ValueError("unexpected held alias bytecode directory")
    sys.pycache_prefix = str(prefix)
    return str(prefix)


def verify_checkout(slot, approval, *, require_cwd=True):
    workspace = slot / "work"
    if (require_cwd and Path.cwd() != workspace) or workspace.resolve(strict=True) != workspace:
        raise ValueError("held alias requires its exact worktree")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=workspace, text=True, timeout=5,
                                       stdin=subprocess.DEVNULL).strip()

    if (git("rev-parse", "--absolute-git-dir") != approval["worktree"]
            or git("rev-parse", "HEAD") != approval["checkpoint"]
            or git("status", "--porcelain", "--untracked-files=all")):
        raise ValueError("held alias checkout differs from its approved checkpoint")


def verify_plugin(slot, approval):
    if os.path.lexists(slot / "pending-plugin-runtime.json"):
        raise ValueError("held alias does not permit a pending plugin cutover")
    selected = record(slot / "plugin-runtime.json")
    version = selected["version"]
    if (selected["source"] != approval["plugin_source"]
            or not re.fullmatch(r"0\.(9|11|12)\.0", version)):
        raise ValueError("held alias requires a supported selected plugin version")
    home = slot / "held-codex-home"
    installed = Path(approval["plugin_path"])
    if (installed.parent != home / "plugins/cache/tixology/agent-turn" or home.resolve(strict=True) != home
            or home.stat().st_uid != os.getuid() or home.stat().st_mode & 0o077
            or plugin_digest(installed) != approval["plugin"]):
        raise ValueError("held alias plugin differs from the reviewed tree")
    for name in ("scripts/agent-launch.py", "scripts/codex_preflight.py", "hooks/hooks.json", "plugin.json"):
        if not (installed / name).is_file():
            raise ValueError(f"held alias plugin is missing {name}")
    manifest = json.loads(contents(installed / "plugin.json", limit=65536))
    if manifest["version"] != installed.name:
        raise ValueError("held alias plugin cache version differs from its manifest")
    return home, installed, version


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data, mode, *, replace=False, draft=None):
    # Publish atomically and exclusively, so restart sees an absent file or
    # the complete approved bytes.
    if draft is None:
        with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
            publish(path, data, mode, replace=replace, draft=Path(scratch) / "file")
        return
    descriptor = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(draft, path)
        else:
            os.link(draft, path)
        sync(path.parent)
    finally:
        draft.unlink(missing_ok=True)


def encode(value):
    return json.dumps(value, sort_keys=True).encode() + b"\n"


@contextmanager
def operation_lock(slot):
    fd = os.open(slot, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def launch_lock(slot):
    with opened(slot / "launch.lock", os.O_RDWR | os.O_CREAT) as (fd, _):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
