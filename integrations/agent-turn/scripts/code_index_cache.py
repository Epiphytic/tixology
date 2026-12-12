"""Verify a worktree's local code cache before serving immutable artifact bytes."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
from types import MappingProxyType


DIR = "tix-code-index"
OUTPUT = "docs/ontology/code"
ROOT = "manifest/root.json"
FORMAT = "tix-code-manifest-v1"
LIMITS = [64, 65_536, 8, 1_048_576, 262_144]
HEX = re.compile(r"[a-f0-9]{64}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
CAP = 256 * 1024 * 1024


@dataclass(frozen=True)
class VerifiedDependencies:
    """Caller-verified source-to-module and complete import data for one root."""
    root: str
    modules: dict
    imports: dict


@dataclass(frozen=True)
class Handle:
    root: str
    files: MappingProxyType


@dataclass(frozen=True)
class Result:
    status: str
    handle: Handle | None = None
    reason: str | None = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def framed(domain, raw):
    return sha(b"".join(len(x).to_bytes(8, "big") + x for x in (domain, raw)))


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def git(cwd, *args, timeout=5, index=None, unborn=False):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="")
    if index:
        env["GIT_INDEX_FILE"] = str(index)
    result = subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=cwd, env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    if result.returncode and not (unborn and result.returncode == 1):
        raise ValueError("cannot read worktree Git metadata")
    return result.stdout


def workspace(cwd, timeout=5):
    root, private = git(cwd, "rev-parse", "--show-toplevel", "--path-format=absolute",
                        "--git-path", DIR, timeout=timeout).decode().splitlines()
    return Path(root), Path(private)


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, DIR_FLAGS)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(fd)
        raise ValueError("unsafe cache metadata directory")
    return fd


def safe_parts(path):
    fields = path.split("/")
    if "\\" in path or ":" in path or any(ord(c) < 32 or c == "\x7f" for c in path) or any(
            part.casefold() in ("", ".", "..", ".git") for part in fields):
        raise ValueError("unsafe cache path")
    return fields


def open_directory(root, parts):
    fd = os.open(root, DIR_FLAGS)
    try:
        for part in parts:
            next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_at(fd, name, limit, private=False):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or (private and
                (before.st_uid != os.getuid() or before.st_mode & 0o077)):
            raise ValueError("unsafe cache file")
        data = stream.read(limit + 1)
        key = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                            info.st_mtime_ns, info.st_ctime_ns)
        if (len(data) > limit or key(before) != key(os.fstat(descriptor))
                or key(before) != key(os.stat(name, dir_fd=fd, follow_symlinks=False))):
            raise ValueError("cache file exceeded limit or changed during read")
        return data


def read_path(root, path, limit):
    *parents, filename = safe_parts(path)
    fd = open_directory(root, parents)
    try:
        return read_at(fd, filename, limit)
    finally:
        os.close(fd)


def role(path):
    if path.startswith(OUTPUT + "/"):
        return None
    if path == "docs/ontology/code-links.json":
        return "reviewed_links"
    name = path.rsplit("/", 1)[-1]
    if name in ("Cargo.toml", "Cargo.lock"):
        return "cargo_manifest" if name.endswith(".toml") else "cargo_lock"
    return next((kind for suffix, kind in ((".py", "python"), (".rs", "rust"), (".md", "markdown"))
                 if name.endswith(suffix)), None)


def config(path):
    return (path == "docs/ontology/specification.ttl"
            or (path.startswith("docs/ontology/specification/") and path.endswith(".ttl"))
            or path.endswith(("rust-toolchain", "rust-toolchain.toml", ".cargo/config", ".cargo/config.toml")))


def index_state(root, index):
    rows = git(root, "ls-files", "--stage", "-z", index=index)
    empty = git(root, "hash-object", "-t", "tree", "--stdin", index=index).decode().strip()
    base = ("diff-index", "--cached", "--raw", "-z", "--no-renames")
    visible, invisible = (set(git(root, *base, f"--ita-{mode}-in-index", empty,
                                  index=index).split(b"\0")[1::2])
                          for mode in ("visible", "invisible"))
    return rows, visible - invisible


def inputs(root, index, settings):
    logical_index = git(root, "rev-parse", "--path-format=absolute", "--git-path", "index", index=index)
    head = git(root, "rev-parse", "--quiet", "--verify", "HEAD", index=index, unborn=True)
    rows, intent = index_state(root, index)
    files = {}
    for row in rows.split(b"\0"):
        if not row:
            continue
        header, raw = row.split(b"\t", 1)
        path = raw.decode()
        source = role(path)
        if not source and not config(path):
            continue
        mode, _, stage = header.split()
        if raw in intent or stage != b"0" or mode not in (b"100644", b"100755"):
            raise ValueError("unusable code index input")
        data = read_path(root, path, 16 * 1024 * 1024)
        files[path] = [source or "config", header.decode("ascii"), sha(data)]
    if "docs/ontology/code-links.json" in files:
        prefix = "docs/ontology/specification"
        untracked = git(root, "ls-files", "--others", "-z", "--", prefix, prefix + ".ttl", index=index)
        for raw in untracked.split(b"\0"):
            if raw.endswith(b".ttl"):
                path = raw.decode()
                files[path] = ["config", "", sha(read_path(root, path, 1_048_576))]
    return {"index": logical_index.decode().strip(), "head": head.decode().strip(),
            "settings": json.loads(encode(settings)), "files": files}


def artifact_limit(path):
    if path == "index.ttl":
        return LIMITS[-1]
    directory, _, name = path.partition("/")
    if directory in ("markdown", "python", "rust", "links"):
        if name == "index.ttl" or (name.endswith(".ttl") and HEX.fullmatch(name[:-4])):
            return LIMITS[-1]
    if directory == "manifest":
        if name == "root.json" or (name.endswith(".json") and HEX.fullmatch(name[:-5])):
            return LIMITS[1]
    raise ValueError("foreign code index artifact")


def artifacts(root):
    fd = open_directory(root, OUTPUT.split("/"))
    files = {}
    total = 0
    try:
        for name in sorted(os.listdir(fd)):
            if name == "index.ttl":
                files[name] = read_at(fd, name, artifact_limit(name))
                continue
            if name not in ("markdown", "python", "rust", "links", "manifest"):
                raise ValueError("foreign code index directory")
            directory = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                for entry in sorted(os.listdir(directory)):
                    path = f"{name}/{entry}"
                    raw = read_at(directory, entry, artifact_limit(path))
                    total += len(raw)
                    if total > CAP:
                        raise ValueError("code index artifact budget exceeded")
                    files[path] = raw
            finally:
                os.close(directory)
    finally:
        os.close(fd)
    return files


def manifest_json(raw):
    data = json.loads(raw)
    if data["format"] != FORMAT or encode(data) != raw:
        raise ValueError("invalid code index manifest")
    return data


def verified(files, source):
    data = manifest_json(files[ROOT])
    if data["limits"] != LIMITS or data["input"]["settings"] != source["settings"]:
        raise ValueError("code index settings differ")
    if data["input_digest"] != framed(b"tix-code-manifest/input/v1", encode(data["input"])):
        raise ValueError("input manifest digest mismatch")
    seen = {ROOT}

    def tree(node, depth=0):
        identifier = node["digest"]
        if depth >= LIMITS[2] or not HEX.fullmatch(identifier):
            raise ValueError("invalid manifest node")
        path = f"manifest/{identifier}.json"
        if path in seen:
            raise ValueError("repeated manifest node")
        seen.add(path)
        raw = files[path]
        n = manifest_json(raw)["node"]
        kind = n["kind"]
        if kind not in ("leaf", "branch") or identifier != framed(
                f"tix-code-manifest/{kind}/v1".encode(), raw):
            raise ValueError("manifest node digest mismatch")
        rows = n["entries" if kind == "leaf" else "children"]
        if len(rows) > LIMITS[0] or (kind == "branch" and not rows):
            raise ValueError("manifest fanout")
        entries = ([(row["path"], row["role"], row["digest"]) for row in rows]
                   if kind == "leaf" else [entry for row in rows for entry in tree(row, depth + 1)])
        names = [entry[0] for entry in entries]
        if (names != sorted(set(names)) or len(names) != node["count"] or len(names) > LIMITS[3]
                or (names[0] if names else "") != node["first"] or (names[-1] if names else "") != node["last"]):
            raise ValueError("invalid manifest ranges")
        return entries

    actual = tree(data["input"]["tree"])
    expected = sorted((path, kind, digest) for path, (kind, _, digest) in source["files"].items()
                      if kind != "config")
    if actual != expected:
        raise ValueError("manifest source inputs differ")
    actual = tree(data["generated"])
    expected = sorted((path, "turtle", sha(raw)) for path, raw in files.items() if path.endswith(".ttl"))
    if "index.ttl" not in files or actual != expected or set(files) != seen | {x[0] for x in expected}:
        raise ValueError("manifest output differs")
    return Handle(framed(b"tix-code-manifest/root/v1", files[ROOT]), MappingProxyType(files))


def affected(before, after, proof, root, modules):
    """Return sorted work or None for full refresh; hints are never consulted."""
    if not proof or proof.root != root or not before or set(proof.imports) != modules:
        return None
    previous, current = before["files"], after["files"]
    if (previous.keys() != current.keys()
            or any(before[k] != after[k] for k in ("head", "index", "settings"))):
        return None
    changed = {path for path in current if current[path] != previous[path]}
    if (not changed or len(changed) > 128 or any(current[p][0] not in ("python", "markdown")
            or proof.modules.get(p) not in modules for p in changed)):
        return None
    reverse = {}
    for owner, dependencies in proof.imports.items():
        for dependency in dependencies:
            if dependency not in modules:
                return None
            reverse.setdefault(dependency, set()).add(owner)
    pending = [proof.modules[path] for path in changed]
    seen = set()
    while pending:
        item = pending.pop()
        if item not in seen:
            seen.add(item)
            pending.extend(reverse.get(item, ()))
    return tuple(sorted(seen))


def save_state(fd, state):
    raw = encode(state)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("cache state byte limit")
    temp = f"state-{secrets.token_hex(12)}"
    out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, "state.json", src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        try:
            os.unlink(temp, dir_fd=fd)
        except FileNotFoundError:
            pass


def lookup(cwd, settings, refresh, dependencies=None):
    """Return verified bytes, or no handle. Refresh must return True on success."""
    try:
        root, private = workspace(cwd)
        path = os.environ.get("GIT_INDEX_FILE")
        index = Path(path).absolute() if path else None
        fd = private_dir(private)
        try:
            source = inputs(root, index, settings)
            try:
                previous = json.loads(read_at(fd, "state.json", 16 * 1024 * 1024, private=True))
            except (FileNotFoundError, json.JSONDecodeError):
                previous = {}
            try:
                files = artifacts(root)
                fingerprints = {name: sha(raw) for name, raw in files.items()}
                if previous.get("inputs") == source and previous.get("artifacts") == fingerprints:
                    handle = verified(files, source)
                    if inputs(root, index, settings) != source:
                        return Result("stale", reason="inputs changed; retry lookup")
                    return Result("current", handle)
            except (OSError, ValueError, KeyError, TypeError):
                fingerprints = None
            selected = None
            if fingerprints == previous.get("artifacts") and fingerprints is not None:
                selected = affected(previous.get("inputs"), source, dependencies, previous.get("root"),
                                    {name for name in fingerprints if name.endswith(".ttl")})
            if refresh(selected) is not True:
                return Result("unavailable", reason="refresh failed")
            files = artifacts(root)
            if inputs(root, index, settings) != source:
                return Result("stale", reason="inputs changed during refresh; retry lookup")
            handle = verified(files, source)
            save_state(fd, {"inputs": source, "root": handle.root,
                            "artifacts": {name: sha(raw) for name, raw in files.items()}})
            return Result("refreshed", handle)
        finally:
            os.close(fd)
    except (Exception, KeyboardInterrupt):
        return Result("unavailable", reason="code index verification or refresh failed")
