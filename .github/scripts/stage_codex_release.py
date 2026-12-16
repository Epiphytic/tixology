#!/usr/bin/env python3
"""Publish an attested agent-turn bundle outside the native Codex cache."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
from zipfile import BadZipFile, ZipFile

MAX_BYTES = 16 * 1024 * 1024
SHA = re.compile(r"[a-f0-9]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
STATE_FIELDS = {"format", "status", "tag", "commit", "plugin_version", "bundle_sha256",
                "candidate", "marketplace"}


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def version(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise ValueError("invalid release version")
    return tuple(map(int, value.split(".")))


def approved_path(value):
    path = PurePosixPath(value)
    return (path.parts and not path.is_absolute() and str(path) == value
            and all(part not in (".", "..") and re.fullmatch(r"[a-zA-Z0-9_.-]+", part)
                    for part in path.parts))


def bundle_contents(bundle, tag, commit, codex):
    if not SHA.fullmatch(commit) or not tag.startswith("v"):
        raise ValueError("invalid pinned release identity")
    version(tag[1:])
    if bundle.stat().st_size > MAX_BYTES:
        raise ValueError("release bundle exceeds size limit")
    try:
        with ZipFile(bundle) as archive:
            entries = archive.infolist()
            if (len(entries) > 512 or sum(entry.file_size for entry in entries) > MAX_BYTES
                    or len({entry.filename for entry in entries}) != len(entries)):
                raise ValueError("release bundle exceeds inventory limits")
            manifest = json.loads(archive.read("manifest.json"))
            if (not isinstance(manifest, dict)
                    or set(manifest) != {"format", "tag", "commit", "plugin_version",
                                         "codex_versions", "files"}
                    or manifest["format"] != 1 or manifest["tag"] != tag or manifest["commit"] != commit):
                raise ValueError("bundle manifest differs from the attested tag and commit")
            version(manifest["plugin_version"])
            if (not isinstance(manifest["codex_versions"], list)
                    or codex not in manifest["codex_versions"]):
                raise ValueError("Codex version incompatible with bundled plugin")
            files = manifest["files"]
            if (not isinstance(files, dict) or not {"plugin.json", "hooks/hooks.json"} <= files.keys()
                    or any(not approved_path(path) for path in files)
                    or set(archive.namelist()) != {"manifest.json", "stage.py",
                                                 *("plugin/" + path for path in files)}):
                raise ValueError("bundle file inventory differs from manifest")
            contents = {}
            for path, info in files.items():
                data = archive.read("plugin/" + path)
                if (not isinstance(info, dict) or set(info) != {"sha256", "mode"}
                        or info["mode"] not in (0o644, 0o755) or digest(data) != info["sha256"]):
                    raise ValueError("plugin bytes or executable modes differ from manifest")
                contents[path] = (data, info["mode"])
            metadata = json.loads(contents["plugin.json"][0])
            if metadata.get("name") != "agent-turn" or metadata.get("version") != manifest["plugin_version"]:
                raise ValueError("plugin descriptor differs from manifest")
            return manifest, contents
    except (BadZipFile, KeyError, AttributeError, TypeError, UnicodeError) as error:
        raise ValueError("invalid or incomplete release archive") from error


def private_directory(path):
    info = path.lstat()
    if (not path.is_absolute() or path.resolve(strict=True) != path
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("release state must be an owner-only directory")


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as target:
        os.fchmod(target.fileno(), mode)
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


@contextmanager
def stage_lock(state):
    fd = os.open(state / "stage.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("invalid state lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def existing_pending(state):
    path = state / "pending.json"
    if not os.path.lexists(path):
        return None
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096):
        raise ValueError("invalid pending selection")
    value = json.loads(path.read_bytes())
    if (not isinstance(value, dict) or set(value) != STATE_FIELDS or value["format"] != 1
            or value["status"] != "pending"
            or any(not isinstance(value[key], str) for key in STATE_FIELDS - {"format"})
            or not value["tag"].startswith("v") or not SHA.fullmatch(value["commit"])
            or value["candidate"] != "release-" + value["commit"]
            or value["marketplace"] != "tixology-release-" + value["commit"][:12]
            or not re.fullmatch(r"[a-f0-9]{64}", value["bundle_sha256"])):
        raise ValueError("invalid pending selection")
    return value


def reject_bad_selection(state, commit):
    path = state / "registry.json"
    if not os.path.lexists(path):
        return
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 2 * 1024 * 1024):
            raise ValueError("invalid release registry")
        registry = json.load(source)
    if (not isinstance(registry, dict) or registry.get("format") != 1
            or not isinstance(registry.get("rejected"), list)
            or any(not isinstance(value, str) or not SHA.fullmatch(value) for value in registry["rejected"])):
        raise ValueError("invalid release registry")
    if commit in registry["rejected"]:
        raise ValueError("release selection was rejected")


def write_anchor(state, staging, receipt, files):
    name = receipt["candidate"] + ".json"
    path = state / name
    data = encoded({**receipt, "manifest_sha256": digest(files["manifest.json"][0]),
                    "marketplace_sha256": digest(files[".agents/plugins/marketplace.json"][0])})
    if os.path.lexists(path):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != len(data)
                    or source.read() != data):
                raise ValueError("release digest anchor differs from attested package")
        return
    write_file(staging / name, data, 0o600)
    os.replace(staging / name, path)
    sync_directory(state)


def write_pending(state, staging, receipt, name="pending.json"):
    path = staging / "pending.json"
    write_file(path, encoded(receipt), 0o600)
    os.replace(path, state / name)
    sync_directory(state)


def check_candidate(path, files):
    private_directory(path)
    expected_dirs = {str(parent) for name in files for parent in PurePosixPath(name).parents
                     if parent != PurePosixPath(".")}
    observed = {}
    for entry in path.rglob("*"):
        if entry.is_symlink():
            raise ValueError("existing release candidate contains a symbolic link")
        observed[str(entry.relative_to(path))] = entry.is_dir()
    if observed != ({name: False for name in files} | {name: True for name in expected_dirs}):
        raise ValueError("existing release candidate has a different file inventory")
    for name, (data, mode) in files.items():
        entry = path / name
        info = entry.lstat()
        if (entry.resolve(strict=True) != entry or not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != mode or info.st_size != len(data)
                or entry.read_bytes() != data):
            raise ValueError("existing release candidate differs from attested package")


def stage(state, bundle, tag, commit, codex, *, local=False):
    manifest, contents = bundle_contents(bundle, tag, commit, codex)
    if local:
        # A future attested release of this same Git commit needs its own anchor.
        tag = "local-" + commit
        commit = digest(tag.encode())[:40]
        manifest.update(tag=tag, commit=commit)
    if not os.path.lexists(state):
        if (state.parent.resolve(strict=True) != state.parent or state.parent.stat().st_uid != os.getuid()):
            raise ValueError("Codex home must be canonical and owned by the enrolling user")
        state.mkdir(mode=0o700, exist_ok=True)
        sync_directory(state.parent)
    private_directory(state)
    alias = "tixology-release-" + commit[:12]
    receipt = {
        "format": 1, "status": "pending", "tag": tag, "commit": commit,
        "plugin_version": manifest["plugin_version"], "bundle_sha256": digest(bundle.read_bytes()),
        "candidate": "release-" + commit, "marketplace": alias,
    }
    marketplace = {"name": alias, "interface": {"displayName": "Tixology " + tag},
                   "plugins": [{"name": "agent-turn",
                                "source": {"source": "local", "path": "./integrations/agent-turn"},
                                "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"}}]}
    files = {"integrations/agent-turn/" + path: value for path, value in contents.items()}
    files[".agents/plugins/marketplace.json"] = encoded(marketplace), 0o644
    files["manifest.json"] = encoded(manifest), 0o600

    with stage_lock(state):
        reject_bad_selection(state, commit)
        previous = existing_pending(state)
        if previous and not local:
            new_version, old_version = version(tag[1:]), version(previous["tag"][1:])
            if new_version < old_version or version(receipt["plugin_version"]) < version(previous["plugin_version"]):
                raise ValueError("older candidate cannot replace pending selection")
            if new_version == old_version and previous != receipt:
                raise ValueError("same stable tag has a different pending identity")
        # Only staging directories owned by this private, locked state can be abandoned.
        for leftover in state.glob(".stage-*"):
            if leftover.is_dir() and not leftover.is_symlink():
                private_directory(leftover)
                shutil.rmtree(leftover)
        with tempfile.TemporaryDirectory(prefix=".stage-", dir=state) as tmp:
            staging = Path(tmp)
            target = state / receipt["candidate"]
            if not os.path.lexists(target):
                candidate = staging / "candidate"
                candidate.mkdir(mode=0o700)
                for name, (data, mode) in files.items():
                    entry = candidate / name
                    # parents=True applies the requested mode only to the leaf.
                    parent = candidate
                    for part in entry.relative_to(candidate).parts[:-1]:
                        parent /= part
                        parent.mkdir(mode=0o700, exist_ok=True)
                    write_file(entry, data, mode)
                for directory, _, _ in os.walk(candidate, topdown=False):
                    sync_directory(directory)
                os.rename(candidate, target)
                sync_directory(state)
            check_candidate(target, files)
            write_anchor(state, staging, receipt, files)
            if local:
                write_pending(state, staging, receipt, "local.json")
            else:
                if previous != receipt:
                    write_pending(state, staging, receipt)
                if (state / "local.json").exists():
                    (state / "local.json").unlink()
                    sync_directory(state)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("codex")
    args = parser.parse_args()
    try:
        result = stage(args.state, args.bundle, args.tag, args.commit, args.codex)
    except (ValueError, OSError) as error:
        print(f"Hold {args.tag}: {error.strerror if isinstance(error, OSError) else error}")
        return 1
    print(f"Staged {result['tag']} agent-turn {result['plugin_version']} ({result['commit']}). "
          f"Pending review and eligible launch with agent-turn@{result['marketplace']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
