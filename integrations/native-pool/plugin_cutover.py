"""Resolve a staged worker plugin without selecting a signing identity."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

MARKER = "plugin-cutover.json"
PACKAGE = Path("plugins/cache/tixology/agent-turn")
KEY = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
HOOK_KEY = re.compile(r"agent-turn@tixology:hooks/hooks\.json:[a-z_]+:\d+:\d+")
HOOK_HASH = re.compile(r"sha256:[0-9a-f]{64}")


def read(path):
    return json.loads(path.read_text())


def selection(slot):
    path = slot / MARKER
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("invalid private plugin cutover selection")
    data = read(path)
    if not REVISION.fullmatch(data["revision"]) or not VERSION.fullmatch(data["version"]):
        raise ValueError("invalid reviewed plugin revision or version")
    return data


def enrolled_key(slot, receipt):
    if not re.fullmatch(r"provision(?:-[A-Za-z0-9_-]+)?\.json", receipt):
        raise ValueError("use the original provisioning receipt in this slot")
    path = slot / receipt
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("invalid private enrollment receipt")
    data = read(path)
    key = data["identity"]["public_key"]
    grants = data["result"]["grants"]
    if (not KEY.fullmatch(key) or not data["operation"] or not grants
            or any(grant["recipient"] != key for grant in grants)):
        raise ValueError("invalid original enrollment receipt")
    return key


def package_files(path):
    files = {}
    if path.is_symlink() or not path.is_dir():
        raise ValueError("missing reviewed plugin package")
    for entry in path.rglob("*"):
        if entry.is_symlink():
            raise ValueError("symbolic link in reviewed plugin package")
        relative = entry.relative_to(path)
        if entry.is_dir():
            continue
        if not entry.is_file():
            raise ValueError("nonregular reviewed plugin file")
        files[relative.as_posix()] = [
            hashlib.sha256(entry.read_bytes()).hexdigest(), entry.stat().st_mode & 0o111,
        ]
    return files


def alias(revision):
    if not REVISION.fullmatch(revision):
        raise ValueError("invalid reviewed plugin revision")
    return "tixology-cutover-" + revision


def release_paths(slot, home, revision, version):
    name = alias(revision)
    release = slot.parent / "plugin-cutover-releases" / name
    link = home / "plugins/cache" / name
    installed = release / "cache/agent-turn" / version
    return release, link, installed


def verify_release(release, installed, version, files):
    manifest = release / ".agents/plugins/marketplace.json"
    if (release.resolve() != release or installed.resolve() != installed
            or set(installed.parent.iterdir()) != {installed} or package_files(installed) != files
            or manifest.resolve() != manifest
            or manifest.read_bytes() != marketplace_bytes(release.name, version)):
        raise ValueError("installed cutover package differs from the reviewed files")


def resolve_cutover(slot, original_home):
    data = selection(slot)
    if data is None:
        return None
    if data["original_home"] != str(original_home):
        raise ValueError("the original Codex home selection changed during cutover")
    release, link, installed = release_paths(slot, original_home, data["revision"], data["version"])
    if link.parent.resolve() != link.parent or not link.is_symlink() or link.resolve() != release / "cache":
        raise ValueError("installed cutover package differs from the reviewed files")
    verify_release(release, installed, data["version"], data["files"])
    return original_home, installed, True


def marketplace_bytes(name, version):
    return (json.dumps({
        "name": name,
        "plugins": [{"name": "agent-turn", "source": {
            "source": "local", "path": f"./cache/agent-turn/{version}"},
            "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"}}],
    }, sort_keys=True) + "\n").encode()


def verify_broker(slot, binary):
    data = selection(slot)
    if data is None:
        return None
    expected = enrolled_key(slot, data["receipt"])
    if expected != data["owner"]:
        raise ValueError("original enrollment receipt changed after cutover")
    if not all(os.environ.get(key) for key in ("TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY")):
        raise ValueError("plugin cutover requires the worker's live signing session")
    options = dict(text=True, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    subprocess.run([binary, "session", "check"], stdout=subprocess.DEVNULL, check=True, **options)
    actual = subprocess.check_output([binary, "pubkey"], **options).strip()
    if actual != expected:
        raise ValueError("signing session differs from the original enrollment receipt")
    return expected


def reviewed_hooks(values, manifest=None):
    if not isinstance(values, dict) or not values or any(
        not isinstance(key, str) or not HOOK_KEY.fullmatch(key)
        or not isinstance(value, str) or not HOOK_HASH.fullmatch(value)
        for key, value in values.items()
    ):
        raise ValueError("expected reviewed agent-turn hook trust entries")
    if manifest is not None:
        keys = set()
        for event, groups in manifest["hooks"].items():
            name = re.sub(r"(?<!^)(?=[A-Z])", "_", event).lower()
            for group, entry in enumerate(groups):
                for index, _ in enumerate(entry["hooks"]):
                    keys.add(f"agent-turn@tixology:hooks/hooks.json:{name}:{group}:{index}")
        if values.keys() != keys:
            raise ValueError("trust entries differ from the reviewed hook manifest")
    return values


def trusted_hooks(values, name="tixology"):
    # Codex parses dotted keys by splitting on periods, including periods
    # inside hook IDs. Supply the state as a TOML inline table.
    entries = [
        f'{json.dumps(key.replace("agent-turn@tixology:", f"agent-turn@{name}:", 1))}'
        f'={{trusted_hash={json.dumps(value)}}}'
        for key, value in reviewed_hooks(values).items()
    ]
    return "hooks.state={" + ",".join(entries) + "}"


def hook_config(slot):
    data = selection(slot)
    if data is None:
        return []
    name = alias(data["revision"])
    release = slot.parent / "plugin-cutover-releases" / name
    return [
        "plugins.agent-turn@tixology.enabled=false",
        f"plugins.agent-turn@{name}.enabled=true",
        f'marketplaces.{name}.source={json.dumps(str(release))}',
        f'marketplaces.{name}.source_type="local"',
        trusted_hooks(data["hook_trust"], name),
    ]
