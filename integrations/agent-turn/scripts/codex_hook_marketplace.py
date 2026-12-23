"""Enroll the native Codex hook marketplace without replacing installed files."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

from codex_release_launch import codex_home, native_rpc, running_version
import codex_release_registry as releases

UPSTREAM = "https://github.com/Epiphytic/tixology.git"


def check_cache(home, row, files):
    cache = home / "plugins/cache/tixology/agent-turn"
    releases.directory(cache)
    root = cache / row["plugin_version"]
    releases.directory(root)
    if {p.name for p in cache.iterdir()} != {root.name}:
        raise ValueError("expected one installed agent-turn version")
    # Python writes bytecode beneath the installed package during ordinary hooks.
    releases.inventory(root, files, native_cache=True)


def prepare(home, version):
    with releases.locked(home) as state:
        if not state:
            raise ValueError("stage a stable Codex release first")
        pending = releases.read_pending(state, "pending.json")
        if not pending or pending["commit"] in releases.registry(state)["rejected"]:
            raise ValueError("no eligible stable Codex release")
        row = releases.anchor(state, pending["commit"])
        if any(row[key] != value for key, value in pending.items()):
            raise ValueError("pending release differs from its anchor")
        root, files = releases.verify(state, row, version)
        if "scripts/codex_hook_marketplace.py" not in files:
            raise ValueError("install an agent-turn version with hook marketplace support")
        check_cache(home, row, files)
        destination = state / ("hook-marketplace-" + row["commit"])
        if not os.path.lexists(destination):
            with tempfile.TemporaryDirectory(dir=state) as temp:
                candidate = Path(temp) / "copy"
                shutil.copytree(root, candidate, symlinks=True)
                (candidate / ".agents/plugins/marketplace.json").write_bytes(releases.HOOK_MARKETPLACE)
                releases.verify_hook_copy(candidate, row)
                candidate.rename(destination)
                releases.sync_directory(state)
        source = {"source_type": "local", "source": str(destination)}
        if not releases.hook_marketplace(home, source):
            raise ValueError("could not verify the hook marketplace")
        return source


def require_idle(home):
    scan = subprocess.run(["lsof", "-nP", "-a", "-u", str(os.getuid()), "-c", "/^codex/i", "-F0n"],
                          capture_output=True, timeout=5)
    if scan.stderr or scan.returncode not in (0, 1) or scan.returncode and scan.stdout:
        raise ValueError("could not check for active Codex sessions")
    prefix = b"n" + os.fsencode(home) + b"/"
    if any(field.startswith(prefix) for field in scan.stdout.split(b"\0")):
        raise ValueError("close sessions using this Codex home before changing its marketplace")


def user_version(layers, path):
    versions = []
    for layer in layers:
        name = layer["name"]
        if name["type"] == "sessionFlags":
            continue
        if name["type"] == "user" and name.get("file") == str(path) and not name.get("profile"):
            versions.append(layer["version"])
        elif "tixology" in layer["config"].get("marketplaces", {}):
            raise ValueError("another configuration layer sets the Tixology marketplace")
    if len(versions) != 1 or not versions[0]:
        raise ValueError("could not identify the user configuration version")
    return versions[0]


def configure(home, env, *, enable):
    releases.directory(home)
    path = home / "config.toml"
    if (path.resolve(strict=True) != path or not path.is_file()
            or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022):
        raise ValueError("expected an owner-controlled Codex configuration")
    lock = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = tomllib.loads(path.read_text())
        source = before["marketplaces"]["tixology"]
        default = {"source_type": "git", "source": UPSTREAM}
        if before["plugins"]["agent-turn@tixology"].get("enabled") is not True:
            raise ValueError("enable agent-turn first")
        if enable and releases.hook_marketplace(home, source):
            return
        if (enable and source != default) or (not enable and not releases.hook_marketplace(home, source)):
            raise ValueError("refusing to replace a custom marketplace or operator pin")
        require_idle(home)
        local = prepare(home, running_version(["codex"], env)) if enable else source
        desired = local if enable else default
        # Suppress startup Git refresh even for the configuration client.
        args = ["codex", "-c", 'marketplaces.tixology.source_type="local"', "-c",
                "marketplaces.tixology.source=" + json.dumps(local["source"]), "app-server", "--listen", "stdio://"]
        require_idle(home)
        with native_rpc(args, env, home) as exchange:
            data = exchange("config/read", {"includeLayers": True}, 2)
            version = user_version(data["layers"], path)
            if tomllib.loads(path.read_text()) != before or not releases.hook_marketplace(home, local):
                raise ValueError("configuration or marketplace changed during enrollment")
            edits = [{"keyPath": "marketplaces.tixology." + key, "value": value, "mergeStrategy": "upsert"}
                     for key, value in desired.items()]
            result = exchange("config/batchWrite", {"filePath": str(path), "edits": edits,
                                                    "expectedVersion": version}, 3)
        before["marketplaces"]["tixology"] = desired
        # The probe still uses the local override when it restores the Git source.
        statuses = {"ok"} if enable else {"ok", "okOverridden"}
        if (result["status"] not in statuses or result["filePath"] != str(path)
                or tomllib.loads(path.read_text()) != before):
            raise ValueError("check Codex settings before retrying the marketplace change")

    finally:
        os.close(lock)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["enable", "disable"])
    args = parser.parse_args()
    try:
        configure(codex_home(os.environ), os.environ, enable=args.action == "enable")
    except (ValueError, KeyError, OSError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        sys.exit(f"Check Codex marketplace enrollment: {error}")
    print("Selected the local Tix hook marketplace." if args.action == "enable"
          else "Restored the Git marketplace. Next startup can refresh the canonical plugin.")
