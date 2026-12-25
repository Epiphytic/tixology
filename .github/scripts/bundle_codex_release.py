#!/usr/bin/env python3
"""DEPRECATED 1-release compatibility shim for legacy local auto-updaters (AAF-04).

New workflows and setup.sh invoke native `tix ci release bundle-plugin`.
This file is retained for one release cycle so existing v1.51.0 local
auto-updater copies of setup.sh can complete their upgrade cleanly.
"""

import argparse
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo

from stage_codex_release import SHA, approved_path, digest, encoded, version

PREFIX = "integrations/agent-turn/"
STAGER = ".github/scripts/stage_codex_release.py"


def git(*args):
    return subprocess.check_output(["git", *args])


def bundle(tag, commit, target):
    if not SHA.fullmatch(commit) or git("rev-parse", "HEAD").strip().decode() != commit:
        raise ValueError("checkout differs from release commit")
    if not tag.startswith("v"):
        raise ValueError("invalid stable release tag")
    version(tag[1:])
    contents = {}
    modes = {}
    for entry in git("ls-tree", "-rz", commit, "--", PREFIX).split(b"\0"):
        if not entry:
            continue
        metadata, source = entry.decode().split("\t", 1)
        mode, kind, blob = metadata.split()
        path = source.removeprefix(PREFIX)
        if kind != "blob" or mode not in ("100644", "100755") or not approved_path(path):
            raise ValueError("unsupported path or mode in agent-turn release tree")
        contents[path] = git("cat-file", "blob", blob)
        modes[path] = int(mode[3:], 8)
    plugin = json.loads(contents["plugin.json"])
    if plugin["name"] != "agent-turn" or "hooks/hooks.json" not in contents:
        raise ValueError("release does not contain the expected agent-turn plugin")
    version(plugin["version"])
    manifest = {
        "format": 1, "tag": tag, "commit": commit, "plugin_version": plugin["version"],
        "codex_versions": ["0.177.1", "0.177.4", "0.178.0", "0.179.0"],
        "files": {name: {"sha256": digest(data), "mode": modes[name]} for name, data in contents.items()},
    }
    with ZipFile(target, "x") as archive:
        # Passing ZipInfo explicitly fixes timestamps for repeat release attempts.
        archive.writestr(ZipInfo("manifest.json"), encoded(manifest))
        archive.writestr(ZipInfo("stage.py"), git("show", f"{commit}:{STAGER}"))
        for path, data in sorted(contents.items()):
            archive.writestr(ZipInfo("plugin/" + path), data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("asset", type=Path)
    args = parser.parse_args()
    bundle(args.tag, args.commit, args.asset)
