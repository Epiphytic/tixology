#!/usr/bin/env python3
"""Reconcile one explicitly configured Tix project with a Beads tracker."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import unicodedata

VOCAB = "urn:tixology:vocab:"
ID = re.compile(r"[a-zA-Z0-9_-]{1,128}")
TASK_SCOPE = re.compile(r"/task/(?:[a-z0-9_-]+/)*")
LIST_ID = re.compile(r"[a-zA-Z0-9_.-]+")
STATUSES = {"open", "claimed", "completed", "awaiting_review", "reviewing", "held", "accepted"}


class SyncError(Exception):
    pass


def call(args, cwd, body=None):
    env = None
    if args[0] == "bd":
        beads = Path(cwd) / ".beads"
        if not beads.is_dir():
            raise SyncError("configured tracker has no .beads directory")
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith("TIXOLOGY_") and key != "BEADS_DB"
        }
        env["BEADS_DIR"] = str(beads)
    try:
        result = subprocess.run(
            args, cwd=cwd, env=env, input=json.dumps(body) if body is not None else "",
            capture_output=True, text=True, timeout=30, check=True,
        )
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        # Command output may contain task data or authentication diagnostics.
        raise SyncError(f"{args[0]} command failed") from None


def digest(domain, *parts):
    value = hashlib.sha256(domain)
    for part in parts:
        encoded = part.encode()
        value.update(len(encoded).to_bytes(8, "big"))
        value.update(encoded)
    return value.hexdigest()


def field(node, name):
    value, = node[VOCAB + name]
    return value


def target(config, node):
    task = field(node, "id")
    if not ID.fullmatch(task):
        raise SyncError("invalid task ID")
    if re.fullmatch(r"import-[a-f0-9]{64}", task):
        destination = field(node, "path").removesuffix(task + "/")
        external = json.loads(field(node, "document")["@value"])["id"]
        if (
            not isinstance(external, str) or not external.strip() or len(external.encode()) > 256
            or any(unicodedata.category(char) == "Cc" for char in external)
        ):
            raise SyncError("invalid imported issue ID")
        for source in config.get("import_sources", ["tracker"]):
            expected = digest(b"tixology:import:beads:v1\0", config["project"], destination, source, external)
            if task == "import-" + expected:
                return external, None
        raise SyncError("imported issue does not match a configured source")
    identity = digest(b"tixology:mirror:beads:v1\0", config["origin"], config["project"], task)
    return f'{config["prefix"]}-{identity[:32]}', f"tixology:{identity}"


def configuration(path):
    try:
        config = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    if not isinstance(config, dict) or type(config.get("enabled", False)) is not bool:
        raise SyncError("enabled must be a Boolean")
    if not config.get("enabled"):
        return None
    strings = ("origin", "project", "scope", "tracker", "prefix")
    if any(not isinstance(config.get(name), str) or not config[name] for name in strings):
        raise SyncError("enabled sync requires origin, project, scope, tracker and prefix")
    if (
        not re.fullmatch(r"https?://[^/@?#\s]+", config["origin"])
        or not ID.fullmatch(config["project"])
        or not TASK_SCOPE.fullmatch(config["scope"])
        or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,31}", config["prefix"])
    ):
        raise SyncError("invalid origin, project, scope or prefix")
    sources = config.get("import_sources", ["tracker"])
    if not isinstance(sources, list) or any(not isinstance(item, str) or not item for item in sources):
        raise SyncError("import_sources must be a list of source names")
    interval = config.get("interval_seconds", 60)
    if type(interval) is not int or interval < 1:
        raise SyncError("interval_seconds must be a positive integer")
    tracker = (path.parent / config["tracker"]).resolve()
    return {**config, "tracker": str(tracker), "interval_seconds": interval}


def reconcile(tix, bd, node, issue_id, identity, current, check):
    task = field(node, "id")
    status = tix("status", "--", task)
    if status["id"] != task or status["path"] != field(node, "path") or status["status"] not in STATUSES:
        raise SyncError("task status does not match the export")
    title = field(node, "title")
    desired = {"title": title, "status": "closed" if status["status"] == "completed" else "open"}
    if current is None:
        if identity is None:
            raise SyncError("imported issue is absent from the configured tracker")
        if check:
            return "pending"
        bd("create", f"--id={issue_id}", f"--title={title}", f"--external-ref={identity}")
        if desired["status"] == "closed":
            bd("update", "--status=closed", "--", issue_id)
        return "updated"
    if identity is not None and current.get("external_ref") != identity:
        raise SyncError("native issue ID belongs to a different issue")
    changes = [f"--{key}={value}" for key, value in desired.items() if current.get(key) != value]
    if not changes:
        return "current"
    if check:
        return "pending"
    bd("update", *changes, "--", issue_id)
    return "updated"


def poll(config, check=False):
    report = dict.fromkeys(("current", "updated", "pending", "failed"), 0)

    def tix(*args, body=None):
        return call(["tix", "--origin", config["origin"], f"--project={config['project']}", *args], None, body)

    def bd(*args):
        return call(["bd", "--sandbox", "--json", "--dolt-auto-commit=on", *args], config["tracker"])

    selection = {"mode": "forest", "history_limit": 0}
    nodes = tix("export", "jsonld", "-", body=selection)["@graph"]
    candidates = []
    for node in nodes:
        if not node.get(VOCAB + "path") or not field(node, "path").startswith(config["scope"]):
            continue
        try:
            issue_id, identity = target(config, node)
            candidates.append((issue_id, identity, node))
        except (SyncError, KeyError, TypeError, ValueError) as error:
            report["failed"] += 1
            print(str(error) if isinstance(error, SyncError) else "invalid exported task", file=sys.stderr)

    counts = Counter(issue_id for issue_id, _, _ in candidates)
    for issue_id, count in counts.items():
        if count > 1:
            report["failed"] += count
            print(f"{issue_id}: multiple tasks map to this issue", file=sys.stderr)
    lists = []
    exact = []
    for item in candidates:
        if counts[item[0]] == 1:
            (lists if LIST_ID.fullmatch(item[0]) else exact).append(item)
    lookups = [
        ((item,), ("show", f"--id={item[0]}")) for item in exact
    ]
    for start in range(0, len(lists), 50):
        batch = lists[start:start + 50]
        ids = ",".join(item[0] for item in batch)
        lookups.append((batch, ("list", "--all", "--include-gates", "--limit=0", f"--id={ids}")))
    for batch, args in lookups:
        try:
            found = {issue["id"]: issue for issue in bd(*args)}
        except (SyncError, KeyError, TypeError):
            report["failed"] += len(batch)
            print("tracker lookup failed", file=sys.stderr)
            continue
        for issue_id, identity, node in batch:
            try:
                outcome = reconcile(tix, bd, node, issue_id, identity, found.get(issue_id), check)
                report[outcome] += 1
            except (SyncError, KeyError, TypeError, ValueError) as error:
                report["failed"] += 1
                reason = str(error) if isinstance(error, SyncError) else "invalid task or issue response"
                print(f"{issue_id}: {reason}", file=sys.stderr)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="reconcile one snapshot")
    mode.add_argument("--check", action="store_true", help="report differences without updating Beads")
    args = parser.parse_args(argv)
    while True:
        try:
            config = configuration(args.config)
        except (OSError, ValueError, SyncError) as error:
            print(str(error) if isinstance(error, SyncError) else "cannot read project configuration", file=sys.stderr)
            return 2
        if config is None:
            return 0
        try:
            report = poll(config, check=args.check)
        except (SyncError, KeyError, TypeError, ValueError):
            print("project snapshot failed", file=sys.stderr)
            report = {"current": 0, "updated": 0, "pending": 0, "failed": 1}
        print(json.dumps(report), flush=True)
        if args.once or args.check:
            return int(bool(report["pending"] or report["failed"]))
        time.sleep(config["interval_seconds"])


if __name__ == "__main__":
    raise SystemExit(main())
