#!/usr/bin/env python3
"""Compare a frozen recovery inventory with signed workflow readback."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from subprocess import PIPE, TimeoutExpired, run
from time import sleep
from urllib.parse import urlsplit

MAX_BYTES = 1_048_576
MAX_ITEMS = 4096
MAX_PAGE = 32
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
HEX = re.compile(r"[0-9a-f]{64}")


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def check_inventory(items, *, allow_unbound=False):
    if not isinstance(items, list) or not items or len(items) > MAX_ITEMS:
        raise ValueError(f"inventory must contain between 1 and {MAX_ITEMS} items")
    seen = set()
    required = {"task", "revision", "workflow_digest", "state"}
    optional = {"required_event", "sequence"}
    for record in items:
        if (not isinstance(record, dict) or not isinstance(record.get("task"), str)
                or not ID.fullmatch(record["task"]) or record["task"] in seen):
            raise ValueError("invalid or duplicated inventory task")
        seen.add(record["task"])
        if allow_unbound and record.keys() == {"task"}:
            continue
        if (not required <= record.keys() <= required | optional
                or type(record["revision"]) is not int or not 0 < record["revision"] < 2**63
                or not isinstance(record["state"], str) or not 0 < len(record["state"]) <= 512
                or not isinstance(record["workflow_digest"], str)
                or not HEX.fullmatch(record["workflow_digest"])
                or ("required_event" in record and (
                    not isinstance(record["required_event"], str)
                    or not HEX.fullmatch(record["required_event"])))
                or ("sequence" in record and (
                    type(record["sequence"]) is not int or not 0 < record["sequence"] < 2**63))):
            raise ValueError("invalid inventory evidence")


def frozen_manifest(raw, inventory_id, raw_digest, evidence):
    if not ID.fullmatch(inventory_id) or not HEX.fullmatch(raw_digest):
        raise ValueError("invalid frozen inventory identity or checksum")
    if sha256(raw).hexdigest() != raw_digest:
        raise ValueError("frozen inventory checksum differs")
    source = json.loads(raw)
    if (not isinstance(source, list) or not source or len(source) > MAX_ITEMS
            or any(not isinstance(entry, dict) or not isinstance(entry.get("id"), str)
                   for entry in source)):
        raise ValueError("invalid frozen inventory rows")
    rows = [{"task": entry["id"]} for entry in source]
    check_inventory(rows, allow_unbound=True)
    if evidence:
        check_inventory(evidence)
    elif evidence != []:
        raise ValueError("invalid frozen inventory evidence")
    by_task = {item["task"]: item for item in evidence}
    if not by_task.keys() <= {row["task"] for row in rows}:
        raise ValueError("evidence contains a task outside the inventory")
    return [by_task.get(row["task"], row) for row in rows]


def classify(record, view):
    result = {"task": record["task"], "expected": {k: v for k, v in record.items() if k != "task"}}
    if view is None:
        return dict(result, status="skipped_unavailable")
    if not isinstance(view, dict):
        raise ValueError("invalid workflow readback")
    pin = view.get("workflow")
    if pin is None:
        return dict(result, status="skipped_unpinned")
    if not isinstance(pin, dict):
        raise ValueError("invalid workflow pin")
    receipts = view.get("receipts", [])
    if not isinstance(receipts, list) or any(not isinstance(row, dict) for row in receipts):
        raise ValueError("invalid workflow receipt readback")
    scope = {"revision": view.get("work_revision"), "workflow_digest": pin.get("digest"),
             "state": pin.get("state")}
    sequences = [row["sequence"] for row in receipts if type(row.get("sequence")) is int]
    if sequences:
        scope["sequence"] = max(sequences)
    result["observed"] = scope
    if "revision" not in record:
        return dict(result, status="skipped_missing_frozen_scope")
    if any(record.get(key, value) != value for key, value in scope.items()) or (
            "sequence" in record and "sequence" not in scope):
        return dict(result, status="stale")
    event = record.get("required_event")
    for receipt in receipts:
        if (event and receipt.get("event_id") == event and receipt.get("to_state") == scope["state"]
                and receipt.get("work_revision") == scope["revision"]
                and receipt.get("workflow_digest") == scope["workflow_digest"]
                and ("sequence" not in record or receipt.get("sequence") == record["sequence"])):
            return dict(result, status="preview_match", evidence_event=event)
    return dict(result, status="investigate_missing_evidence")


def open_ledger(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    except FileExistsError:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("ledger must be a private regular file")
    return sqlite3.connect(path, timeout=5)


def scan(path, origin, project, inventory_id, items, limit, read, *, signer_scope=None, raw_digest=None):
    check_inventory(items, allow_unbound=raw_digest is not None)
    if not 1 <= limit <= MAX_PAGE:
        raise ValueError(f"page size must be 1 to {MAX_PAGE}")
    digest = sha256(encode(items).encode()).hexdigest()
    scope = sha256(encode([origin, project, signer_scope, inventory_id, raw_digest, digest]).encode()).hexdigest()
    with closing(open_ledger(path)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS cursor (
                id INTEGER PRIMARY KEY CHECK (id = 1), scope TEXT NOT NULL, generation INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS observations (task TEXT PRIMARY KEY, result TEXT NOT NULL);
        """)
        db.execute("INSERT INTO cursor VALUES (1, ?, 0) ON CONFLICT DO NOTHING", (scope,))
        db.commit()
        saved_scope, generation = db.execute("SELECT scope, generation FROM cursor WHERE id = 1").fetchone()
        if saved_scope != scope or not 0 <= generation < 2**63 - MAX_PAGE:
            raise ValueError("ledger is bound to a different inventory or scope")
        observations = []
        changed = 0
        position = generation % len(items)
        for _ in range(min(limit, len(items) - position)):
            item = items[position]
            result = classify(item, read(item["task"]))
            next_position = (position + 1) % len(items)
            with db:
                advanced = db.execute("UPDATE cursor SET generation = generation + 1 WHERE id = 1 AND generation = ?",
                                      (generation,))
                if advanced.rowcount != 1:
                    raise RuntimeError("another reconciliation scan advanced the cursor")
                changed += db.execute("""
                    INSERT INTO observations VALUES (?, ?)
                    ON CONFLICT(task) DO UPDATE SET result = excluded.result
                    WHERE observations.result <> excluded.result
                """, (item["task"], encode(result))).rowcount
            observations.append(result)
            position = next_position
            generation += 1
        return {"mode": "preview", "inventory_id": inventory_id, "inventory_sha256": digest,
                "source_sha256": raw_digest, "cursor": position,
            "changed": changed, "observations": observations}


def read_workflow(tix, origin, project, task):
    base = [tix, "--origin", origin, "--project", project]
    try:
        completed = run([*base, "request", "GET", "/tasks/" + task + "/workflow"],
                        stdout=PIPE, stderr=PIPE, timeout=30, check=False)
    except TimeoutExpired as error:
        raise RuntimeError(f"signed workflow read timed out for inventory entry {task}; rerun to resume") from error
    if completed.returncode == 0:
        return json.loads(completed.stdout)
    # The server makes hidden tasks indistinguishable from absent tasks.
    heading, _, body = completed.stderr.rstrip().rpartition(b"\n")
    if heading.endswith(b": HTTP 404 Not Found"):
        try:
            if json.loads(body) == {"error": "node not found"}:
                return None
        except ValueError:
            pass
    raise RuntimeError(f"signed workflow read failed for inventory entry {task}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix", default="tix")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--run-id", help="Identifier of a raw frozen recovery inventory")
    parser.add_argument("--inventory-sha256", help="SHA-256 of exact raw inventory bytes")
    parser.add_argument("--evidence", type=Path, help="Exact frozen workflow scope for known inventory tasks")
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--page-size", type=int, default=16)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--all", action="store_true", help="Read through the end of the frozen inventory")
    mode.add_argument("--interval", type=int, help="Seconds between preview pages")
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    loopback = origin.hostname in {"localhost", "127.0.0.1", "::1"}
    if (not origin.hostname or not (origin.scheme == "https" or (loopback and origin.scheme == "http"))
            or origin.username or origin.password or origin.path or origin.query or origin.fragment
            or not ID.fullmatch(args.project) or (args.interval is not None and args.interval < 1)):
        parser.error("invalid project, origin or interval")
    def bounded_read(path):
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("inventory or evidence exceeds the size limit")
        return raw

    raw = bounded_read(args.inventory)
    if args.run_id and args.inventory_sha256:
        evidence = json.loads(bounded_read(args.evidence)) if args.evidence else []
        inventory_id = args.run_id
        items = frozen_manifest(raw, inventory_id, args.inventory_sha256, evidence)
    elif args.run_id or args.inventory_sha256 or args.evidence:
        parser.error("raw inventories require both --run-id and --inventory-sha256")
    else:
        manifest = json.loads(raw)
        if (not isinstance(manifest, dict) or set(manifest) != {"inventory_id", "items"}
                or not isinstance(manifest["inventory_id"], str) or not ID.fullmatch(manifest["inventory_id"])):
            parser.error("invalid recovery inventory manifest")
        inventory_id, items = manifest["inventory_id"], manifest["items"]
    signer = run([args.tix, "--origin", args.origin, "--project", args.project, "pubkey"],
                 stdout=PIPE, stderr=PIPE, timeout=30, check=False)
    signer_scope = signer.stdout.decode().strip()
    if signer.returncode or not HEX.fullmatch(signer_scope):
        parser.error("could not resolve a scoped signing identity")

    def read(task):
        return read_workflow(args.tix, args.origin, args.project, task)

    while True:
        page = scan(args.ledger, args.origin, args.project, inventory_id, items, args.page_size, read,
                    signer_scope=signer_scope, raw_digest=args.inventory_sha256)
        print(encode(page), flush=True)
        if args.all and page["cursor"]:
            continue
        if args.interval is None:
            break
        sleep(args.interval)


if __name__ == "__main__":
    try:
        main()
    except TimeoutExpired:
        raise SystemExit("signed identity lookup timed out; rerun to resume")
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
        raise SystemExit(str(error))
