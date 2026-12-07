"""Persist explicit release intent, gated by clean supervised exit."""
from contextlib import closing
import hashlib
import json
import re
import sqlite3
import subprocess

PROTOCOL = "detached-review-v1"
ENABLED = "TIXOLOGY_SUPERVISED_HANDOFF"


def database(path):
    return sqlite3.connect(path.with_suffix(".json.sqlite3"), timeout=8)


def load(path, *, armed=False):
    file = path.with_suffix(".json.sqlite3")
    if not file.exists():
        return None
    with closing(database(path)) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='handoff'").fetchone() is None:
            return None
        row = db.execute("SELECT payload, armed FROM handoff").fetchone()
    return json.loads(row[0]) if row and (not armed or row[1]) else None


def prepare(path, binding, context, mode, selector, evidence):
    release = "submit" if mode == "prepare-review-handoff" else "hold"
    field = "artifact_head" if release == "submit" else "next_owner"
    size = 40 if release == "submit" else 64
    evidence = (evidence or "").strip()
    if not re.fullmatch(rf"[0-9a-f]{{{size}}}", selector or "") or not evidence:
        raise ValueError("handoff requires an exact selector and non-empty evidence")
    if len(evidence.encode()) > 16_384:
        raise ValueError("handoff evidence exceeds the comment limit")
    revision = context.get("revision")
    if context["task"]["id"] != binding["ticket"] or type(revision) is not int or revision < 1:
        raise ValueError("handoff context does not match the bound ticket revision")
    payload = {key: binding[key] for key in ("project", "ticket", "claim", "generation")}
    payload.update(protocol=PROTOCOL, action=release, revision=revision, evidence=evidence)
    payload[field] = selector
    payload["operation_id"] = hashlib.sha256(encoded(payload).encode()).hexdigest()
    with closing(database(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if (db.execute("SELECT 1 FROM completion_request").fetchone()
                or db.execute("SELECT 1 FROM updates WHERE state IS NOT NULL").fetchone()):
            raise ValueError("completion and detached handoff cannot share a claim")
        row = db.execute("SELECT payload FROM handoff").fetchone()
        if row is None:
            db.execute("INSERT INTO handoff VALUES (?, 0)", (encoded(payload),))
        elif row[0] != encoded(payload):
            raise ValueError("a different detached handoff is already prepared")
    return payload["operation_id"]


def encoded(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def arm(path, payload):
    with closing(database(path)) as db, db:
        if db.execute("UPDATE handoff SET armed=1 WHERE payload=?", (encoded(payload),)).rowcount != 1:
            raise ValueError("prepared handoff changed before release")


def command(binary, env, *args, body=None):
    return subprocess.run([binary, *args], env=env, input=body or "", text=True,
                          capture_output=True, timeout=30)


def supported(binary, binding, env):
    route = f"/tasks/{binding['ticket']}/detached-review"
    result = command(binary, env, "request", "GET", route)
    if result.returncode:
        if "HTTP 404" in result.stderr:
            return False
        raise ValueError("could not negotiate detached handoff support")
    capability = json.loads(result.stdout)
    return capability.get("protocol") == PROTOCOL and capability.get("supported") is True


def settle(binary, binding, payload, env, *, recovering=False):
    if (payload["protocol"] != PROTOCOL or payload["action"] not in {"submit", "hold"}
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", binding["ticket"])
            or any(payload[key] != binding[key] for key in ("project", "ticket", "claim", "generation"))):
        raise ValueError("prepared handoff belongs to another claim")
    owner = command(binary, env, "pubkey")
    if owner.returncode or owner.stdout.strip() != binding["signer"]:
        raise ValueError("handoff signer does not match the retained binding")
    operation = payload["operation_id"]
    contents = {key: value for key, value in payload.items() if key != "operation_id"}
    if operation != hashlib.sha256(encoded(contents).encode()).hexdigest():
        raise ValueError("invalid handoff operation ID")
    route = f"/tasks/{binding['ticket']}/detached-review/receipts/{operation}"

    def lookup():
        return command(binary, env, "request", "GET", route)

    if recovering:
        result = lookup()
        if result.returncode and "HTTP 404" in result.stderr:
            result = None
    else:
        result = None
    if result is None:
        try:
            result = command(binary, env, "turn-update", "--stdin", body=encoded(payload))
        except subprocess.TimeoutExpired:
            result = None
        if result is None or result.returncode:
            result = lookup()
    if result.returncode:
        raise ValueError("the service did not acknowledge detached handoff")
    receipt = json.loads(result.stdout)
    expected = {"task_id": binding["ticket"], "claim_id": binding["claim"],
                "generation": binding["generation"], "revision": payload["revision"],
                "operation_id": operation,
                "state": "awaiting_review" if payload["action"] == "submit" else "held"}
    if payload["action"] == "submit":
        expected["artifact_head"] = payload["artifact_head"]
    if receipt.get("released") is not True or any(receipt.get(k) != v for k, v in expected.items()):
        raise ValueError("detached handoff receipt does not acknowledge this exact lease release")
