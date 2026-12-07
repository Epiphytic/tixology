"""Persist explicit release intent, gated by clean supervised exit."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import sqlite3
import subprocess
import tempfile
import uuid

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



def checkpoint(archive, workspace, binding, head=None, *, limit=256 * 1024 * 1024):
    """Persist only the selected commit and reachable history in a shared private archive."""
    if not archive.is_absolute() or not 1024 <= limit <= 1024 ** 3:
        raise ValueError("invalid shared checkpoint archive or size limit")
    archive = archive.resolve(strict=True)
    def private(directory):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("checkpoint archive must be private and user-owned")

    def git(*args, capped=False, cwd=workspace):
        def limit_file():
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        result = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=30,
                                preexec_fn=limit_file if capped else None)
        if result.returncode:
            raise ValueError("could not create or verify the exact Git checkpoint within its limit")
        return result.stdout.strip()

    private(archive)
    ticket, generation = binding["ticket"], binding["generation"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket) or not re.fullmatch(r"[0-9a-f]{64}", generation):
        raise ValueError("invalid claim identity for checkpoint archive")
    if git("status", "--porcelain"):
        raise ValueError("checkpoint handoff requires a clean worktree")
    head = head or git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", head) or git("cat-file", "-t", head) != "commit":
        raise ValueError("checkpoint requires an exact Git commit")

    directory = archive
    for segment in (ticket, generation):
        directory = directory / segment
        directory.mkdir(mode=0o700, exist_ok=True)
        private(directory)
    bundle = directory / f"{head}.bundle"
    if not bundle.exists():
        ref = f"refs/tixology/handoff/{uuid.uuid4().hex}"
        git("update-ref", ref, head)
        try:
            with tempfile.TemporaryDirectory(prefix=".checkpoint-", dir=directory) as temporary:
                draft = Path(temporary) / "checkpoint.bundle"
                git("bundle", "create", str(draft), ref, capped=True)
                git("bundle", "verify", str(draft))
                draft.chmod(0o600)
                try:
                    os.link(draft, bundle)
                except FileExistsError:
                    pass
        finally:
            git("update-ref", "-d", ref, head)
    info = bundle.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or not 0 < info.st_size <= limit):
        raise ValueError("checkpoint bundle is unsafe or exceeds its limit")
    refs = git("bundle", "list-heads", str(bundle)).splitlines()
    if len(refs) != 1 or refs[0].split()[0] != head:
        raise ValueError("checkpoint bundle does not contain exactly the selected head")
    with tempfile.TemporaryDirectory(prefix=".verify-", dir=directory) as temporary:
        git("init", "--bare", "--quiet", cwd=temporary)
        git("bundle", "unbundle", str(bundle), cwd=temporary)
        if git("cat-file", "-t", head, cwd=temporary) != "commit":
            raise ValueError("checkpoint cannot be independently restored")
    digest = hashlib.sha256()
    with bundle.open("rb") as content:
        for chunk in iter(lambda: content.read(128 * 1024), b""):
            digest.update(chunk)
    return f"Verified shared Git checkpoint: {bundle} (head {head}, SHA-256 {digest.hexdigest()})."

def prepare(path, binding, context, mode, selector, evidence, workspace):
    release = "submit" if mode == "prepare-review-handoff" else "hold"
    field = "artifact_head" if release == "submit" else "next_owner"
    size = 40 if release == "submit" else 64
    evidence = (evidence or "").strip()
    if not re.fullmatch(rf"[0-9a-f]{{{size}}}", selector or "") or not evidence:
        raise ValueError("handoff requires an exact selector and non-empty evidence")
    archive = os.environ.get("TIXOLOGY_HANDOFF_CHECKPOINTS")
    if archive:
        limit = int(os.environ.get("TIXOLOGY_HANDOFF_CHECKPOINT_MAX_BYTES", str(256 * 1024 * 1024)))
        evidence += "\n" + checkpoint(Path(archive), workspace, binding,
                                       selector if release == "submit" else None, limit=limit)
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
