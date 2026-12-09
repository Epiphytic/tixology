"""Verify the local and signed fences for an expired, reassigned generation."""
from contextlib import closing
from pathlib import Path
import json
import os
import re
import sqlite3
import stat
import subprocess
from urllib.parse import quote

from detached_release import operation_matches, signed_release


def process_birth(pid):
    result = subprocess.run(
        ["ps", "-p", str(pid), "-o", "lstart="],
        capture_output=True, text=True, timeout=4,
    )
    birth = result.stdout.strip()
    if result.returncode == 1 and not birth and not result.stderr:
        return None
    if result.returncode or not birth or "\n" in birth:
        raise RuntimeError("cannot verify process birth")
    return birth


def retired(checkpoint):
    pid = checkpoint.get("supervisor_pid")
    if type(pid) is not int or pid < 2 or not checkpoint.get("supervisor_birth"):
        return False
    if process_birth(pid) is not None:
        return False
    groups = subprocess.check_output(["ps", "-axo", "pgid=,stat="], text=True, timeout=4)
    return not any(group == str(pid) and not state.startswith("Z")
                   for group, state in (line.split() for line in groups.splitlines()))


def live(status, ticket, now):
    return (status.get("id") == ticket and status.get("status") == "claimed"
            and re.fullmatch(r"[0-9a-f]{64}", status.get("claimant") or "")
            and re.fullmatch(r"[0-9a-f]{64}", status.get("generation") or "")
            and type(status.get("expires_at")) is int and status["expires_at"] > now)


def reassigned(checkpoint, status, now):
    expiry = checkpoint.get("expires_at")
    path = checkpoint.get("path")
    return (type(expiry) is int and expiry <= now
            and isinstance(path, str) and path.startswith("/task/") and path.endswith("/")
            and status.get("path") == path and live(status, checkpoint["ticket"], now)
            and status["claimant"] != checkpoint["owner"]
            and status["generation"] != checkpoint["generation"])


def same_reassignment(checkpoint, status, now):
    return reassigned(checkpoint, status, now) and all(
        status[key] == checkpoint["replacement"][key]
        for key in ("id", "path", "claimant", "generation")
    ) and status["expires_at"] >= checkpoint["replacement"]["expires_at"]


def verified_replacement(checkpoint, signed_status, read_receipt, now):
    """Verify the recorded replacement lease or its exact terminal completion."""
    ticket = checkpoint["ticket"]
    status = signed_status(ticket)
    if same_reassignment(checkpoint, status, now):
        return True
    replacement = checkpoint["replacement"]
    original_expiry = checkpoint["expires_at"]
    path = checkpoint["path"]
    if (status.get("status") != "completed" or status.get("id") != ticket
            or status.get("path") != path or type(original_expiry) is not int
            or original_expiry > now or not reassigned(checkpoint, replacement, original_expiry)):
        return False
    receipt = read_receipt(f"/tasks/{ticket}/revision/effective")
    if not isinstance(receipt, dict):
        return False
    task, completion = receipt.get("task"), receipt.get("completion")
    if not isinstance(task, dict) or not isinstance(completion, dict):
        return False
    completed_at = completion.get("completed_at")
    return (task.get("id") == ticket and task.get("path") == path
            and completion.get("owner") == replacement["claimant"]
            and completion.get("generation") == replacement["generation"]
            and type(completed_at) is int and original_expiry <= completed_at <= now
            and signed_status(ticket) == status)


def prior_binding(common, slot, checkpoint, active):
    path = Path(checkpoint["binding"])
    if (path.name != "binding.json" or path.parent.parent != slot / "loop"
            or path.resolve(strict=True) != path):
        return False
    bound = common.binding_snapshot(path)
    return all(bound[key] == active[key] == checkpoint[key]
               for key in ("ticket", "claim", "generation")) and (
        bound["signer"] == active["signer"] == checkpoint["owner"]
    )


def settled(common, slot, signed_status, read_receipt, owner, now, *, successor=None):
    """Check all retained claim journals and look for other live local claims."""
    tickets = set()
    released_archives = set()
    operations = {}
    for path in sorted((slot / "loop").glob("*/binding.json")):
        if path.resolve(strict=True) != path:
            return False
        bound = common.binding_snapshot(path)
        journal = path.with_suffix(".json.sqlite3")
        for file in (journal, Path(f"{journal}-wal"), Path(f"{journal}-shm"),
                     Path(f"{journal}-journal")):
            if file.is_symlink() or (file.exists() and not file.is_file()):
                return False
        outbox = common.inspect_outbox(path)
        if common.unsettled(outbox):
            return False
        ticket = bound["ticket"]
        if journal.exists():
            with closing(sqlite3.connect(f"file:{quote(str(journal), safe='/')}?mode=ro",
                                         uri=True, timeout=2)) as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='handoff' AND type='table'").fetchone():
                    rows = db.execute("SELECT payload, armed FROM handoff").fetchmany(2)
                    if rows:
                        if len(rows) != 1:
                            return False
                        raw, armed = rows[0]
                        # The selector transition preserves the old journal after
                        # releasing the same operation from the new binding.
                        archived = (armed == 0 and path.parent.name.startswith("acknowledged-")
                                    and outbox["updates"]
                                    and all(state is None for state, _ in outbox["updates"]))
                        if armed != 1 and not archived:
                            return False
                        payload = json.loads(raw)
                        if (bound.get("signer") != owner or not isinstance(payload, dict)
                                or payload.get("project") != bound.get("project")
                                or not operation_matches(payload, bound)
                                or not signed_release({
                                    **bound, "operation_id": payload["operation_id"],
                                    "revision": payload["revision"],
                                }, read_receipt)):
                            return False
                        operation = payload["operation_id"]
                        if operations.setdefault(bound["claim"], operation) != operation:
                            return False
                        if archived:
                            released_archives.add(ticket)
        if ticket != successor and bound.get("signer") == owner:
            tickets.add(ticket)
    for ticket in sorted(tickets):
        status = signed_status(ticket)
        allowed = {"open", "completed", "claimed", "held", "awaiting_review"}
        if ticket in released_archives:
            allowed.update(("reviewing", "accepted"))
        if status.get("id") != ticket or status.get("status") not in allowed:
            return False
        if status["status"] == "claimed" and (
            not live(status, ticket, now) or status["claimant"] == owner
        ):
            return False
    return True


def checkpoint_path(slot, generation):
    if not re.fullmatch(r"[0-9a-f]{64}", generation or ""):
        raise ValueError("invalid expired claim generation")
    return slot / f"expired-reassignment-{generation}.json"


def activity_database(git_dir, environment):
    """Resolve the activity queue for the enrolled Git directory."""
    directory = Path(git_dir)
    marker = directory / "tixology-activity-worktree"
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077):
            return False
        fields = stream.read(128).decode("ascii").split()
    git_metadata = directory.stat()
    if (len(fields) != 3 or not re.fullmatch(r"[0-9a-f]{32}", fields[0])
            or fields[1:] != [str(git_metadata.st_dev), str(git_metadata.st_ino)]):
        return False
    base = Path(environment.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    database = base / "tixology" / "action-outbox" / f"{fields[0]}.sqlite3"
    metadata = database.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077 or not database.is_absolute()):
        return False
    return database


def activity_settled(git_dir, environment):
    database = activity_database(git_dir, environment)
    if database is None:
        return True
    if database is False:
        return False
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("BEGIN")
        return (db.execute("SELECT 1 FROM queue WHERE delivery != 'accepted' LIMIT 1").fetchone() is None
                and db.execute("SELECT 1 FROM overflow LIMIT 1").fetchone() is None)
