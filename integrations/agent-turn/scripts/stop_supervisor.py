"""Persist and verify the restart barrier for an acknowledged managed Stop."""

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess

import assignment
from lease_heartbeat import exit_receipt, lock_host, require_idle_host
from tix_command import recovery_deadline, workspace_directory


POLICY = "stop-recovery.json"
NOTES = "stop-checkpoint-notes.json"
MAX_RECEIPT_PAGES = 1000


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def digest(value):
    return sha256(encoded(value).encode()).hexdigest()


def checkout(workspace, original=None):
    """Fingerprint a clean, named Git worktree without consulting a remote."""
    workspace = workspace.resolve(strict=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_GRAFT_FILE=os.devnull)

    def git(*args):
        return subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args],
            cwd=workspace, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=3,
        ).stdout.rstrip(b"\n")

    if Path(os.fsdecode(git("rev-parse", "--show-toplevel"))).resolve() != workspace:
        raise ValueError("Stop recovery requires the assigned Git worktree root")
    if git("status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching", "--ignore-submodules=none"):
        raise ValueError("Stop recovery requires a clean checkout")
    branch = git("symbolic-ref", "HEAD").decode()
    head = git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii")
    if not branch.startswith("refs/heads/") or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
        raise ValueError("Stop recovery requires an exact branch and commit")
    tree = git("rev-parse", "--verify", "HEAD^{tree}").decode("ascii")
    if original:
        baseline = original["head"]
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", baseline) or tree == original["tree"]:
            raise ValueError("Stop checkpoint did not advance the assigned tree")
        git("merge-base", "--is-ancestor", baseline, head)
    metadata = workspace.stat()
    return {"workspace": str(workspace), "device": metadata.st_dev, "inode": metadata.st_ino,
            "branch": branch, "head": head, "tree": tree}


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_private(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)


def prepare_notes(binding, proof, notes):
    policy = assignment.private_json(binding.with_name(POLICY))
    if any(proof[key] != policy[key] for key in ("binding", "revision", "workflow")):
        raise ValueError("checkpoint notes differ from the authorized assignment")
    fields = ("accepted_work", "remaining_objectives", "tests", "evidence", "blockers", "ontology",
              "next_action")
    if (not isinstance(notes, dict) or notes.keys() != set(fields) or any(
            not isinstance(notes[key], str) or len(notes[key].encode()) > 512 for key in fields)
            or not all(notes[key].strip() for key in ("accepted_work", "remaining_objectives", "next_action"))):
        raise ValueError("provide bounded checkpoint notes for accepted work, remaining objectives and next action")
    root = Path(policy["original"]["workspace"])
    commit = checkout(root, policy["original"])["head"]
    write_private(binding.with_name(NOTES), {"attempt": proof["attempt"], "head": commit, "notes": notes})


def prepare(binding, bound, context, workspace):
    assignment.require_generation(bound)
    raw = context.read_bytes()
    snapshot = json.loads(raw)
    revision = snapshot.get("revision")
    if type(revision) is not int or revision < 1 or snapshot["task"]["id"] != bound["ticket"]:
        raise ValueError("Stop recovery requires the assigned work revision")
    original = checkout(workspace)
    policy = {"binding": bound, "context_sha256": sha256(raw).hexdigest(), "revision": revision,
              "workflow": assignment.workflow_authority(snapshot), "original": original}
    write_private(binding.with_name(POLICY), policy)


def freeze(database, binding, turn, proof, workspace):
    """Snapshot progress only for an opted-in, locally authorized Stop."""
    try:
        policy = assignment.private_json(binding.with_name(POLICY))
    except FileNotFoundError:
        return None
    if any(proof[key] != policy[key] for key in ("binding", "revision", "workflow")):
        raise ValueError("Stop checkpoint differs from the authorized assignment")
    try:
        original = policy["original"]
        notes = assignment.private_json(binding.with_name(NOTES))
        root = Path(original["workspace"])
        if workspace and Path(workspace).resolve() != root:
            raise ValueError("checkpoint workspace differs from the assigned root")
        work = checkout(root, original)
    except (ValueError, OSError, subprocess.SubprocessError):
        return None
    if notes.get("attempt") != proof["attempt"] or notes.get("head") != work["head"]:
        return None
    if work["head"] == original["head"] or any(work[key] != original[key] for key in (
            "workspace", "device", "inode", "branch")):
        return None
    checkpoint = {"turn_id": turn, "proof": proof, "policy_sha256": digest(policy), "work": work,
                  "notes": notes["notes"], "budget": {"restarts_used": 0, "restarts_limit": 1}}
    database.execute("""
        CREATE TABLE IF NOT EXISTS stop_checkpoints (
            turn_id TEXT PRIMARY KEY,
            checkpoint TEXT NOT NULL
        )
    """)
    database.execute("INSERT INTO stop_checkpoints VALUES (?, ?)", (turn, encoded(checkpoint)))
    return digest(checkpoint)


def signed_receipt(proof, payload, env, deadline):
    """Read a committed update by its exact payload, including its revision if supplied."""
    binding = proof["binding"]
    expected = {"kind": "turn_update", "task_id": binding["ticket"], "claim_id": binding["claim"],
                "owner": binding["signer"], "turn_id": payload["turn_id"], "comment": payload["comment"],
                "state": payload.get("state")}
    cursor = 0
    for _ in range(MAX_RECEIPT_PAGES):
        page = assignment.signed_read(proof, env, deadline, "comments", binding["ticket"], "--after", str(cursor))
        for row in page["updates"]:
            if all(row.get(field) == value for field, value in expected.items()) and "review_ready" not in row:
                if "revision" in payload and row.get("revision") != payload["revision"]:
                    raise ValueError("signed turn receipt cannot prove the original revision")
                return True
        after = page["next_cursor"]
        if after is None:
            return False
        if type(after) is not int or after <= cursor or after != page["cursor"]:
            raise ValueError("invalid signed turn receipt cursor")
        cursor = after
    raise ValueError("signed turn receipt scan limit reached")


def save_settlement(binding, bound, evidence):
    path = binding.with_name("stop-settlement.json")
    audit = {"binding": bound, "settlement": evidence}
    outbox = binding.with_suffix(".json.sqlite3")
    if outbox.is_file():
        with closing(sqlite3.connect(f"{outbox.as_uri()}?mode=ro", uri=True)) as database:
            if database.execute("SELECT 1 FROM sqlite_master WHERE name='stop_decision'").fetchone():
                row = database.execute("""
                    SELECT stop_decision.turn_id, checkpoint_sha256, checkpoint
                    FROM stop_decision JOIN stop_checkpoints USING (turn_id)
                """).fetchone()
                if row:
                    audit["decision"] = {"turn_id": row[0], "checkpoint_sha256": row[1],
                                         "checkpoint": json.loads(row[2])}
    try:
        write_private(path, audit)
    except FileExistsError:
        if assignment.private_json(path) != audit:
            raise ValueError("existing Stop settlement evidence differs")


def read_policy(binding, bound, context):
    policy = assignment.private_json(binding.with_name(POLICY))
    if (policy["binding"] != bound or policy["context_sha256"] != sha256(context.read_bytes()).hexdigest()):
        raise ValueError("retained Stop recovery assignment or intake changed")
    return policy


def reserve(binding, bound, context, env):
    """Spend the single restart before launching, after signed and local verification."""
    with lock_host(binding):
        require_idle_host(binding, recovery_binding=bound)
        host = assignment.private_json(exit_receipt(binding))
        if (host["state"] == "review_required" and host.get("exit_status") in {129, 130, 143}
                or host.get("renewal") == "binding_changed"
                or not host.get("process_start")):
            raise ValueError("Stop recovery is unavailable after cancellation or an invalid host receipt")
        policy = read_policy(binding, bound, context)
        outbox = binding.with_suffix(".json.sqlite3")
        if not outbox.exists():
            raise ValueError("no durable Stop acknowledgment; retained for reconciliation")
        with closing(sqlite3.connect(f"{outbox.as_uri()}?mode=rw", uri=True, timeout=3)) as database, database:
            return reserve_checkpoint(database, binding, policy, env)


def reserve_checkpoint(database, binding, policy, env):
    database.execute("BEGIN IMMEDIATE")
    database.execute("""
        CREATE TABLE IF NOT EXISTS stop_decision (
            claim TEXT NOT NULL, generation TEXT NOT NULL, turn_id TEXT NOT NULL,
            checkpoint_sha256 TEXT NOT NULL,
            PRIMARY KEY (claim, generation, turn_id)
        )
    """)
    identity = policy["binding"]
    if database.execute("SELECT 1 FROM stop_decision").fetchone():
        raise ValueError("Stop checkpoint restart already reserved")
    if not database.execute("SELECT 1 FROM sqlite_master WHERE name='stop_checkpoints'").fetchone():
        raise ValueError("no eligible Stop checkpoint; retained for reconciliation")
    if (database.execute("SELECT 1 FROM completion_request").fetchone()
            or database.execute("SELECT 1 FROM handoff").fetchone()):
        raise ValueError("Stop recovery requires an informational turn without release intent")
    rows = database.execute("""
        SELECT updates.turn_id, payload, state, delivery, update_authority.proof, checkpoint
        FROM updates
        LEFT JOIN update_authority USING (turn_id)
        LEFT JOIN stop_checkpoints USING (turn_id)
        ORDER BY updates.rowid
    """).fetchall()
    if not rows or any(row[2] is not None or row[3] == "rejected" or row[4] is None for row in rows):
        raise ValueError("Stop recovery requires informational updates with managed authority")
    turn, payload, _, _, proof, checkpoint = rows[-1]
    if checkpoint is None:
        raise ValueError("latest Stop has no eligible checkpoint")
    payload, proof, checkpoint = json.loads(payload), json.loads(proof), json.loads(checkpoint)
    checkpoint_digest = digest(checkpoint)
    if (checkpoint["turn_id"] != turn or checkpoint["proof"] != proof
            or checkpoint["policy_sha256"] != digest(policy)
            or payload["turn_id"] != turn or not payload["comment"].endswith(f" [checkpoint {checkpoint_digest}]")):
        raise ValueError("retained Stop checkpoint does not match its frozen payload")
    checkpoint_work = checkpoint["work"]
    workspace = Path(workspace_directory(env) or os.getcwd())
    original = policy["original"]
    if str(workspace.resolve()) != original["workspace"] or checkout(workspace, original) != checkpoint_work:
        raise ValueError("the current checkout differs from the acknowledged Stop checkpoint")

    deadline = recovery_deadline()
    for recorded_turn, payload, _, _, proof, _ in rows:
        payload, proof = json.loads(payload), json.loads(proof)
        if (any(proof[key] != policy[key] for key in ("binding", "revision", "workflow"))
                or payload != {**{key: identity[key] for key in ("project", "ticket", "claim")},
                               "turn_id": recorded_turn, "comment": payload["comment"]}):
            raise ValueError("retained Stop update differs from the assignment")
        if not signed_receipt(proof, payload, env, deadline):
            raise ValueError("no signed Stop acknowledgment; retained for reconciliation")
    assignment.verify_current(proof, binding, env, deadline)
    if checkout(workspace, original) != checkpoint_work:
        raise ValueError("the checkout changed while reconciling the Stop acknowledgment")
    database.execute("UPDATE updates SET delivery='accepted'")
    database.execute("INSERT INTO stop_decision VALUES (?, ?, ?, ?)",
                     (identity["claim"], identity["generation"], turn, checkpoint_digest))
    return {"turn_id": turn, "checkpoint": checkpoint_work, "notes": checkpoint["notes"],
            "budget": {"restarts_used": 1, "restarts_limit": 1}}
