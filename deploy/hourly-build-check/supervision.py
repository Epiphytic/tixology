"""Verify hourly build supervision independently of the operator report."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

LEASE_MARGIN = 45
COMMAND_WINDOW = 20 * 60
BACKOFF = (5 * 60, 15 * 60, 30 * 60, 60 * 60)
HEALTHY = {"productive", "idle", "human_blocked"}
BINDING_FIELDS = ("origin", "project", "ticket", "signer", "generation", "claim")


def exact_binding(binding):
    if isinstance(binding, dict) and all(isinstance(binding.get(k), str) and binding[k] for k in BINDING_FIELDS):
        return tuple(binding[k] for k in BINDING_FIELDS)
    return None


def classify(row, now, duplicates):
    binding = row.get("binding")
    host_state = row.get("host_state")
    signed = row.get("signed")
    active = row.get("active_claim", bool(binding))
    if row.get("other_active") or exact_binding(binding) and binding["ticket"] in duplicates:
        return "duplicate_claim"
    if host_state == "unbound":
        return "unbound_host_activity"
    if not row.get("scope_verified"):
        return "scope_unverified"
    if active:
        if not isinstance(signed, dict):
            return "claim_unverified"
        if (not exact_binding(binding) or signed.get("id") != binding["ticket"]
                or signed.get("claimant") != binding["signer"] or row.get("owner") != binding["signer"]
                or signed.get("generation") != binding["generation"] or signed.get("status") != "claimed"):
            return "claim_mismatch"
        if type(signed.get("expires_at")) is not int or signed["expires_at"] < now + LEASE_MARGIN:
            return "lease_not_fresh"
        if host_state != "live":
            return "claimed_without_host" if host_state == "dead" else "host_unverified"
        command = row.get("command_at")
        if type(command) not in (int, float) or not max(now - COMMAND_WINDOW, row["host"]["birth"]) <= command <= now:
            return "no_recent_command"
        return "productive" if isinstance(row.get("ready"), list) else "queue_unknown"
    if host_state not in ("idle", "dead"):
        return "host_unverified"
    if not isinstance(row.get("ready"), list):
        return "queue_unknown"
    if row.get("role_work"):
        return "handoff_role_pending"
    if row["ready"]:
        return "eligible_work_without_host"
    return "human_blocked" if row.get("human_block") is True else "idle"


def assess(snapshot):
    rows = snapshot["slots"]
    counts = Counter(row["binding"]["ticket"] for row in rows
                     if exact_binding(row.get("binding")) and row.get("active_claim", True))
    for row in rows:
        counts.update(set(row.get("other_active", ())) - { (row.get("binding") or {}).get("ticket") })
    duplicate = {ticket for ticket, count in counts.items() if count > 1}
    issues = []
    slots = {}
    for row in rows:
        slot = row["slot"]
        state = classify(row, snapshot["sampled_at"], duplicate)
        slots[slot] = state
        if state not in HEALTHY:
            issue = {"slot": slot, "reason": state}
            if exact_binding(row.get("binding")) and (row.get("active_claim", True) or state == "handoff_role_pending"):
                issue["binding"] = row["binding"]
            if state == "eligible_work_without_host":
                issue["eligible"] = row["ready"]
            issues.append(issue)
        for binding in row.get("outstanding_roles", ()):
            if not any(issue.get("binding") == binding and issue["reason"] == "handoff_role_pending" for issue in issues):
                issues.append({"slot": slot, "reason": "handoff_role_pending", "binding": binding})
    for role in snapshot.get("role_issues", []):
        issues.append({"slot": role, "reason": "role_unverified"})
    if not rows:
        issues.append({"slot": "pool", "reason": "no_slot_evidence"})
    productive = sum(state == "productive" for state in slots.values())
    state = "unresolved" if issues else (
        "productive" if productive else "human_blocked" if "human_blocked" in slots.values() else "idle"
    )
    return {"state": state, "productivity": productive, "issues": issues, "slot_states": slots}


def read_json(path, default=None):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def write_json(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def issue_key(issue):
    binding = exact_binding(issue.get("binding"))
    reason = issue["reason"] if not binding or issue["reason"] == "handoff_role_pending" else ""
    return (issue["slot"], binding, reason)


def reconcile(prior, snapshot, result):
    pending = {issue_key(item): item for item in prior}
    receipts = {exact_binding(receipt): receipt["kind"] for receipt in snapshot.get("settled", [])
                if exact_binding(receipt) and receipt.get("kind") in {"completed", "released", "human_blocked"}}
    if any(receipt.get("kind") == "human_blocked" and exact_binding(receipt) in receipts
           for receipt in snapshot.get("settled", [])) and result["state"] == "idle":
        result["state"] = "human_blocked"
    rows = {row["slot"]: row for row in snapshot["slots"]}
    productive_rows = [row for row in rows.values() if result["slot_states"][row["slot"]] == "productive"]
    for key, item in pending.copy().items():
        slot, binding, _ = key
        if item["reason"] == "handoff_role_pending":
            cleared = receipts.get(binding) in {"completed", "human_blocked"}
        elif binding:
            # A signed claim for the same ticket can replace an expired one.
            # The productive row already proves the new signed generation and
            # excludes duplicate bindings. Unrelated progress cannot settle it.
            cleared = binding in receipts or any(
                worker["command_at"] >= item["since"]
                and exact_binding(worker["binding"])[:3] == binding[:3]
                for worker in productive_rows
            )
        elif item.get("eligible"):
            cleared = (any(worker["command_at"] >= item["since"] and worker["binding"]["ticket"] in item["eligible"]
                           for worker in productive_rows)
                       or any(ticket[2] in item["eligible"] for ticket in receipts))
        else:
            cleared = (result["slot_states"].get(slot) in HEALTHY
                       or item["reason"] == "role_unverified" and slot not in snapshot.get("role_issues", [])
                       or item["reason"] == "no_slot_evidence" and bool(rows))
        if cleared:
            del pending[key]
    for issue in result["issues"]:
        key = issue_key(issue)
        since = pending.get(key, {}).get("since", snapshot["sampled_at"])
        pending[key] = {**issue, "since": since}
    result["issues"] = list(pending.values())
    if pending:
        result["state"] = "unresolved"
    return result


def kick_due(result, now):
    at = result.get("sampled_at")
    if type(at) not in (int, float) or at > now:
        return True
    if result.get("state") in HEALTHY:
        return int(at) // 3600 < int(now) // 3600
    return now >= result.get("retry_after", 0)


@contextmanager
def supervisor_lock(state):
    lock_path = state / "supervisor.lock"
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield None
            return
        yield lock


def cycle(state, observe, operator, clock=time.time, *, wait=lambda: False, publisher=None, finish=None):
    """Hold one lock across observation, operation and signed readback."""
    with supervisor_lock(state) as lock:
        if lock is None:
            return {"state": "busy"}
        durable = state / "latest-check.json"
        prior = read_json(durable, {})
        before = observe()
        write_json(state / "observed.json", before)
        initial = reconcile(prior.get("issues", []), before, assess(before))
        now = clock()
        if not kick_due(prior, now):
            prior = {**prior, **initial, "sampled_at": before["sampled_at"]}
            write_json(durable, prior)
            return prior
        run = uuid.uuid4().hex
        attempt = prior.get("attempt", 0) + 1 if initial["issues"] else 1
        retry = now + BACKOFF[min(attempt - 1, len(BACKOFF) - 1)]
        result = dict(initial, state="unresolved", attempt=attempt, retry_after=retry,
                      sampled_at=before["sampled_at"], recovery_run_id=run,
                      recovery_started_ms=int(now * 1000), operation="observing")
        write_json(durable, result)
        if publisher:
            publisher()
        # Hold the lock through the operator even if the supervisor is interrupted.
        result["operation"] = "running"
        write_json(durable, result)
        try:
            result["operator_exit"] = operator(dict(result, lock_fd=lock.fileno()))
        except (subprocess.SubprocessError, OSError) as error:
            result["operator_error"] = type(error).__name__
        pending = initial["issues"]
        while True:
            after = observe()
            write_json(state / "observed-post.json", after)
            final = reconcile(pending, after, assess(after))
            pending = final["issues"]
            if final["state"] == "unresolved":
                retry = max(retry, after["sampled_at"] + BACKOFF[min(attempt - 1, len(BACKOFF) - 1)])
            result.update(final, sampled_at=after["sampled_at"], operation="observed", retry_after=retry)
            write_json(durable, result)
            if final["state"] in HEALTHY or not wait():
                break
        if finish:
            finish(result)
        return result


def utc(now):
    return datetime.fromtimestamp(now, timezone.utc).isoformat()
