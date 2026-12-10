"""Verify hourly build supervision independently of the operator report."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time
import uuid

LEASE_MARGIN = 45
COMMAND_WINDOW = 20 * 60
BACKOFF = (5 * 60, 15 * 60, 30 * 60, 60 * 60)
HEALTHY = {"productive", "queue_complete"}
DEV = ("https://tix.dev.epiphytic.org", "tixology")
QUEUE_WINDOW = 8
VERIFICATION_VERSION = 3
WORK_OPERATIONS = {"build", "edit", "test", "diagnostic"}
BINDING_FIELDS = ("origin", "project", "ticket", "signer", "generation", "claim")
OBSERVATION_ERRORS = (OSError, KeyError, TypeError, ValueError, RuntimeError, AssertionError,
                      subprocess.SubprocessError, sqlite3.Error)
CLAIM_ISSUES = {"claim_unverified", "claim_mismatch", "lease_not_fresh", "claimed_without_host"}


def exact_binding(binding):
    if isinstance(binding, dict) and all(isinstance(binding.get(k), str) and binding[k] for k in BINDING_FIELDS):
        return tuple(binding[k] for k in BINDING_FIELDS)
    return None


def finite_time(value):
    return type(value) in (int, float) and 0 <= value < 2**53 and math.isfinite(value)


def live_identity(row):
    host = row.get("host")
    if row.get("host_state") == "live" and isinstance(host, dict):
        pid, birth = host.get("pid"), host.get("birth")
        if type(pid) is int and pid > 1 and finite_time(birth):
            return pid, birth
    return None


def classify(row, now, duplicates, duplicate_pids):
    binding = row.get("binding")
    host_state = row.get("host_state")
    signed = row.get("signed")
    active = row.get("active_claim", bool(binding))
    if row.get("other_active") or exact_binding(binding) and binding["ticket"] in duplicates:
        return "duplicate_claim"
    identity = live_identity(row)
    if identity and identity[0] in duplicate_pids:
        return "duplicate_process"
    if host_state == "unbound":
        return "unbound_host_activity"
    if host_state == "missing":
        return "missing_slot"
    if not row.get("scope_verified"):
        return "scope_unverified"
    if row.get("human_block") is True:
        return "human_blocked"
    if row.get("role_work"):
        return "claim_review_pending" if row["role_work"] == "claim_review_pending" else "handoff_role_pending"
    if active:
        if not isinstance(signed, dict):
            return "claim_unverified"
        if (not exact_binding(binding) or signed.get("id") != binding["ticket"]
                or signed.get("claimant") != binding["signer"] or row.get("owner") != binding["signer"]
                or signed.get("generation") != binding["generation"] or signed.get("status") != "claimed"):
            return "claim_mismatch"
        if type(signed.get("expires_at")) is not int or signed["expires_at"] < now + LEASE_MARGIN:
            return "lease_not_fresh"
        if not identity:
            return "claimed_without_host" if host_state == "dead" else "host_unverified"
        command = row.get("command_at")
        if (row.get("operation") not in WORK_OPERATIONS or not finite_time(command)
                or not max(now - COMMAND_WINDOW, identity[1]) <= command <= now):
            return "no_recent_command"
        return "productive" if isinstance(row.get("ready"), list) else "queue_unknown"
    if host_state not in ("idle", "dead"):
        return "host_unverified"
    if not isinstance(row.get("ready"), list):
        return "queue_unknown"
    if row["ready"]:
        return "eligible_work_without_host"
    return "idle"


def valid_roster(roster):
    return (isinstance(roster, list) and bool(roster)
            and all(isinstance(slot, str) and re.fullmatch(r"slot-[1-9][0-9]*", slot) for slot in roster)
            and len(set(roster)) == len(roster))


def valid_queue_counts(queue):
    return (queue.get("scope") == "/task/"
            and all(type(queue.get(name)) is int and 0 <= queue[name] < 2**64
                    for name in ("total", "completed", "remaining"))
            and queue["total"] == queue["completed"] + queue["remaining"])


def complete_queue(queue, sampled_at, now):
    return (isinstance(queue, dict) and queue.get("state") == "complete"
            and queue.get("source") == "signed_queue_summary"
            and (queue.get("origin"), queue.get("project")) == DEV
            and valid_queue_counts(queue) and queue["remaining"] == 0
            and finite_time(queue.get("observed_at")) and finite_time(sampled_at)
            and queue["observed_at"] <= sampled_at <= now <= queue["observed_at"] + QUEUE_WINDOW)


def assess(snapshot, now=None):
    roster = snapshot.get("configured_slots")
    if not valid_roster(roster):
        roster = []
    rows = [row for row in snapshot["slots"] if row["slot"] in roster]
    row_counts = Counter(row["slot"] for row in rows)
    by_slot = {row["slot"]: row for row in rows}
    counts = Counter(row["binding"]["ticket"] for row in rows
                     if exact_binding(row.get("binding")) and row.get("active_claim", True))
    for row in rows:
        counts.update(set(row.get("other_active", ())) - { (row.get("binding") or {}).get("ticket") })
    duplicate = {ticket for ticket, count in counts.items() if count > 1}
    pids = Counter(identity[0] for row in rows if (identity := live_identity(row)))
    duplicate_pids = {pid for pid, count in pids.items() if count > 1}
    queue = snapshot.get("queue", {"state": "unknown"})
    sampled_at = snapshot["sampled_at"]
    queue_complete = complete_queue(queue, sampled_at, sampled_at if now is None else now)
    issues = [] if roster else [{"slot": "pool", "reason": "no_slot_evidence"}]
    slots = {}
    evidence = []
    for slot in roster:
        row = by_slot.get(slot, {})
        if row_counts[slot] == 1:
            state = classify(row, snapshot["sampled_at"], duplicate, duplicate_pids)
        else:
            state = "duplicate_slot" if row_counts[slot] else "missing_slot"
        slots[slot] = state
        if state == "productive":
            signed = row["signed"]
            pid, birth = live_identity(row)
            evidence.append(dict(slot=slot, ticket=signed["id"], claimant=signed["claimant"],
                                 generation=signed["generation"], lease_valid=True,
                                 lease_expires_at=signed["expires_at"], host=dict(pid=pid, birth=birth),
                                 operation=row["operation"], command_at=row["command_at"]))
        elif state != "idle" or not queue_complete:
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
    role_queues = snapshot.get("role_queues", [])
    pending_roles = dict.fromkeys(page["role"] for page in role_queues if page["visible_count"] or page["has_more"])
    issues.extend({"slot": role, "reason": "role_queue_pending"} for role in pending_roles)
    productive = len(evidence)
    state = "unresolved"
    if not issues:
        if productive == len(roster) and not queue_complete:
            state = "productive"
        elif not productive and queue_complete:
            state = "queue_complete"
        else:
            issues.append({"slot": "pool", "reason": "queue_observations_conflict"})
    eligible = {ticket for row in rows for ticket in (row.get("ready") or [])}
    return dict(state=state, productivity=productive, issues=issues, slot_states=slots,
                configured_slots=roster, shortfall=len(roster) - productive, eligible_count=len(eligible),
                evidence=evidence, queue=queue, role_queues=role_queues, verification_version=VERIFICATION_VERSION)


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
    reason = issue["reason"] if not binding or issue["reason"] in {"handoff_role_pending", "claim_review_pending"} else ""
    return (issue["slot"], binding, reason)


def reconcile(prior, snapshot, result):
    pending = {issue_key(item): item for item in prior}
    verified_roles = {page["role"] for page in result["role_queues"]}
    failed_roles = snapshot.get("role_issues", [])
    pending_roles = {issue["slot"] for issue in result["issues"] if issue["reason"] == "role_queue_pending"}
    receipts = {}
    for receipt in snapshot.get("settled", []):
        binding = exact_binding(receipt)
        if binding and receipt.get("kind") in {
            "completed", "released", "human_blocked", "successor_claimed", "successor_completed",
        }:
            receipts.setdefault(binding, set()).add(receipt["kind"])
    rows = {row["slot"]: row for row in snapshot["slots"] if row["slot"] in result["configured_slots"]}
    productive_rows = [row for row in rows.values() if result["slot_states"][row["slot"]] == "productive"]
    for key, item in pending.copy().items():
        slot, binding, _ = key
        kinds = receipts.get(binding, set())
        if item["reason"] == "handoff_role_pending":
            cleared = bool(kinds & {"completed", "human_blocked", "successor_completed"})
        elif item["reason"] == "claim_review_pending" and binding:
            cleared = bool(kinds - {"successor_claimed"}) or any(
                exact_binding(worker["binding"]) == binding for worker in productive_rows
            )
        elif binding:
            # A signed claim for the same ticket can replace an expired one.
            # The productive row already proves the new signed generation and
            # excludes duplicate bindings. Unrelated progress cannot settle it.
            cleared = (
                bool(kinds - {"successor_claimed"})
                or "successor_claimed" in kinds and item["reason"] in CLAIM_ISSUES
                or any(
                    worker["command_at"] >= item["since"]
                    and exact_binding(worker["binding"])[:3] == binding[:3]
                    and (exact_binding(worker["binding"]) == binding
                         or worker["binding"]["generation"] != binding[4] and worker["host"]["birth"] >= item["since"])
                    for worker in productive_rows
                )
            )
        elif item.get("eligible"):
            cleared = (any(worker["command_at"] >= item["since"] and worker["binding"]["ticket"] in item["eligible"]
                           for worker in productive_rows)
                       or any(ticket[2] in item["eligible"] and kinds - {"successor_claimed"}
                              for ticket, kinds in receipts.items()))
        elif item["reason"] == "role_queue_pending":
            cleared = slot in failed_roles or slot in verified_roles and slot not in pending_roles
        elif item["reason"] == "role_unverified":
            cleared = slot not in failed_roles and "pool_process_scan" not in failed_roles
        else:
            current = result["slot_states"].get(slot)
            cleared = (result["slot_states"].get(slot) == "productive"
                       or result["state"] == "queue_complete" and result["slot_states"].get(slot) == "idle"
                       or item["reason"] in {"idle", "human_blocked"} and current != item["reason"]
                       or item["reason"] == "no_slot_evidence" and bool(rows)
                       or item["reason"] == "queue_observations_conflict" and result["state"] in HEALTHY)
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
    if result.get("verification_version") != VERIFICATION_VERSION or not finite_time(at) or at > now:
        return True
    if result.get("state") == "queue_complete" and not complete_queue(result.get("queue"), at, at):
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
        now = clock()
        initial = reconcile(prior.get("issues", []), before, assess(before, now))
        if initial["state"] == "queue_complete":
            initial["sampled_at"] = before["sampled_at"]
            write_json(durable, initial)
            return initial
        new_shortfall = prior.get("state") in HEALTHY and initial["state"] == "unresolved"
        if not (new_shortfall or kick_due(prior, now)):
            prior = {**prior, **initial, "sampled_at": before["sampled_at"]}
            write_json(durable, prior)
            return prior
        run = uuid.uuid4().hex
        attempt = prior.get("attempt", 0) + 1 if initial["issues"] else 1
        retry = now + BACKOFF[min(attempt - 1, len(BACKOFF) - 1)]
        dispatch_allowed = not complete_queue(initial["queue"], before["sampled_at"], now)
        result = dict(initial, state="unresolved", attempt=attempt, retry_after=retry,
                      sampled_at=before["sampled_at"], recovery_run_id=run,
                      recovery_started_ms=int(now * 1000), operation="observing")
        write_json(durable, result)
        if publisher and dispatch_allowed:
            publisher()
        # Hold the lock through the operator even if the supervisor is interrupted.
        result["operation"] = "running"
        write_json(durable, result)
        try:
            result["operator_exit"] = operator(dict(result, lock_fd=lock.fileno(), dispatch_allowed=dispatch_allowed))
        except (subprocess.SubprocessError, OSError) as error:
            result["operator_error"] = type(error).__name__
        pending = initial["issues"]
        while True:
            try:
                after = observe()
                final = reconcile(pending, after, assess(after, clock()))
            except OBSERVATION_ERRORS as error:
                result.update(state="unresolved", observation_error=type(error).__name__, role_queues=[])
            else:
                write_json(state / "observed-post.json", after)
                pending = final["issues"]
                result.pop("observation_error", None)
                result.update(final, sampled_at=after["sampled_at"])
            if result["state"] == "unresolved":
                retry = max(retry, result["sampled_at"] + BACKOFF[min(attempt - 1, len(BACKOFF) - 1)])
            result.update(operation="observed", retry_after=retry)
            write_json(durable, result)
            if result["state"] in HEALTHY or not wait():
                break
        if finish:
            finish(result)
        return result


def utc(now):
    return datetime.fromtimestamp(now, timezone.utc).isoformat()
