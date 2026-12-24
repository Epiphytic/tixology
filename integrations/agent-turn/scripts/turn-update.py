#!/usr/bin/env python3
"""Deliver a host Stop event to the ticket that was claimed before launch."""

if __name__ == "__main__":
    from live_release import dispatch
    dispatch(__file__)

import argparse
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

import assignment
import stop_supervisor

from activity import FLUSH_SECONDS, flush_bound
from detached_handoff import ENABLED, RECOVERY_ATTEMPT, prepare as prepare_handoff
from intake import CONTEXT, HOST, require_startup
from lease_heartbeat import exit_receipt
from path_policy_hook import check_bound_handoff
from process_identity import process_start
from tix_command import (
    identity_selection, recovery_deadline, recovery_options, tix_binary, workspace_directory,
)
from trace_context import (
    PROJECT, PREFIX, delivery_environment, event_environment, record_deliveries, saved_selectors,
)
from turn_binding import identifier, own_regular_file, read_binding, remove_status_hint, replaceable_hint


DELIVERY_LOCK_EVENTS = ("contended", "recovered", "exhausted")
STATUS_TOTAL_SECONDS = 25
STATUS_MAX_PAGES = 1000
STATUS_HINT_MAX_BYTES = 64 * 1024


class OutboxBindingMismatch(ValueError):
    def __init__(self, stored):
        super().__init__("outbox belongs to a different claim or profile")
        self.stored = stored


def host_turn(event, *, managed=False):
    if event.get("hook_event_name") == "Stop":
        if "opencode_message_id" in event:
            return "OpenCode", "opencode:" + identifier(event, "opencode_message_id")
        if "turn_id" in event:
            return "Codex", "codex:" + identifier(event, "turn_id")
        session = identifier(event, "session_id")
        prompt = identifier(event, "prompt_id")
        return "Claude Code", f"claude:{session}:{prompt}"
    if event.get("hookEventName") == "Stop":
        if managed and not {"executionNum", "continuationActive", "rootConversationId", "terminationReason"} <= event.keys():
            return None
        execution = event.get("executionNum", 0)
        reason = event.get("terminationReason", "NO_TOOL_CALL")
        if (event.get("fullyIdle") is not True or event.get("error")
                or event.get("continuationActive", False) is not False
                or type(execution) is not int or execution != 0
                or reason not in {"NO_TOOL_CALL", "TERMINAL_STEP_TYPE", "model_stop"}):
            return None
        session = identifier(event, "conversationId")
        if event.get("rootConversationId", session) != session:
            return None
        log = Path(identifier(event, "transcriptPath")).expanduser()
        if not log.is_absolute() or not log.is_file():
            raise ValueError("Antigravity transcript is unavailable")
        # executionNum counts attempts in a turn. Anchor to the user input
        # instead, including when the user sends the same text twice.
        latest = None
        with log.open(encoding="utf-8") as stream:
            for line in stream:
                step = json.loads(line)
                if step.get("type") == "USER_INPUT":
                    latest = step
        if latest is None or type(latest.get("step_index")) is not int:
            raise ValueError("Antigravity transcript has no user input step")
        created = identifier(latest, "created_at")
        index = latest["step_index"]
        return "Antigravity", f"antigravity:{session}:{index}:{created}"
    raise ValueError("expected a host Stop event")


def record_agy_stop(database, status):
    with database:
        database.execute("""
            CREATE TABLE IF NOT EXISTS agy_stop_gate (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), status TEXT NOT NULL
            )
        """)
        database.execute("""
            INSERT INTO agy_stop_gate VALUES (1, ?)
            ON CONFLICT(singleton) DO UPDATE SET status=excluded.status WHERE excluded.status='held'
        """, (status,))


def agy_can_deliver(database):
    present = database.execute("SELECT 1 FROM sqlite_master WHERE name='agy_stop_gate'").fetchone()
    return not present or database.execute("SELECT status FROM agy_stop_gate").fetchone() == ("exited",)


def accept_agy_exit(database):
    with database:
        if (not database.execute("SELECT 1 FROM sqlite_master WHERE name='agy_stop_gate'").fetchone()
                or database.execute("UPDATE agy_stop_gate SET status='exited' WHERE status='awaiting_exit'").rowcount != 1):
            raise ValueError("Antigravity held because its terminal Stop or continuation is unconfirmed")


def verify_agy_exit(path):
    receipt = assignment.private_json(exit_receipt(path))
    if (os.environ.get(HOST) != "agy" or receipt.get("supervisor_pid") != os.getppid()
            or receipt.get("binding") != read_binding(path, activity=True)
            or receipt.get("state") != "review_required" or receipt.get("exit_status") != 0
            or process_start(receipt.get("pid")) != ""):
        raise ValueError("Antigravity Stop requires a verified clean supervisor exit")


def bind_outbox(database, binding, selection):
    with database:
        database.execute("BEGIN IMMEDIATE")
        database.execute("CREATE TABLE IF NOT EXISTS binding (value TEXT NOT NULL)")
        database.execute("""
            CREATE TABLE IF NOT EXISTS updates (
                turn_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                state TEXT,
                delivery TEXT NOT NULL DEFAULT 'pending'
            )
        """)
        database.execute("CREATE TABLE IF NOT EXISTS completion_request (comment TEXT NOT NULL)")
        database.execute("CREATE TABLE IF NOT EXISTS handoff (payload TEXT NOT NULL, armed INTEGER NOT NULL)")
        database.execute("""
            CREATE TABLE IF NOT EXISTS update_trace (
                turn_id TEXT PRIMARY KEY,
                selectors TEXT NOT NULL
            )
        """)
        database.execute("""
            CREATE TABLE IF NOT EXISTS update_authority (
                turn_id TEXT PRIMARY KEY,
                proof TEXT NOT NULL,
                attempted INTEGER NOT NULL DEFAULT 0
            )
        """)
        database.execute("""
            CREATE TABLE IF NOT EXISTS delivery_lock_recovery (
                event TEXT PRIMARY KEY,
                count INTEGER NOT NULL
            )
        """)
        identity = json.dumps([selection, binding], sort_keys=True)
        entry = database.execute("SELECT value FROM binding").fetchone()
        if entry is None:
            database.execute("INSERT INTO binding VALUES (?)", (identity,))
        elif entry[0] != identity:
            raise OutboxBindingMismatch(entry[0])


def bind_outbox_generation(database, path, authorized):
    existing = database.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='assignment_generation'"
    ).fetchone()
    if not existing and authorized is None:
        return
    current = read_binding(path, activity=True)
    fingerprint = json.dumps(current, sort_keys=True)
    with database:
        database.execute("BEGIN IMMEDIATE")
        database.execute("CREATE TABLE IF NOT EXISTS assignment_generation (binding TEXT NOT NULL)")
        row = database.execute("SELECT binding FROM assignment_generation").fetchone()
        if (authorized is not None and current != authorized) or (row is not None and row[0] != fingerprint):
            raise ValueError("outbox generation differs from the authorized assignment")
        if row is None:
            database.execute("INSERT INTO assignment_generation VALUES (?)", (fingerprint,))


def load_status_hint(path, pin):
    """Return an untrusted scan position. Any defect selects a fresh scan."""
    try:
        # O_NONBLOCK keeps a FIFO from blocking open(). Only a small private
        # regular file is read.
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if not own_regular_file(info) or info.st_size > STATUS_HINT_MAX_BYTES:
                return 0, {}
            data = os.read(descriptor, STATUS_HINT_MAX_BYTES + 1)
        finally:
            os.close(descriptor)
        if len(data) > STATUS_HINT_MAX_BYTES:
            return 0, {}
        hint = json.loads(data.decode("utf-8"))
        scanned, candidates = hint["scanned"], hint["candidates"]
        if (hint["pin"] != pin or type(scanned) is not int or scanned < 0
                or any(type(after) is not int or after < 0 for after in candidates.values())):
            return 0, {}
        return scanned, candidates
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return 0, {}


def save_status_hint(path, pin, scanned, candidates):
    """Store an optional hint. A failure here never affects reconciliation."""
    if not replaceable_hint(path):
        return
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    except OSError:
        return
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(dict(pin=pin, scanned=scanned, candidates=candidates), stream)
        if replaceable_hint(path):
            os.replace(temporary, path)
            return
    except OSError:
        pass
    # Only the unique file created above is removed.
    try:
        os.unlink(temporary)
    except OSError:
        pass


def reconcile_status(database, path, binding, selection, mismatch):
    """Verify an old named-profile journal without transferring its write authority."""
    old_selection, old_binding = json.loads(mismatch.stored)
    if (selection[0] != "pointer" or old_binding != binding
            or not isinstance(old_selection, list) or len(old_selection) != 2
            or old_selection[0] != "profile" or not isinstance(old_selection[1], str)
            or not old_selection[1].strip()):
        raise mismatch
    bound = read_binding(path, activity=True)
    if (any(bound.get(key) != value for key, value in binding.items())
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", bound["ticket"])
            or not bound.get("origin") or not bound.get("generation")
            or bound.get("signer") != selection[3]
            or any(os.environ.get("TIXOLOGY_" + key.upper(), bound[key]) != bound[key]
                   for key in ("origin", "project"))):
        raise mismatch

    # Each signed call gets its own recovery limit inside one total limit.
    # worker_loop stops this hook after 30 s, so the total stays below that.
    total = time.monotonic() + STATUS_TOTAL_SECONDS
    command = [tix_binary(), "--origin", bound["origin"], "--project", bound["project"]]

    def verify(*args):
        deadline = min(recovery_deadline(), total)
        result = subprocess.run([*command, *args], stdin=subprocess.DEVNULL, text=True,
                                capture_output=True, **recovery_options(deadline))
        if result.returncode:
            raise ValueError("could not verify the retained outbox with the selected signer")
        return result.stdout

    def verify_generation():
        current = json.loads(verify("status", bound["ticket"]))
        fields = ("id", "status", "claimant", "generation")
        if tuple(current.get(field) for field in fields) != (
                bound["ticket"], "claimed", bound["signer"], bound["generation"]):
            raise mismatch

    # Use a single snapshot for the frozen payloads and their delivery markers.
    with database:
        database.execute("BEGIN")
        rows = database.execute("SELECT turn_id, state, delivery, payload FROM updates ORDER BY rowid").fetchall()
        if (not rows or database.execute("SELECT 1 FROM completion_request").fetchone()
                or database.execute("SELECT 1 FROM handoff WHERE armed != 0").fetchone()):
            raise ValueError("retained outbox has no informational evidence or has a release intent")
        expected = {}
        for turn_id, state, delivery, encoded in rows:
            payload = json.loads(encoded)
            comment = identifier(payload, "comment")
            if (state is not None or delivery != "accepted"
                    or payload != {**binding, "turn_id": turn_id, "comment": comment}):
                raise ValueError("retained outbox has an ineligible turn update")
            expected[turn_id] = comment

        verify("session", "check")
        if verify("pubkey").strip() != bound["signer"]:
            raise mismatch
        verify_generation()
        intake = json.loads(verify("request", "GET", f"/tasks/{bound['ticket']}/intake"))
        if (intake.get("project"), intake.get("ticket"), intake.get("claim_id")) != (
                bound["project"], bound["ticket"], bound["claim"]):
            raise mismatch

        # The hint only selects which signed pages to read. Every match below
        # comes from a page read in this call, and a hint that fails to lead
        # to its receipt restarts the scan from the first page.
        hint = path.with_suffix(path.suffix + ".status-hint")
        pin = hashlib.sha256(json.dumps([bound, [row[0] for row in rows], [row[3] for row in rows]],
                                        sort_keys=True).encode()).hexdigest()
        scanned, candidates = load_status_hint(hint, pin)
        found = {}

        def read_page(after):
            page = json.loads(verify("comments", bound["ticket"], "--after", str(after)))
            for receipt in page["updates"]:
                turn_id = receipt.get("turn_id")
                if (turn_id in expected and receipt.get("kind") == "turn_update"
                        and receipt.get("task_id") == bound["ticket"]
                        and receipt.get("owner") == bound["signer"]
                        and receipt.get("claim_id") == bound["claim"]
                        and receipt["state"] is None and "review_ready" not in receipt
                        and receipt.get("comment") == expected[turn_id]):
                    del expected[turn_id]
                    found[turn_id] = after
            return page

        for turn_id, after in candidates.items():
            if turn_id in expected:
                read_page(after)
        if any(turn_id in expected for turn_id in candidates):
            scanned = 0
        after, fresh = scanned, scanned == 0
        for _ in range(STATUS_MAX_PAGES):
            if not expected:
                break
            page = read_page(after)
            if not expected:
                break
            cursor = page["next_cursor"]
            if cursor is None and not fresh:
                after, fresh = 0, True
                continue
            if type(cursor) is not int or cursor <= after or cursor != page["cursor"]:
                raise ValueError("signed receipts do not match every retained turn update")
            after = cursor
            save_status_hint(hint, pin, after, found)
        if expected:
            raise ValueError("signed receipts do not match every retained turn update")
        # Intake identifies the live claim ID. Status checks on both sides
        # rule out combining an intake from one lease with another generation.
        verify_generation()
    remove_status_hint(hint)
    return [dict(turn_id=turn_id, state=state, delivery=delivery) for turn_id, state, delivery, _ in rows]


def request_completion(database, comment):
    with database:
        database.execute("BEGIN IMMEDIATE")
        if database.execute("SELECT 1 FROM handoff").fetchone():
            raise ValueError("completion and detached handoff cannot share a claim")
        if database.execute("SELECT 1 FROM updates WHERE state IS NOT NULL").fetchone():
            raise ValueError("a state transition was already recorded for this binding")
        previous = database.execute("SELECT comment FROM completion_request").fetchone()
        if previous is None:
            database.execute("INSERT INTO completion_request VALUES (?)", (comment,))
        elif previous[0] != comment:
            raise ValueError("a different completion is already prepared for this binding")


def enqueue(database, binding, host, turn_id, trace_env, proof=None, *, supervisor_path=None):
    comment = os.environ.get("TIXOLOGY_TURN_COMMENT") or f"{host} turn finished."
    state = None
    with database:
        database.execute("BEGIN IMMEDIATE")
        if database.execute("SELECT 1 FROM updates WHERE turn_id = ?", (turn_id,)).fetchone():
            return
        prepared = database.execute("SELECT comment FROM completion_request").fetchone()
        if prepared is not None:
            comment, state = prepared[0], "completed"
            database.execute("DELETE FROM completion_request")
        elif not database.execute("SELECT 1 FROM updates WHERE state IS NOT NULL").fetchone():
            state = os.environ.get("TIXOLOGY_TURN_STATE") or None
        if supervisor_path is not None and proof is not None and state is None:
            checkpoint = stop_supervisor.freeze(database, supervisor_path, turn_id, proof, workspace_directory())
            if checkpoint:
                comment += f" [checkpoint {checkpoint}]"
        payload = {**binding, "turn_id": turn_id, "comment": comment}
        if state:
            payload["state"] = state
            revision = os.environ.get("TIXOLOGY_TURN_REVISION")
            if revision is not None:
                revision = int(revision)
                if revision < 1:
                    raise ValueError("TIXOLOGY_TURN_REVISION must be positive")
                payload["revision"] = revision
        database.execute(
            "INSERT INTO updates (turn_id, payload, state) VALUES (?, ?, ?)",
            (turn_id, json.dumps(payload), state),
        )
        if proof is not None:
            database.execute("INSERT INTO update_authority (turn_id, proof) VALUES (?, ?)",
                             (turn_id, json.dumps(proof, sort_keys=True)))
        if state is None and (attempt := os.environ.get(RECOVERY_ATTEMPT)):
            database.execute(
                "UPDATE review_replacement SET stop_turn=? WHERE attempt=? AND payload IS NOT NULL",
                (turn_id, attempt),
            )
        if trace_env is not None:
            database.execute("INSERT INTO update_trace VALUES (?, ?)",
                             (turn_id, json.dumps(saved_selectors(trace_env))))


def record_lock_event(database, event):
    # These counters are lower bounds. Drop an event if the database cannot
    # accept it immediately so telemetry cannot delay or reject delivery.
    try:
        timeout = database.execute("PRAGMA busy_timeout").fetchone()[0]
        database.execute("PRAGMA busy_timeout = 0")
        try:
            with database:
                database.execute("""
                    INSERT INTO delivery_lock_recovery (event, count) VALUES (?, 1)
                    ON CONFLICT(event) DO UPDATE SET count = count + 1
                """, (event,))
        finally:
            database.execute(f"PRAGMA busy_timeout = {timeout}")
    except sqlite3.Error:
        pass


def acquire_delivery_lock(database, lock, deadline):
    contended = False
    delay = 0.025
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not contended:
                record_lock_event(database, "contended")
                contended = True
        else:
            if contended:
                record_lock_event(database, "recovered")
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(delay, remaining))
        if time.monotonic() >= deadline:
            break
        delay = min(delay * 2, 0.2)
    record_lock_event(database, "exhausted")
    return False


def deliver(database, path, retry, deadline):
    lock_path = path.with_suffix(path.suffix + ".lock")
    binary = tix_binary()
    with lock_path.open("a") as lock:
        if not acquire_delivery_lock(database, lock, deadline):
            print("Another hook is delivering. This update is pending.", file=sys.stderr)
            return 1
        observations = []
        status = send_pending(database, path, binary, retry, observations, deadline)
    record_deliveries(observations, deadline=deadline)
    return status


def send_pending(database, path, binary, retry, observations, deadline):
    rejected = False
    while True:
        row = database.execute("""
            SELECT updates.turn_id, payload, state, selectors, proof, attempted FROM updates
            LEFT JOIN update_trace ON updates.turn_id = update_trace.turn_id
            LEFT JOIN update_authority ON updates.turn_id = update_authority.turn_id
            WHERE delivery = 'pending' ORDER BY updates.rowid LIMIT 1
        """).fetchone()
        if row is None:
            return int(rejected)
        turn_id, payload, state, selectors, encoded_proof, attempted = row
        delivery_env = delivery_environment(json.loads(selectors) if selectors else {})
        if encoded_proof is not None:
            proof = json.loads(encoded_proof)
            try:
                assignment.verify_current(proof, path, delivery_env, min(deadline, recovery_deadline(3000)))
            except assignment.StaleAssignment as error:
                try:
                    landed = attempted and stop_supervisor.signed_receipt(proof, json.loads(payload), delivery_env, deadline)
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    print("tix turn receipt remains pending. Run the hook with retry.", file=sys.stderr)
                    return 1
                with database:
                    database.execute("UPDATE updates SET delivery = ? WHERE turn_id = ?",
                                     ("accepted" if landed else "rejected", turn_id))
                if not landed:
                    rejected = True
                    print(f"tix rejected a turn update: {error}.", file=sys.stderr)
                elif selectors and state == "completed":
                    observations.append(("completion", delivery_env))
                continue
            except (OSError, ValueError, subprocess.SubprocessError):
                print("Signed assignment check unavailable. Tix turn update remains pending.", file=sys.stderr)
                return 1
        if retry and selectors:
            observations.append(("retry", delivery_env))
        if state == "completed":
            flush_bound(binary, delivery_env, deadline=min(deadline, time.monotonic() + FLUSH_SECONDS))
        # The delivery lock serializes CLI calls while SQLite stays free for
        # concurrent enqueue and status. The service deduplicates a retry if
        # this process crashes after remote commit and before marking accepted.
        if encoded_proof is not None and not attempted:
            with database:
                database.execute("UPDATE update_authority SET attempted = 1 WHERE turn_id = ?", (turn_id,))
        try:
            result = subprocess.run(
                [binary, "turn-update", "--stdin"], cwd=workspace_directory(), input=payload, text=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                **recovery_options(deadline, env=delivery_env),
            )
        except (subprocess.TimeoutExpired, OSError):
            result = None
        if result is not None and result.returncode == 0:
            delivery = "accepted"
        elif result is not None and result.returncode in (1, 2):
            delivery = "rejected"
            rejected = True
            print("tix rejected a turn update. Run the hook with status.", file=sys.stderr)
        else:
            print("tix turn update remains pending. Run the hook with retry.", file=sys.stderr)
            return 1
        with database:
            database.execute("UPDATE updates SET delivery = ? WHERE turn_id = ?", (delivery, turn_id))
        if delivery == "accepted" and state == "completed":
            if selectors:
                observations.append(("completion", delivery_env))
            collect_credentials(binary, delivery_env, deadline)


def collect_credentials(binary, env, deadline):
    try:
        result = subprocess.run(
            [binary, "credentials", "gc"], check=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **recovery_options(min(deadline, time.monotonic() + 4), env=env),
        )
        if result.returncode == 0:
            return
    except (OSError, subprocess.TimeoutExpired):
        pass
    print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)


def notify_comments(database, binding, event, deadline):
    """Advance one bounded page per check. Only trusted routing metadata enters host context."""
    with database:
        database.execute("BEGIN IMMEDIATE")
        database.execute("CREATE TABLE IF NOT EXISTS comment_feed (cursor INTEGER, checked REAL)")
        row = database.execute("SELECT cursor, checked FROM comment_feed").fetchone()
        after, checked = row or (0, 0)
        now = time.time()
        if 0 <= now - checked < 3:
            return {}
        try:
            result = subprocess.run(
                [tix_binary(), "comments", binding["ticket"], "--after", str(after),
                 "--project", binding["project"]],
                cwd=workspace_directory(), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, **recovery_options(deadline),
            )
        except subprocess.TimeoutExpired:
            return {}
        if result.returncode == 3:
            return {}
        if result.returncode:
            raise ValueError("could not check ticket comments")
        page = json.loads(result.stdout)
        cursor = page["cursor"]
        if type(cursor) is not int or cursor < after:
            raise ValueError("invalid comment cursor")
        database.execute("DELETE FROM comment_feed")
        database.execute("INSERT INTO comment_feed VALUES (?, ?)", (cursor, now))
        count = sum(item.get("kind") == "comment" for item in page["updates"])
        if not count:
            return {}
        notice = (f"{count} new informational comment(s) on this ticket. "
                  f"Read them with tix comments {binding['ticket']} --after {after}.")
        if event.get("hookEventName") == "PreInvocation":
            return {"injectSteps": [{"systemMessage": {"systemMessage": notice}}]}
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": notice}}


def signed_review_call(binding, deadline, *args, payload=None):
    result = subprocess.run(
        [tix_binary(), *args, "--project", binding["project"]], cwd=workspace_directory(),
        input=payload, text=True, capture_output=True, **recovery_options(deadline),
    )
    if result.returncode:
        raise ValueError(f"tix {args[0]} failed (exit {result.returncode})")
    return result.stdout


def read_review_status(binding, turn_id):
    if not re.fullmatch(r"review-ready:[0-9a-f]{64}", turn_id or ""):
        raise ValueError("review-status requires a readiness turn ID")
    deadline = recovery_deadline()
    owner = signed_review_call(binding, deadline, "pubkey").strip()
    route = f"/tasks/{binding['ticket']}/review-readiness/{turn_id}"
    status = json.loads(signed_review_call(binding, deadline, "request", "GET", route))
    if (not owner or status.get("owner") != owner or binding.get("signer", owner) != owner
            or status.get("task_id") != binding["ticket"] or status.get("claim_id") != binding["claim"]
            or not binding.get("generation") or status.get("generation") != binding["generation"]
            or status.get("turn_id") != turn_id or status.get("current") is not True):
        raise ValueError("signed review status does not match the current bound claim")
    print(json.dumps(status))
    return 0


def publish_review_readiness(binding, artifact, evidence):
    """Publish signed readiness for one exact artifact and claim."""
    if not re.fullmatch(r"[0-9a-f]{40}", artifact or "") or not (evidence or "").strip():
        raise ValueError("review-ready requires a full Git SHA and verification evidence")
    generation = binding.get("generation", "")
    if not re.fullmatch(r"[0-9a-f]{64}", generation):
        raise ValueError("review-ready requires a generation-bound claim")
    context = json.loads(Path(os.environ[CONTEXT]).read_text(encoding="utf-8"))
    revision = context["revision"]
    if (context["task"]["id"] != binding["ticket"]
            or context.get("generation", generation) != generation
            or context.get("claim_id", binding["claim"]) != binding["claim"]
            or type(revision) is not int or revision < 1):
        raise ValueError("claim context does not match the turn binding")

    comment = (f"READY FOR REVIEW\nReady for independent implementation review\n{artifact}\n"
               f"Claim generation: {generation}\nTicket revision: {revision}\n{evidence}")
    if len(comment.encode("utf-8")) > 16_384:
        raise ValueError("review readiness exceeds the comment limit")
    deadline = recovery_deadline()
    def signed_call(*args, payload=None):
        return signed_review_call(binding, deadline, *args, payload=payload)

    owner = signed_call("pubkey").strip()
    status = json.loads(signed_call("status", binding["ticket"]))
    if (not owner or status.get("id") != binding["ticket"] or status.get("status") != "claimed"
            or status.get("claimant") != owner or binding.get("signer", owner) != owner
            or status.get("generation") != generation):
        raise ValueError("the bound claim is no longer current for this signer")
    intake = json.loads(signed_call("request", "GET", f"/tasks/{binding['ticket']}/intake"))
    if (intake.get("project") != binding["project"] or intake.get("ticket") != binding["ticket"]
            or intake.get("claim_id") != binding["claim"] or intake.get("revision") != revision):
        raise ValueError("signed intake does not match the bound claim revision")
    digest = hashlib.sha256(comment.encode("utf-8")).hexdigest()
    turn_id = f"review-ready:{digest}"
    payload = {**binding, "turn_id": turn_id, "state": "in_progress",
               "comment": comment, "revision": revision,
               "review_ready": {"artifact_head": artifact, "generation": generation}}
    receipt = json.loads(signed_call("turn-update", "--stdin", payload=json.dumps(payload)))
    expected = {"task_id": binding["ticket"], "claim_id": binding["claim"],
                "turn_id": turn_id, "state": "in_progress"}
    if receipt != expected:
        raise ValueError("review readiness receipt does not match the bound claim")
    print(json.dumps(expected))
    return 0


def run(mode, comment, evidence=None, registered=False):
    event = None
    authorized = None
    proof = None
    activation = None
    deadline = None
    if mode in ("stop", "retry", "comments", "confirm-agy-exit"):
        deadline = recovery_deadline(4000) if mode == "comments" else recovery_deadline()
    if registered:
        if not os.environ.get(assignment.ACTIVATION):
            print("{}")
            return 0
        event = json.load(sys.stdin)
        activation = assignment.load(os.environ, workspace=assignment.event_workspace(event, os.environ))
        if activation is None:
            print("{}")
            return 0
        if mode == "stop":
            if ("opencode_message_id" in event) != (activation["host"] == "opencode"):
                raise ValueError("Stop event host differs from the authorized assignment")
            assignment.validate_local(activation, event, os.environ)
            assignment.correlate(activation, os.environ)
            authorized = activation["binding"]
            proof = assignment.delivery_proof(activation)
        else:
            try:
                authorized = assignment.authorize(activation, event, os.environ, deadline=deadline)
            except subprocess.TimeoutExpired:
                print("{}")
                return 0
            except subprocess.CalledProcessError as error:
                if error.returncode != 3:
                    raise
                print("{}")
                return 0
    selected = os.environ.get("TIXOLOGY_TURN_BINDING")
    if mode == "prepare-checkpoint":
        activation = assignment.load(os.environ)
        if activation is None:
            raise ValueError("checkpoint requires an assigned supervised host")
        path = Path(activation["binding_path"])
        # Verify the pinned binding and context before accepting notes; resume
        # still requires the independently acknowledged Stop of this attempt.
        proof = assignment.delivery_proof(activation)
        assignment.verify_current(proof, path, os.environ, recovery_deadline())
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            raise ValueError("checkpoint notes exceed 8 KiB")
        stop_supervisor.prepare_notes(path, proof, json.loads(raw))
        print(json.dumps({"prepared": True}))
        return 0
    if mode in ("stop", "comments") and not selected:
        print("{}")
        return 0
    if not selected:
        raise ValueError("set TIXOLOGY_TURN_BINDING")
    path = Path(selected)
    if not path.is_absolute():
        raise ValueError("TIXOLOGY_TURN_BINDING must be an absolute path")
    agy_deferred = (mode == "stop" and activation is not None and activation["host"] == "agy"
                    and path.with_name(stop_supervisor.POLICY).exists())
    if mode == "confirm-agy-exit":
        verify_agy_exit(path)
    if mode == "stop":
        require_startup(os.environ)
        if event is None:
            event = json.load(sys.stdin)
        turn = host_turn(event, managed=activation is not None)
        if turn is None:
            if agy_deferred and (event.get("fullyIdle") is True or event.get("continuationActive") is True):
                os.umask(0o077)
                with closing(sqlite3.connect(path.with_suffix(".json.sqlite3"), timeout=8)) as database:
                    record_agy_stop(database, "held")
            print("{}")
            return 0
    if authorized is not None and read_binding(path, activity=True) != authorized:
        raise ValueError("assignment binding changed before the host action")
    binding = ({key: authorized[key] for key in ("project", "ticket", "claim")} if authorized is not None
               else read_binding(path, activity=mode in ("review-ready", "review-status")))
    marked = mode == "comments" and os.environ.get("TIX_CODE_INDEX_DIRTY") == "1"
    if marked:
        from code_index_dirty import record

        if event is None:
            event = json.load(sys.stdin)
        record(event)
    # Managed Stop uses the launcher's local signer selection so an outage
    # cannot prevent enqueue. Signed authority is checked under the delivery lock.
    try:
        selection = (activation["selection"] if activation is not None
                     else identity_selection(project=binding["project"],
                                             deadline=deadline if mode == "comments" else None))
    except subprocess.TimeoutExpired:
        if mode != "comments":
            raise
        print("{}")
        return 0
    if mode == "review-ready":
        if os.environ.get(ENABLED) != "1":
            return publish_review_readiness(binding, comment, evidence)
        mode = "prepare-review-handoff"
        binding = read_binding(path)
    if mode == "review-status":
        return read_review_status(binding, comment)
    os.umask(0o077)
    with closing(sqlite3.connect(path.with_suffix(path.suffix + ".sqlite3"), timeout=8)) as database:
        try:
            bind_outbox(database, binding, selection)
        except OutboxBindingMismatch as mismatch:
            if mode != "status":
                raise
            print(json.dumps(reconcile_status(database, path, binding, selection, mismatch)))
            return 0
        if mode in ("stop", "comments", "retry"):
            bind_outbox_generation(database, path, authorized)
        if mode == "comments":
            if event is None:
                event = json.load(sys.stdin)
            print(json.dumps(notify_comments(database, binding, event, deadline)))
            return 0
        if mode in ("prepare-review-handoff", "prepare-hold-handoff"):
            if os.environ.get(ENABLED) != "1":
                raise ValueError("detached handoff requires a supervised worker")
            context = json.loads(Path(os.environ[CONTEXT]).read_text(encoding="utf-8"))
            if mode == "prepare-review-handoff":
                check_bound_handoff(path, os.environ, head=comment)
            operation = prepare_handoff(path, read_binding(path, activity=True), context, mode,
                                        comment, evidence, workspace_directory())
            print(json.dumps({"prepared": True, "operation_id": operation}))
            return 0
        if mode == "prepare-completion":
            if not comment or not comment.strip():
                raise ValueError("prepare-completion requires a non-empty comment")
            check_bound_handoff(path, os.environ)
            request_completion(database, comment)
            return 0
        if mode == "recovery-status":
            counts = dict(database.execute("SELECT event, count FROM delivery_lock_recovery"))
            print(json.dumps({"delivery_lock": {event: counts.get(event, 0) for event in DELIVERY_LOCK_EVENTS}}))
            return 0
        if mode == "status":
            database.row_factory = sqlite3.Row
            rows = database.execute("SELECT turn_id, state, delivery FROM updates ORDER BY rowid")
            print(json.dumps([dict(row) for row in rows]))
            return 0
        if mode == "stop":
            if database.execute("SELECT 1 FROM completion_request").fetchone():
                check_bound_handoff(path, os.environ)
            trace_env = event_environment(event)
            if (trace_env and (trace_env[PROJECT] != binding["project"]
                               or trace_env.get(PREFIX + "TICKET_ID") != binding["ticket"])):
                trace_env = None
            if agy_deferred:
                record_agy_stop(database, "awaiting_exit")
            enqueue(database, binding, *turn, trace_env, proof, supervisor_path=path)
            if agy_deferred:
                print("{}")
                return 0
        if mode == "confirm-agy-exit":
            accept_agy_exit(database)
        if not agy_can_deliver(database):
            raise ValueError("Antigravity Stop is awaiting a verified clean exit")
        status = deliver(database, path, mode == "retry", deadline)
    if mode == "stop" and status == 0:
        print("{}")
    return status


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stop", "retry", "status", "recovery-status", "comments", "confirm-agy-exit",
                                         "prepare-completion", "prepare-checkpoint", "review-ready", "review-status",
                                         "prepare-review-handoff", "prepare-hold-handoff"))
    parser.add_argument(assignment.FLAG, action="store_true")
    parser.add_argument("comment", nargs="?")
    parser.add_argument("evidence", nargs="?")
    options = parser.parse_args()
    if options.evidence is not None and options.mode not in ("review-ready", "prepare-review-handoff", "prepare-hold-handoff"):
        parser.error("unexpected evidence argument")
    if options.assigned_hook and options.mode not in ("stop", "comments"):
        parser.error("assigned hook must be stop or comments")
    try:
        sys.exit(run(options.mode, options.comment, options.evidence, options.assigned_hook))
    except (OSError, ValueError, AttributeError, KeyError, subprocess.SubprocessError, sqlite3.Error) as error:
        print(f"tix turn hook: {error}", file=sys.stderr)
        sys.exit(1)
