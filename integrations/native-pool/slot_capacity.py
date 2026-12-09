"""Read slot capacity without modifying the pool or its signing scope."""

import json
import os
from pathlib import Path
import re
import subprocess
import time


QUEUE_ALERT = "open_for_3min_check_eligibility"
SAMPLE_MAX_AGE = 60
RESERVATION = "coordinator-reservation.json"
OBSERVATION_ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError,
                      AssertionError, ImportError, subprocess.SubprocessError)
RELEASED_STATES = {"open", "completed", "awaiting_review", "reviewing", "held", "accepted"}


def process_start(pid, *, inventory_stamp=False):
    """Return the process UID and start time, empty if missing, or None if unknown."""
    if type(pid) is not int or pid <= 0:
        return None
    ps = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
    arguments = ["-p", str(pid), "-o", "stat=,uid=,lstart="] if inventory_stamp else [
        "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(pid),
    ]
    try:
        result = subprocess.run(
            [ps, *arguments],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, env=env,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return None
    fields = result.stdout.split()
    if result.returncode == 1 and not fields and not result.stderr.strip():
        return ""
    if result.returncode or not fields:
        return None
    if fields[0].startswith("Z"):
        return ""
    if len(fields) != 7 or not fields[1].isascii() or not fields[1].isdigit():
        return None
    if inventory_stamp:
        # Match the credential collector's stamp, including internal spacing.
        return result.stdout.strip().split(maxsplit=1)[1]
    return " ".join(fields[1:])


def host_alive(receipt, read_start=process_start):
    """Classify a receipt with a terminal state or a matching host identity."""
    if not isinstance(receipt, dict):
        return None
    state = receipt.get("state")
    if state == "review_required":
        return False
    pid = receipt.get("pid")
    if state != "running" or type(pid) is not int or pid < 2:
        return None
    actual = read_start(pid)
    if actual == "":
        return False
    expected = receipt.get("process_start")
    if actual is None or not isinstance(expected, str) or not expected:
        return None
    return actual == expected


def observe_slot(local, read_status, settled, clock=time.time, *, read_ready=None):
    try:
        before = local()
        identity, binding, wait = before
        if not binding or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", binding["ticket"]):
            return {"state": "unknown"}
        owner = identity["public_key"]
        generation = binding["generation"]
        if (binding["signer"] != owner or not re.fullmatch(r"[a-f0-9]{64}", owner)
                or not re.fullmatch(r"[a-f0-9]{64}", generation)):
            return {"state": "unknown"}

        started = clock()
        status = read_status(identity, binding["ticket"])
        if status["id"] != binding["ticket"]:
            return {"state": "unknown"}
        state = status["status"]
        expiry = status.get("expires_at")
        occupied = (state == "claimed" and status.get("claimant") == owner
                    and status.get("generation") == generation and type(expiry) is int)
        idle = (state in RELEASED_STATES and wait is not None
                and settled(identity, binding, status))
        ready = []
        if idle and read_ready is not None:
            try:
                ready = sorted(read_ready(identity, started + SAMPLE_MAX_AGE))
            except (OSError, ValueError, TypeError, KeyError, RuntimeError,
                    subprocess.SubprocessError):
                pass
        after = local()
        now = clock()
        if before == after and 0 <= now - started <= SAMPLE_MAX_AGE:
            if occupied and expiry > now:
                return {"state": "occupied", "expires_at": expiry}
            if idle:
                return {"state": "idle", "sampled_at": started, "ready": ready}
    except OBSERVATION_ERRORS:
        pass
    return {"state": "unknown"}


def latest_binding(slot):
    return latest_loop_binding(slot / "loop")


def latest_loop_binding(loop):
    return max(loop.glob("claim-*/binding.json"),
               key=lambda path: (path.stat().st_mtime_ns, path), default=None)


def observe_reserved_slot(slot, guardian, number, clock):
    from native_pool import observe_coordinator_reservation

    evidence = observe_coordinator_reservation(
        slot, lambda: guardian.selected(slot, number), guardian, guardian.signed_status, clock,
    )
    if not evidence:
        return {"state": "unknown"}
    row = {"state": "occupied", "expires_at": evidence["signed"]["expires_at"],
           "reserved_supervisor_pid": evidence["launcher"]["pid"]}
    output = evidence["checkout"].parent
    stamps = []
    for name in ("actual-host.log", "actual-host.err"):
        try:
            stamps.append((output / name).lstat().st_mtime)
        except OSError:
            pass
    if stamps:
        row["reserved_output_age"] = max(0, int(clock() - max(stamps)))
    return row


def read_eligible(command, candidates, deadline, clock):
    matching = set()
    cursors = set()
    args = ()
    while candidates - matching and clock() < deadline:
        page = command("ready", *args)
        if not isinstance(page, list):
            raise ValueError("invalid ready page")
        if not page:
            break
        for row in page:
            if row["status"] != "ready" or not isinstance(row["id"], str):
                raise ValueError("invalid ready row")
            if row["id"] in candidates:
                matching.add(row["id"])
        if matching == candidates:
            break
        cursor = page[-1]["path"]
        if not isinstance(cursor, str) or not cursor.startswith("/task/") or cursor in cursors:
            raise ValueError("invalid ready cursor")
        cursors.add(cursor)
        args = ("--after", cursor)
    return matching


def reservation_present(slot):
    """Treat unreadable reservation evidence as a fence."""
    try:
        (slot / RESERVATION).lstat()
    except FileNotFoundError:
        return False
    except OSError:
        pass
    return True


def observe_slots(pool, guardian, candidates, clock=time.time, *, reservations_only=False, numbers=None):
    reserved_unknown = {"state": "unknown", "coordinator_reserved": True}

    def sample(number):
        slot = pool / f"slot-{number}"
        marker = slot / RESERVATION
        try:
            marker.lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return reserved_unknown
        else:
            try:
                row = observe_reserved_slot(slot, guardian, number, clock)
                return {**row, "coordinator_reserved": True}
            except OBSERVATION_ERRORS:
                return reserved_unknown
        if reservations_only:
            return None

        def local():
            # A coordinator can reserve the slot during the signed read.
            try:
                marker.lstat()
            except FileNotFoundError:
                pass
            else:
                raise ValueError("slot is reserved")
            identity = guardian.selected(slot, number)
            path = latest_binding(slot)
            binding = None
            if path:
                binding = {**json.loads(path.read_text()), "local_path": path}
            supervisor = int((slot / "supervisor.pid").read_text())
            wait = (guardian.native_idle_path(slot, supervisor)
                    if guardian.active_native(supervisor) else None)
            return identity, binding, (supervisor, wait) if wait else None

        def settled(identity, binding, status):
            if status["status"] == "completed":
                return True
            return guardian.detached_enabled(slot) and guardian.signed_release(
                binding, lambda route: guardian.signed_command(identity, "request", "GET", route)
            )

        def ready(identity, deadline):
            return read_eligible(
                lambda *args: guardian.signed_command(identity, *args),
                candidates, deadline, clock,
            )

        row = observe_slot(local, guardian.signed_status, settled, clock, read_ready=ready)
        return reserved_unknown if reservation_present(slot) else row

    rows = {}
    if numbers is None:
        roster = getattr(guardian, "builder_numbers", None)
        numbers = roster(pool) if roster is not None else (1, 2, 3)
    for number in numbers:
        row = sample(number)
        if row is not None:
            rows[f"slot-{number}"] = row
    return rows


def queue_candidates(states):
    return {ticket for ticket, row in states.items()
            if row["status"] == "open" and row["age_s"] >= 180}


def eligible_tickets(slots, now):
    return {ticket for row in slots
            if row["state"] == "idle" and 0 <= now - row["sampled_at"] <= SAMPLE_MAX_AGE
            for ticket in row.get("ready", ())}


def queue_alerts(states, slots, now):
    eligible = eligible_tickets(slots, now) & queue_candidates(states)
    return [(ticket, QUEUE_ALERT) for ticket in states if ticket in eligible]
