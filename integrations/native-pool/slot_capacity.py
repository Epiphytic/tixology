"""Read slot capacity without modifying the pool or its signing scope."""

import json
import re
import subprocess
import time


QUEUE_ALERT = "open_for_3min_check_eligibility"
SAMPLE_MAX_AGE = 60
RELEASED_STATES = {"open", "completed", "awaiting_review", "reviewing", "held", "accepted"}


def observe_slot(local, read_status, settled, clock=time.time):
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
        after = local()
        now = clock()
        if before == after and 0 <= now - started <= SAMPLE_MAX_AGE:
            if occupied and expiry > now:
                return {"state": "occupied", "expires_at": expiry}
            if idle:
                return {"state": "idle", "sampled_at": started}
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, AssertionError,
            subprocess.SubprocessError):
        pass
    return {"state": "unknown"}


def latest_binding(slot):
    return max(slot.glob("loop/claim-*/binding.json"),
               key=lambda path: (path.stat().st_mtime_ns, path), default=None)


def observe_slots(pool, guardian):
    def sample(number):
        slot = pool / f"slot-{number}"

        def local():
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

        return observe_slot(local, guardian.signed_status, settled)

    return {f"slot-{number}": sample(number) for number in (1, 2, 3)}


def can_wake(slots, now):
    return any(row["state"] == "idle" and 0 <= now - row["sampled_at"] <= SAMPLE_MAX_AGE
               for row in slots)


def queue_alerts(states, slots, now):
    if not can_wake(slots, now):
        return []
    return [(ticket, QUEUE_ALERT) for ticket, row in states.items()
            if row["status"] == "open" and row["age_s"] >= 180]
