"""Read bounded, independently classified signed ticket observations."""

from bisect import bisect_left
import re
import subprocess
import time

PROBE_TIMEOUT = 5
SWEEP_BUDGET = 90
SNAPSHOT_MAX_AGE = 180
READ_OUTAGE_SECONDS = 180
READ_OUTAGE_REASONS = {operation: f"signed_{operation}_read_outage"
                       for operation in ("status", "comments")}
READS_DEGRADED = "signed_ticket_reads_degraded"
SWEEP_DEFERRED = "sweep_budget"
TASK_STATES = {"open", "claimed", "completed", "awaiting_review", "reviewing", "held", "accepted"}
DETACHED_RESERVATION = "detached-reassignment-reservation.json"
DETACHED_UNRESOLVED = "detached_reassignment_reservation_unresolved"


def detached_reservation(slot):
    """Return fence evidence without following or reading the marker."""
    try:
        (slot / DETACHED_RESERVATION).lstat()
    except FileNotFoundError:
        return None
    except OSError:
        pass
    return {"state": "unknown", "detached_reservation": DETACHED_RESERVATION}


def observe_roster_slots(pool, guardian, candidates, *, numbers, reservations_only=False):
    from slot_capacity import observe_slots

    fenced = {number: row for number in numbers
              if (row := detached_reservation(pool / f"slot-{number}")) is not None}
    rows = observe_slots(pool, guardian, candidates, reservations_only=reservations_only,
                         numbers=[number for number in numbers if number not in fenced])
    rows.update({f"slot-{number}": row for number, row in fenced.items()})
    return rows


def detached_reservations(pool, roles):
    """Keep sampled fences and check for new markers before publishing."""
    evidence = {slot: row["detached_reservation"] for slot, row in roles.items()
                if row.get("detached_reservation")}
    for slot in pool.glob("slot-*"):
        if slot.name not in evidence and re.fullmatch(r"slot-[1-9][0-9]*", slot.name):
            fence = detached_reservation(slot)
            if fence is not None:
                evidence[slot.name] = fence["detached_reservation"]
    return evidence


class ReadFailure(Exception):
    """A fixed diagnostic code safe for a health snapshot."""


def classify(error):
    if isinstance(error, subprocess.CalledProcessError):
        return "exit_2" if error.returncode == 2 else "nonzero_exit"
    if isinstance(error, subprocess.TimeoutExpired):
        return "timeout"
    if isinstance(error, OSError):
        return "unavailable"
    if isinstance(error, ReadFailure):
        return SWEEP_DEFERRED
    return "invalid_response"


READ_ERRORS = (subprocess.SubprocessError, OSError, ValueError, RecursionError, ReadFailure)


CLAIM_IDENTITY = {
    "id": re.compile(r"[A-Za-z0-9_-]{1,128}"),
    "claimant": re.compile(r"[a-f0-9]{64}"),
    "generation": re.compile(r"[a-f0-9]{64}"),
    "path": re.compile(r"/task/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)+"),
}


def signed_claim_identity(row):
    """Return the complete claim identity from a well-formed claimed row."""
    if not isinstance(row, dict) or row.get("status") != "claimed":
        return {}
    if not all(isinstance(row.get(key), str) and pattern.fullmatch(row[key])
               for key, pattern in CLAIM_IDENTITY.items()):
        return {}
    return {key: row[key] for key in CLAIM_IDENTITY}


def matches_signed_claim(rows, binding, now):
    """Check the current signed lease for this exact local binding."""
    ticket = binding.get("ticket") if isinstance(binding, dict) else None
    if not isinstance(ticket, str):
        return False
    row = rows.get(ticket)
    identity = signed_claim_identity(row)
    return bool(identity and identity["id"] == ticket
                and identity["claimant"] == binding.get("signer")
                and identity["generation"] == binding.get("generation")
                and ("path" not in binding or identity["path"] == binding["path"])
                and type(expiry := row.get("lease_expires_at")) is int and expiry > now)


def bound_host_receipt(receipt, binding):
    """Return a host receipt if it refers to this binding."""
    if isinstance(receipt, dict) and ("binding" not in receipt or receipt["binding"] == binding):
        return receipt
    return None


def status_row(row, ticket):
    if (not isinstance(row, dict) or row.get("id") != ticket
            or not isinstance(row.get("status"), str) or row["status"] not in TASK_STATES
            or (row["status"] == "claimed" and type(row.get("expires_at")) is not int)):
        raise ValueError("invalid status")
    return row


def comment_page(page, after):
    if not isinstance(page, dict) or not isinstance(page.get("updates"), list):
        raise ValueError("invalid comments")
    cursor = after
    for update in page["updates"]:
        if (not isinstance(update, dict) or type(update.get("sequence")) is not int
                or update["sequence"] <= cursor):
            raise ValueError("invalid comment sequence")
        for field in ("comment", "owner", "claim_id"):
            if update.get(field) is not None and not isinstance(update[field], str):
                raise ValueError("invalid comment field")
        if "recorded_at" in update:
            recorded_at = update["recorded_at"]
            if type(recorded_at) is not int or not 0 <= recorded_at < 2**63:
                raise ValueError("invalid comment timestamp")
        cursor = update["sequence"]
    next_cursor = page.get("next_cursor")
    if (type(page.get("cursor")) is not int or page["cursor"] != cursor
            or "next_cursor" not in page
            or (next_cursor is not None
                and (type(next_cursor) is not int or next_cursor != cursor or cursor == after))):
        raise ValueError("invalid comment cursor")
    return page["updates"], next_cursor is None


def read_tickets(tickets, cursors, read, resume=None, *, clock=time.monotonic, wall_clock=time.time):
    deadline = clock() + SWEEP_BUDGET

    def bounded(command, *args):
        remaining = deadline - clock()
        if remaining <= 0:
            raise ReadFailure
        return read(command, *args, timeout=min(PROBE_TIMEOUT, remaining))

    if resume is not None:
        start = bisect_left(tickets, resume)
        tickets = tickets[start:] + tickets[:start]
    samples = {}
    deferred = None
    for ticket in tickets:
        sample = samples[ticket] = {}
        try:
            sampled_at = wall_clock()
            sample["status"] = status_row(bounded("status", ticket), ticket)
            sample["status_sampled_at"] = sampled_at
        except READ_ERRORS as error:
            sample["status_error"] = classify(error)
            if isinstance(error, ReadFailure) and deferred is None:
                deferred = ticket
            continue
        after = cursors.get(ticket, 0)
        try:
            page = bounded("comments", ticket, "--after", str(after))
            sample["comments"], sample["comments_complete"] = comment_page(page, after)
        except READ_ERRORS as error:
            sample["comments_error"] = classify(error)
            if isinstance(error, ReadFailure) and deferred is None:
                deferred = ticket
    return samples, deferred


class ReadOutages:
    """Track degradation episodes for the operations on the current ticket set."""

    def __init__(self):
        self.first_failure = {}
        self.sustained = set()
        self.recovered_once = set()

    def observe(self, samples, now):
        self.first_failure = {key: started for key, started in self.first_failure.items()
                              if key[0] in samples}
        self.sustained.intersection_update(self.first_failure)
        self.recovered_once.intersection_update(self.first_failure)
        for ticket, sample in samples.items():
            for operation in READ_OUTAGE_REASONS:
                key = (ticket, operation)
                error = sample.get(f"{operation}_error")
                if error == SWEEP_DEFERRED:
                    continue
                if operation in sample and key in self.first_failure:
                    if key in self.recovered_once:
                        del self.first_failure[key]
                        self.sustained.discard(key)
                        self.recovered_once.remove(key)
                    else:
                        self.recovered_once.add(key)
                elif error is not None:
                    self.recovered_once.discard(key)
                    first = self.first_failure.setdefault(key, now)
                    if now - first >= READ_OUTAGE_SECONDS:
                        self.sustained.add(key)
        return [(ticket, READ_OUTAGE_REASONS[operation])
                for ticket, operation in sorted(self.sustained)]
