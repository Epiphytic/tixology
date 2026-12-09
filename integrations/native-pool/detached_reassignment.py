"""Admit one isolated claim wait after an exact successor detached release."""
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess

ORIGIN = "https://tix.dev.epiphytic.org"
KEY = r"[a-f0-9]{64}"
HEAD = r"[a-f0-9]{40}"
RESERVATION = "detached-reassignment-reservation.json"


def exact_release(old, expected, status, receipt, now):
    return (
        type(old["expires_at"]) is int and old["expires_at"] <= now
        and re.fullmatch(r"/task/(?:[A-Za-z0-9_.-]+/)+", old["path"])
        and status == {"id": old["ticket"], "path": old["path"], "status": "awaiting_review"}
        and all(re.fullmatch(KEY, expected.get(key) or "")
                for key in ("owner", "claim_id", "generation", "operation_id"))
        and re.fullmatch(HEAD, expected.get("artifact_head") or "")
        and type(expected.get("revision")) is int and expected["revision"] > 0
        and old["owner"] != expected["owner"] and old["generation"] != expected["generation"]
        and isinstance(receipt, dict) and receipt.get("released") is True
        and receipt.get("task_id") == old["ticket"] and receipt.get("state") == "awaiting_review"
        and receipt.get("handoff_operation_id") == expected["operation_id"]
        and type(receipt.get("revision")) is int
        and all(receipt.get(key) == value for key, value in expected.items())
    )


def preserved_activity(database, owner, ticket, sequence, digest):
    """Recognize the approved stale run end without changing its delivery state."""
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("BEGIN")
        rows = db.execute("SELECT * FROM queue WHERE delivery IS NOT 'accepted'").fetchmany(2)
        if len(rows) != 1 or db.execute("SELECT 1 FROM overflow LIMIT 1").fetchone():
            return False
        row = rows[0]
        target = db.execute("SELECT origin,signer,project,task FROM runs WHERE id=?", (row[1],)).fetchmany(2)
        return (row[0] == sequence and row[2] == "run_end"
                and row[5:] == ("undelivered", "action_stale_claim")
                and target == [(ORIGIN, owner, "tixology", ticket)]
                and sha256(repr(rows).encode()).hexdigest() == digest)


def launch_once(marker, evidence, launch):
    """Keep a reservation even if the launch outcome is unknown."""
    with os.fdopen(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump(evidence, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(marker.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return launch()


def ordinary_slots(guardian):
    roster = guardian.root / "builder-roster.json"
    if os.path.lexists(roster) and (roster.is_symlink() or not roster.is_file()):
        raise ValueError("invalid native builder roster")
    read = getattr(guardian, "builder_numbers", None)
    if read is None:
        if os.path.lexists(roster):
            raise ValueError("guardian cannot read the native builder roster")
        return tuple(range(1, 4))
    return tuple(read(guardian.root))


def launch_slot(root, slot, admitted):
    """Admit a canonical slot with a paired reservation if it is external."""
    match = re.fullmatch(r"slot-([1-9][0-9]*)", slot.name)
    if slot.parent != root or slot.resolve(strict=True) != slot or not match:
        raise ValueError("invalid native launch slot")
    number = int(match[1])
    if number in admitted:
        if os.path.lexists(slot / RESERVATION):
            raise ValueError("ordinary launch slot has a detached reservation")
        return number

    def reservation(directory):
        marker = directory / RESERVATION
        if marker.is_symlink() or not marker.is_file():
            raise ValueError("missing detached launch reservation")
        return json.loads(marker.read_text())

    evidence = reservation(slot)
    original_number = evidence["original_slot"]
    if (type(original_number) is not int or original_number < 1 or original_number == number
            or evidence["destination"] != slot.name
            or not all(re.fullmatch(KEY, evidence.get(key) or "")
                       for key in ("generation", "signer", "operation"))):
        raise ValueError("invalid detached launch reservation")
    original = root / f"slot-{original_number}"
    if original.resolve(strict=True) != original or reservation(original) != evidence:
        raise ValueError("detached launch reservations differ")
    return number


def signer_available(guardian, owner, original, destination, admitted):
    for slot in guardian.root.glob("slot-*"):
        match = re.fullmatch(r"slot-([1-9][0-9]*)", slot.name)
        if not match or slot in (original, destination):
            continue
        number = int(match[1])
        if (number in admitted and any(slot.glob("identity-*.json"))
                and guardian.selected(slot, number)["public_key"] == owner):
            return False
        for name in (RESERVATION, "coordinator-reservation.json"):
            marker = slot / name
            if os.path.lexists(marker):
                signer = json.loads(marker.read_text()).get("signer")
                if not re.fullmatch(KEY, signer or "") or signer == owner:
                    return False
        pid_file = slot / "supervisor.pid"
        if not os.path.lexists(pid_file):
            continue
        pid = int(pid_file.read_text())
        if pid < 2:
            return False
        birth = guardian.expiry.process_birth(pid)
        if birth is None and guardian.process_group_clear(pid):
            continue
        if birth is None or not (slot / "guardian-slot.json").is_file():
            return False
        peer = json.loads((slot / "guardian-slot.json").read_text())
        if (peer.get("supervisor_pid") != pid or peer.get("supervisor_birth") != birth
                or peer.get("owner") == owner
                or not guardian.expiry.prior_binding(
                    guardian.common, slot, peer, json.loads((slot / "active.json").read_text())
                )):
            return False
    return True


def git_common_directory(workspace):
    return subprocess.check_output(
        ["git", "-C", str(workspace), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        text=True, stdin=subprocess.DEVNULL, timeout=5,
    ).strip()


def recover(guardian, options, now):
    expiry = guardian.expiry
    origin = guardian.root / f"slot-{options.original_slot}"
    destination = guardian.root / f"slot-{options.destination_slot}"
    admitted = ordinary_slots(guardian)
    if options.destination_slot < 1 or options.destination_slot in admitted or len({
        options.original_slot, options.destination_slot, options.successor_slot,
    }) != 3:
        raise ValueError("select an isolated destination outside guardian dispatch")
    if any(path.resolve(strict=True) != path for path in (origin, destination, destination / "work")):
        raise ValueError("slot or checkout has a noncanonical path")
    common_directory = git_common_directory(origin / "work")
    if git_common_directory(destination / "work") != common_directory:
        raise ValueError("isolated checkout belongs to a different repository")
    ledger = origin / "guardian-slot.json"
    old = json.loads(ledger.read_text())
    original = guardian.selected(origin, options.original_slot)
    isolated = guardian.selected(destination, options.destination_slot)
    successor = guardian.selected(guardian.root / f"slot-{options.successor_slot}", options.successor_slot)
    state = destination / "activity-state"
    if (old["generation"] != options.generation or not re.fullmatch(KEY, old["generation"])
            or not re.fullmatch(KEY, old["owner"]) or not re.fullmatch(KEY, options.operation)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", old["ticket"])):
        raise ValueError("original generation or operation is invalid")
    expected = dict(owner=options.successor_owner, generation=options.successor_generation,
                    claim_id=options.successor_claim, operation_id=options.operation,
                    artifact_head=options.successor_head, revision=options.revision)
    if original["public_key"] != old["owner"] or isolated["public_key"] != old["owner"]:
        raise ValueError("isolated enrollment does not match the retired signer")
    if successor["public_key"] != expected["owner"]:
        raise ValueError("successor enrollment does not match the receipt actor")
    marker = origin / RESERVATION
    destination_marker = destination / RESERVATION
    isolated = {**isolated, "state": str(state)}
    signed = guardian.signed_command
    original_environment = guardian.runtime(original)[1]
    original_state = Path(original_environment.get("XDG_STATE_HOME") or Path.home() / ".local/state").resolve()
    if original_state == state or original_state.is_relative_to(state):
        raise ValueError("isolated state overlaps the retained state")

    def local_fences():
        git_dir = Path(guardian.worktree_signature(destination))
        info = state.lstat()
        return (
            ordinary_slots(guardian) == admitted
            and int((origin / "supervisor.pid").read_text()) == old["supervisor_pid"]
            and expiry.retired(old)
            and expiry.prior_binding(guardian.common, origin, old,
                                     json.loads((origin / "active.json").read_text()))
            and guardian.worktree_signature(origin) == old["worktree"]
            and guardian.clean_checkout(origin) == options.original_head
            and str(git_dir) != old["worktree"] and bool(guardian.clean_checkout(destination))
            and git_common_directory(destination / "work") == common_directory
            and not os.path.lexists(git_dir / "tixology-activity-worktree")
            and not any(os.path.lexists(destination / name) for name in (
                "active.json", "loop", "supervisor.pid", "supervisor.next.pid",
                RESERVATION, "coordinator-reservation.json",
            ))
            and not any(os.path.lexists(origin / name)
                        for name in (RESERVATION, "coordinator-reservation.json"))
            and signer_available(guardian, old["owner"], origin, destination, admitted)
            and guardian.keeper_alive(destination)
            and state.resolve(strict=True) == state and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077
            and not os.path.lexists(state / "tixology" / "action-outbox")
            and not os.path.islink(state / "tixology")
        )

    if not local_fences():
        raise ValueError("original or isolated slot does not match recovery fences")
    for identity in (original, isolated, successor):
        if signed(identity, "pubkey") != identity["public_key"]:
            raise ValueError("scoped signer does not match")
    route = f"/tasks/{old['ticket']}/detached-review"
    receipt_route = f"{route}/receipts/{options.operation}"
    status = lambda ticket: guardian.signed_status(original, ticket)
    read = lambda path: signed(successor, "request", "GET", path)
    current = status(old["ticket"])
    receipt = read(receipt_route)
    if not exact_release(old, expected, current, receipt, now):
        raise ValueError("exact same-path successor release is unavailable")
    view = read(route)
    if (not isinstance(view, dict) or view.get("protocol") != "detached-review-v1"
            or view.get("supported") is not True
            or any(view.get(key) != receipt.get(key) for key in (
                "task_id", "owner", "claim_id", "generation", "handoff_operation_id",
                "artifact_head", "revision", "state",
            )) or guardian.signed_status(successor, old["ticket"]) != current):
        raise ValueError("current signed detached view differs from the receipt")
    if not expiry.settled(guardian.common, origin, status,
                          lambda path: signed(original, "request", "GET", path), old["owner"], now):
        raise ValueError("original turn journals are unsettled")
    database = expiry.activity_database(old["worktree"], original_environment)
    if not database or not preserved_activity(database, old["owner"], options.activity_ticket,
                                              options.sequence, options.row_sha256):
        raise ValueError("original activity differs from the approved stale row")
    if read(receipt_route) != receipt or read(route) != view or status(old["ticket"]) != current:
        raise ValueError("signed release evidence changed")
    if json.loads(ledger.read_text()) != old or not local_fences():
        raise ValueError("slot evidence changed")
    evidence = dict(generation=old["generation"], signer=old["owner"], ticket=old["ticket"],
                    operation=options.operation, original_slot=options.original_slot,
                    original_head=options.original_head, destination=destination.name,
                    activity_ticket=options.activity_ticket, activity_sequence=options.sequence,
                    activity_sha256=options.row_sha256)
    if options.check:
        return evidence
    pid = launch_once(marker, evidence, lambda: launch_once(
        destination_marker, evidence,
        lambda: guardian.start_idle(destination, options.destination_slot, isolated),
    ))
    return evidence | {"supervisor_pid": pid}


def main():
    import argparse
    import fcntl
    import time
    import guardian

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify evidence without launching")
    for name in ("original-slot", "destination-slot", "successor-slot", "revision", "sequence"):
        parser.add_argument(f"--{name}", type=int, required=True)
    for name in ("generation", "original-head", "successor-generation", "successor-owner",
                 "successor-claim", "operation", "successor-head", "activity-ticket", "row-sha256"):
        parser.add_argument(f"--{name}", required=True)
    options = parser.parse_args()
    try:
        if getattr(guardian, "DETACHED_REASSIGNMENT_FENCE", None) != RESERVATION:
            raise ValueError("guardian must have the detached reassignment fence")
        with (guardian.root / "guardian.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(recover(guardian, options, int(time.time())), sort_keys=True))
    except (RuntimeError, ValueError, TypeError, KeyError, OSError, sqlite3.Error,
            AssertionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Recovery refused ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
