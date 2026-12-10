"""Admit one isolated claim wait after an exact successor detached release."""
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess

ORIGIN = "https://tix.dev.epiphytic.org"
KEY = r"[a-f0-9]{64}"
HEAD = r"[a-f0-9]{40}"
RESERVATION = "detached-reassignment-reservation.json"
ADMISSION = "detached-reassignment-launch.json"
LAUNCH_TOKEN = "TIXOLOGY_DETACHED_LAUNCH_TOKEN"
# GET /tasks/{task}/actions accepts at most 100 events per page.
ACTION_PAGE_LIMIT = 100
HISTORICAL_ACTIONS = {"coverage_gap", "git_command", "git_ref_update", "file_batch", "command_execution"}


def exact_release(old, expected, status, receipt, now, *, hold=False):
    if hold:
        if (status.get("id") != old["ticket"] or status.get("path") != old["path"]
                or status.get("status") != "held"
                or any(status.get(key) is not None for key in ("claimant", "generation", "expires_at"))
                or not re.fullmatch(KEY, expected.get("next_owner") or "")
                or expected["next_owner"] in {old["owner"], expected["owner"]}
                or expected.get("artifact_head") is not None
                or old.get("claim") == expected["claim_id"]):
            return False
    elif (status != {"id": old["ticket"], "path": old["path"], "status": "awaiting_review"}
          or not re.fullmatch(HEAD, expected.get("artifact_head") or "")):
        return False
    return (
        type(old["expires_at"]) is int and old["expires_at"] <= now
        and re.fullmatch(r"/task/(?:[A-Za-z0-9_.-]+/)+", old["path"])
        and all(re.fullmatch(KEY, expected.get(key) or "")
                for key in ("owner", "claim_id", "generation", "operation_id"))
        and type(expected.get("revision")) is int and expected["revision"] > 0
        and old["owner"] != expected["owner"] and old["generation"] != expected["generation"]
        and isinstance(receipt, dict) and receipt.get("released") is True
        and (not hold or expected.keys() <= receipt.keys())
        and receipt.get("task_id") == old["ticket"]
        and receipt.get("state") == ("held" if hold else "awaiting_review")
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


def held_checkpoint_matches(receipt, exact, head):
    from detached_release import receipt_matches_checkout

    return receipt_matches_checkout(receipt, exact, head)


def _activity_events(raw, run, kind, observed):
    body = json.loads(raw)
    events = body["events"]
    if (not isinstance(events, list) or not 1 <= len(events) <= ACTION_PAGE_LIMIT
            or body != {"run_id": run, "events": events} or type(observed) is not int):
        raise ValueError("activity body differs from its queue row")
    for event in events:
        if (not re.fullmatch(r"[0-9a-f]{32}", event["event_id"])
                or type(event["version"]) is not int or type(event["observed_at"]) is not int
                or not isinstance(event["payload"], dict)
                or event != dict(event_id=event["event_id"], version=1, type=kind,
                                 observed_at=observed, payload=event["payload"])):
            raise ValueError("activity event differs from its queue row")
    return events


def _activity_event(raw, run, kind, observed, payload):
    event, = _activity_events(raw, run, kind, observed)
    if event["payload"] != payload:
        raise ValueError("activity payload differs from its queue row")
    return event


def _terminal_activity_rows(database, predecessor, scope, now):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("BEGIN")
        return _terminal_activity_snapshot(db, predecessor, scope, database.stem, now)


def _terminal_activity_snapshot(db, predecessor, scope, worktree, now):
    if db.execute("SELECT 1 FROM overflow LIMIT 1").fetchone():
        return None
    rows = db.execute("""
        SELECT q.sequence, q.run, q.kind, q.body, q.observed_at, q.delivery, q.reason,
               r.origin, r.signer, r.project, r.task, r.outcome, r.registration_error
          FROM queue q LEFT JOIN runs r ON r.id = q.run
         WHERE q.delivery IS NOT 'accepted'
         ORDER BY q.sequence LIMIT 129
    """).fetchall()
    if not 1 <= len(rows) <= 128 or len({row[1] for row in rows}) != len(rows):
        return None
    verified = []
    for row in rows:
        sequence, run, kind, raw, observed, delivery, reason, origin, signer, project, ticket, outcome, error = row
        if ((origin, signer, project) != scope or ticket == predecessor["ticket"]
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket)
                or not re.fullmatch(r"[0-9a-f]{32}", run)
                or (kind, delivery, reason) != ("run_end", "undelivered", "action_stale_claim")
                or error is not None or outcome not in ("success", "failure", "interrupted", "unknown")
                or type(observed) is not int or observed > now):
            return None
        end = _activity_event(raw, run, kind, observed, {"outcome": outcome})
        history = db.execute("""
            SELECT sequence, kind, body, observed_at, delivery, reason FROM queue
             WHERE run = ? AND sequence != ? ORDER BY sequence LIMIT ?
        """, (run, sequence, ACTION_PAGE_LIMIT + 2)).fetchall()
        if not 2 <= len(history) <= ACTION_PAGE_LIMIT + 1:
            return None
        registration, start, *additional = history
        if (history[-1][0] >= sequence
                or not registration[3] <= start[3] <= observed
                or registration[1] != "registration" or start[1] != "run_start"
                or registration[4:] != ("accepted", None) or start[4:] != ("accepted", None)):
            return None
        binding = json.loads(registration[2])
        if (not re.fullmatch(r"[0-9a-f]{64}", binding["generation"])
                or binding["generation"] == predecessor["generation"]
                or any(binding.get(key) != value for key, value in dict(
                    project=project, task=ticket, run_id=run, worktree_id=worktree,
                ).items()) or "reporter" in binding):
            return None
        events = [_activity_event(start[2], run, "run_start", start[3], {})]
        for _, kind, raw, observed, delivery, reason in additional:
            if kind not in HISTORICAL_ACTIONS or (delivery, reason) != ("accepted", None):
                return None
            events.extend(_activity_events(raw, run, kind, observed))
            if len(events) > ACTION_PAGE_LIMIT:
                return None
        if len({event["event_id"] for event in [*events, end]}) != len(events) + 1:
            return None
        digest = sha256(json.dumps([row, registration, start]).encode()).hexdigest()
        verified.append((dict(sequence=sequence, run_id=run, task=ticket, sha256=digest),
                         {**binding, "reporter": signer}, events))
    return verified


def _matches_action_page(page, binding, events):
    actions = page["actions"]
    if page["has_more"] is not False or not isinstance(actions, list) or len(actions) != len(events):
        return False
    for action, event in zip(actions, events):
        # Preserve JSON types, including inside payloads, when comparing events.
        if (action["binding"] != binding or "unknown" in action
                or not re.fullmatch(r"[0-9a-f]{32}", action["cursor"])
                or type(action["received_at"]) is not int
                or json.dumps({key: action[key] for key in event}, sort_keys=True)
                != json.dumps(event, sort_keys=True)):
            return False
    return page["next_cursor"] == actions[-1]["cursor"]


def retained_terminal_activity(activity_database, predecessor, environment, scope, signed_get, now):
    """Return evidence for retained stale run ends, or None if any proof is missing.

    The caller supplies the exact retired binding and a GET reader authenticated
    in (origin, signer, project). This read cannot authorize checkout or launch.
    """
    try:
        if (type(now) is not int or type(predecessor["expires_at"]) is not int
                or predecessor["expires_at"] > now or scope[1] != predecessor["owner"]
                or not re.fullmatch(r"[0-9a-f]{64}", scope[1])
                or not re.fullmatch(r"[0-9a-f]{64}", predecessor["generation"])):
            return None
        database = activity_database(predecessor["worktree"], environment)
        if not database:
            return None
        rows = _terminal_activity_rows(database, predecessor, scope, now)
        if not rows:
            return None
        proofs = []
        for evidence, binding, events in rows:
            start = events[0]
            route = f"/tasks/{evidence['task']}"
            status = signed_get(f"{route}/status")
            if (status["id"] != evidence["task"] or status["status"] != "completed"
                    or any(status.get(field) is not None
                           for field in ("claimant", "generation", "expires_at"))):
                return None
            view = signed_get(f"{route}/revision/effective")
            completion = view["completion"]
            if (view["task"]["id"] != status["id"] or view["task"]["path"] != status["path"]
                    or not re.fullmatch(r"/task/(?:[A-Za-z0-9_.-]+/)+", status["path"])
                    or completion["owner"] != scope[1] or completion["generation"] != binding["generation"]
                    or type(completion["completed_at"]) is not int
                    or not start["observed_at"] <= completion["completed_at"] <= now):
                return None
            page = signed_get(f"{route}/actions?run_id={evidence['run_id']}&limit={ACTION_PAGE_LIMIT}")
            if (not _matches_action_page(page, binding, events)
                    or signed_get(f"{route}/status") != status):
                return None
            proofs.append(dict(**evidence, generation=binding["generation"], start_event=start["event_id"],
                               completed_at=completion["completed_at"]))
        # Deny if a local writer changed the proof while the signed reads ran.
        if activity_database(predecessor["worktree"], environment) != database:
            return None
        if _terminal_activity_rows(database, predecessor, scope, now) != rows:
            return None
        return proofs
    except (KeyError, IndexError, TypeError, ValueError, OSError, RuntimeError,
            sqlite3.Error, subprocess.SubprocessError):
        return None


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
    token = os.environ.pop(LAUNCH_TOKEN, "")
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
    if "held_launch_sha256" in evidence:
        if (not re.fullmatch(KEY, token)
                or sha256(token.encode()).hexdigest() != evidence["held_launch_sha256"]):
            raise ValueError("detached hold launch authorization is missing or invalid")
        return launch_once(slot / ADMISSION, evidence, lambda: number)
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
    next_owner = getattr(options, "successor_next_owner", None)
    held = next_owner is not None
    approved_rows = getattr(options, "terminal_row_sha256", None)
    legacy_activity = (options.activity_ticket, options.sequence, options.row_sha256)
    if held:
        if (any(value is not None for value in legacy_activity)
                or not approved_rows or len(approved_rows) != len(set(approved_rows))
                or any(not re.fullmatch(KEY, digest) for digest in approved_rows)):
            raise ValueError("provide only the approved terminal rows for held recovery")
    elif approved_rows is not None or any(value is None for value in legacy_activity):
        raise ValueError("provide the approved single activity row for review recovery")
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
    if held:
        expected.update(artifact_head=None, next_owner=next_owner)
        if (type(old["expires_at"]) is not int or old["expires_at"] > now
                or not re.fullmatch(KEY, old.get("claim") or "")
                or not re.fullmatch(HEAD, options.successor_head)):
            raise ValueError("invalid expired predecessor or held checkpoint")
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

    def local_fences(*, reserved=False):
        git_dir = Path(guardian.worktree_signature(destination))
        info = state.lstat()
        destination_head = guardian.clean_checkout(destination)
        return (
            ordinary_slots(guardian) == admitted
            and int((origin / "supervisor.pid").read_text()) == old["supervisor_pid"]
            and expiry.retired(old)
            and expiry.prior_binding(guardian.common, origin, old,
                                     json.loads((origin / "active.json").read_text()))
            and guardian.worktree_signature(origin) == old["worktree"]
            and guardian.clean_checkout(origin) == options.original_head
            and str(git_dir) != old["worktree"] and bool(destination_head)
            and (not held or destination_head == options.successor_head)
            and git_common_directory(destination / "work") == common_directory
            and not os.path.lexists(git_dir / "tixology-activity-worktree")
            and not any(os.path.lexists(destination / name) for name in (
                "active.json", "loop", "supervisor.pid", "supervisor.next.pid",
                ADMISSION, "coordinator-reservation.json",
            ))
            and not os.path.lexists(origin / "coordinator-reservation.json")
            and (reserved or not any(os.path.lexists(path) for path in (marker, destination_marker)))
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
    original_read = lambda path: signed(original, "request", "GET", path)
    current = status(old["ticket"])
    receipt = read(receipt_route)
    if (not exact_release(old, expected, current, receipt, now, hold=held)
            or held and not held_checkpoint_matches(
                receipt, {**expected, "ticket": old["ticket"]}, options.successor_head)):
        raise ValueError("exact same-path successor release is unavailable")
    view = read(route)
    if (not isinstance(view, dict) or view.get("protocol") != "detached-review-v1"
            or view.get("supported") is not True
            or held and view.get("evidence") != receipt.get("evidence")
            or any(view.get(key) != receipt.get(key) for key in (
                "task_id", "owner", "claim_id", "generation", "handoff_operation_id",
                "artifact_head", "revision", "state", "next_owner",
            )) or guardian.signed_status(successor, old["ticket"]) != current
            or held and original_read(route) != view):
        raise ValueError("current signed detached view differs from the receipt")

    def journals_settled():
        return expiry.settled(guardian.common, origin, status, original_read, old["owner"], now)

    def terminal_proof():
        scope = (ORIGIN, old["owner"], "tixology")
        return retained_terminal_activity(expiry.activity_database, old, original_environment, scope,
                                          original_read, now)

    def stale_row_preserved():
        database = expiry.activity_database(old["worktree"], original_environment)
        return database and preserved_activity(database, old["owner"], *legacy_activity)

    if not journals_settled():
        raise ValueError("original turn journals are unsettled")
    if held:
        proof = terminal_proof()
        if not proof or sorted(row["sha256"] for row in proof) != sorted(approved_rows):
            raise ValueError("original activity differs from the approved terminal rows")
    elif not stale_row_preserved():
        raise ValueError("original activity differs from the approved stale row")

    def require_release():
        if (read(receipt_route) != receipt or read(route) != view or status(old["ticket"]) != current
                or held and (original_read(route) != view
                             or guardian.signed_status(successor, old["ticket"]) != current)):
            raise ValueError("signed release evidence changed")

    require_release()
    if json.loads(ledger.read_text()) != old or not local_fences():
        raise ValueError("slot evidence changed")
    evidence = dict(generation=old["generation"], signer=old["owner"], ticket=old["ticket"],
                    operation=options.operation, original_slot=options.original_slot,
                    original_head=options.original_head, destination=destination.name)
    if held:
        evidence.update(successor_owner=expected["owner"], successor_claim=expected["claim_id"],
                        successor_generation=expected["generation"], successor_next_owner=next_owner,
                        successor_head=options.successor_head, successor_revision=expected["revision"],
                        original_claim=old["claim"], original_expires_at=old["expires_at"],
                        terminal_activity=proof)
    else:
        evidence.update(activity_ticket=options.activity_ticket, activity_sequence=options.sequence,
                        activity_sha256=options.row_sha256)
    if options.check:
        return evidence
    if held:
        token = secrets.token_hex(32)
        evidence["held_launch_sha256"] = sha256(token.encode()).hexdigest()
        isolated["detached_launch_token"] = token

    def launch():
        if not journals_settled() or not (terminal_proof() == proof if held else stale_row_preserved()):
            raise ValueError("retained journals or activity changed before launch")
        require_release()
        if (json.loads(ledger.read_text()) != old or not local_fences(reserved=True)
                or any(path.is_symlink() or json.loads(path.read_text()) != evidence
                       for path in (marker, destination_marker))):
            raise ValueError("reserved slot evidence changed before launch")
        (destination / "loop").mkdir(mode=0o700)
        return guardian.start_idle(destination, options.destination_slot, isolated)

    pid = launch_once(marker, evidence, lambda: launch_once(destination_marker, evidence, launch))
    return evidence | {"supervisor_pid": pid}


def main():
    import argparse
    import fcntl
    import time
    import guardian

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify evidence without launching")
    for name in ("original-slot", "destination-slot", "successor-slot", "revision"):
        parser.add_argument(f"--{name}", type=int, required=True)
    for name in ("generation", "original-head", "successor-generation", "successor-owner",
                 "successor-claim", "operation", "successor-head"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--sequence", type=int)
    parser.add_argument("--activity-ticket")
    parser.add_argument("--row-sha256")
    parser.add_argument("--successor-next-owner")
    parser.add_argument("--terminal-row-sha256", action="append")
    options = parser.parse_args()
    try:
        if getattr(guardian, "DETACHED_REASSIGNMENT_FENCE", None) != RESERVATION:
            raise ValueError("guardian must have the detached reassignment fence")
        with (guardian.root / "guardian.lock").open("r" if options.check else "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(recover(guardian, options, int(time.time())), sort_keys=True))
    except (RuntimeError, ValueError, TypeError, KeyError, OSError, sqlite3.Error,
            AssertionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Recovery refused ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
