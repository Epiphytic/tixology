"""Check the existing Slot 2 custody fence without changing it."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import sqlite3
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.dont_write_bytecode = True

from detached_reassignment import ADMISSION, RESERVATION, git_common_directory, ordinary_slots
from retained_admission import checked_bytes, checked_file, signed_turns
from slot_capacity import SAMPLE_MAX_AGE, latest_loop_binding


ORIGIN = "https://tix.dev.epiphytic.org"
PROJECT = "tixology"
MARKER = "coordinator-reservation.json"
EXACT_STATE = "exact-start"
KEY = re.compile(r"[a-f0-9]{64}")
ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
TASK_PATH = re.compile(r"/task/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)+")
BINDING_FIELDS = ("origin", "project", "ticket", "claim", "signer", "generation")
READ_ERRORS = (AttributeError, ImportError, KeyError, OSError, RuntimeError, TypeError, ValueError,
               sqlite3.Error, subprocess.SubprocessError)


def blocked(reason):
    return {"mode": "dry", "status": "blocked", "blocker": reason}


def unique_fields(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


def private_json(path):
    return json.loads(checked_bytes(path, private=True), object_pairs_hook=unique_fields)


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def directory(value):
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError("expected a canonical directory")
    return path


def disjoint(left, right):
    return not left.is_relative_to(right) and not right.is_relative_to(left)


def absent(paths):
    for path in paths:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return False
    return True


def git_directory(work):
    if any(name in os.environ for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")):
        raise ValueError("Git path overrides are active")
    top, metadata = subprocess.check_output(
        ["git", "-C", str(work), "rev-parse", "--show-toplevel", "--absolute-git-dir"],
        text=True, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    ).splitlines()
    if Path(top) != work:
        raise ValueError("workspace is not a Git checkout root")
    return directory(metadata), directory(git_common_directory(work))


def clean_enrollment(guardian, state, owner):
    base = state / "tixology"
    if absent((base,)):
        return True
    credentials = directory(base / "credentials")
    if set(base.iterdir()) != {credentials}:
        return False
    entries = set(credentials.iterdir())
    inventories = [path for path in entries if path.suffix == ".json"]
    if len(inventories) != 1 or not KEY.fullmatch(inventories[0].stem):
        return False
    inventory_path = inventories[0]
    lock = inventory_path.with_suffix(".lock")
    if entries - {inventory_path, lock}:
        return False
    if lock in entries:
        with checked_file(lock, private=True):
            pass
    inventory = private_json(inventory_path)
    if inventory["leases"] != {} or len(inventory["workers"]) != 1:
        return False
    worker, = inventory["workers"].values()
    if (worker["origin"], worker["project"], worker["public_key"]) != (ORIGIN, PROJECT, owner):
        return False
    allowed = getattr(guardian, "destination_broker_pid", None)
    for raw in worker["processes"]:
        if not re.fullmatch(r"[1-9][0-9]*", raw) or int(raw) <= 1:
            return False
        pid = int(raw)
        if pid != allowed and (guardian.expiry.process_birth(pid) is not None
                               or not guardian.process_group_clear(pid)):
            return False
    return True


def workspace(guardian, slot, historical, destination, identities, *, resuming=False, enrolled=False):
    work = directory(destination / "work")
    state = directory(guardian.runtime(identities[1])[1]["XDG_STATE_HOME"])
    original_env = guardian.runtime(identities[0])[1]
    original_state = directory(original_env.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    if (state != destination / "activity-state" or state.stat().st_uid != os.getuid()
            or state.stat().st_mode & 0o077 or not disjoint(state, work)
            or not all(disjoint(destination, old) for old in (slot, historical))
            or state == original_state or original_state.is_relative_to(state)
            or not disjoint(state, original_state / "tixology" / "action-outbox")
            or not absent(destination / name for name in (
                "active.json", "loop", "supervisor.pid", "supervisor.next.pid", "launch.lock",
                MARKER, ADMISSION, RESERVATION,
            )) or (not resuming and not absent((destination / EXACT_STATE,)))
            or ((not resuming or enrolled) and not (
                clean_enrollment(guardian, state, identities[1]["public_key"]) if enrolled
                else absent((state / "tixology",))))):
        raise ValueError("destination overlaps retained state or has earlier activity")
    destination_git = git_directory(work)
    retained_git = [entry for base in (historical, slot)
                    for entry in git_directory(directory(base / "work"))]
    if (any(not entry.is_relative_to(work) or entry == work for entry in destination_git)
            or any(not disjoint(entry, old) for entry in destination_git for old in retained_git)
            or ((not resuming or enrolled) and
                not absent((destination_git[0] / "tixology-activity-worktree",)))):
        raise ValueError("destination must have independent Git metadata")
    return work, state, destination_git, original_state, retained_git


def ready_ticket(signed, ticket, task_path, owner):
    cursors = set()
    target = None
    args = ()
    for _ in range(10):
        page = signed("ready", *args)
        if not isinstance(page, list) or len(page) > 100:
            raise ValueError("invalid ready page")
        for row in page:
            path = row["path"]
            if (not TASK_PATH.fullmatch(path) or not ID.fullmatch(row["id"])
                    or row["status"] != "ready" or path in cursors):
                raise ValueError("invalid ready row")
            cursors.add(path)
            if row["id"] == ticket or path == task_path:
                if (target is not None or (row["id"], path) != (ticket, task_path)
                        or row.get("assignee") not in (None, owner)):
                    raise ValueError("ready row does not match the exact task and actor")
                target = (ticket, task_path, row.get("assignee"), row.get("version"))
        if len(page) < 100:
            return target
        args = ("--after", page[-1]["path"])
    raise ValueError("incomplete ready scan")


def coordinator_turn(signed, ticket, sequence, coordinator):
    rows = [row for row in signed_turns(signed, ticket, sequence - 1)
            if row.get("sequence") == sequence]
    row, = rows
    if (type(row["sequence"]) is not int or row["task_id"] != ticket
            or row["owner"] != coordinator or row["kind"] not in ("comment", "turn_update")
            or not isinstance(row["comment"], str) or not row["comment"].strip()):
        raise ValueError("turn does not match the coordinator and ticket")
    return row


def binding_at(loop, owner):
    loop = directory(loop)
    path = latest_loop_binding(loop)
    if path is None or path.resolve(strict=True) != path:
        raise ValueError("missing exact local binding")
    row = private_json(path)
    if ((row["origin"], row["project"], row["signer"]) != (ORIGIN, PROJECT, owner)
            or not ID.fullmatch(row["ticket"])
            or not all(KEY.fullmatch(row[key]) for key in ("claim", "generation"))):
        raise ValueError("binding is outside the enrolled scope")
    return path, {key: row[key] for key in BINDING_FIELDS}


def quiescent(guardian, slot, historical, path, binding):
    receipt = private_json(path.with_suffix(".json.exit.json"))
    groups = tuple(int(checked_bytes(base / "supervisor.pid", private=False))
                   for base in (slot, historical))
    pids = (*groups, receipt["pid"], receipt["supervisor_pid"])
    if (receipt["state"] not in ("running", "review_required")
            or any(receipt["binding"].get(key) != value for key, value in binding.items())
            or any(type(pid) is not int or pid < 2 for pid in pids)
            or any(guardian.expiry.process_birth(pid) is not None for pid in set(pids))
            or not all(guardian.process_group_clear(pid) for pid in set(pids))):
        raise ValueError("worker or process group is unverified")
    return receipt, groups


def outbox(path, binding, *, require_pending):
    journal = path.with_suffix(".json.sqlite3")
    sidecars = [Path(f"{journal}-{name}") for name in ("wal", "shm", "journal")]
    if not absent(sidecars):
        raise ValueError("outbox has unresolved SQLite sidecars")
    if not require_pending and absent((journal,)):
        return None

    def fingerprint():
        with checked_file(journal, private=True) as stream:
            digest = sha256()
            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                digest.update(chunk)
            info = os.fstat(stream.fileno())
        return info.st_dev, info.st_ino, digest.hexdigest()

    snapshot = fingerprint()
    local = {key: binding[key] for key in ("project", "ticket", "claim")}
    # Use an immutable read so SQLite cannot create shared memory or replay a journal.
    with closing(sqlite3.connect(journal.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        (stored,), = db.execute("SELECT value FROM binding LIMIT 2").fetchall()
        selector, bound = json.loads(stored)
        if (bound != local or not isinstance(selector, list) or not selector
                or (selector[0] == "pointer" and (len(selector) != 4 or selector[3] != binding["signer"]))
                or (selector[0] == "workspace" and (len(selector) != 5
                    or selector[1:3] != [ORIGIN, PROJECT] or selector[4] != binding["signer"]))
                or (selector[0] == "profile" and (len(selector) != 2
                    or not isinstance(selector[1], str) or not selector[1].strip()))
                or selector[0] not in ("profile", "pointer", "workspace")):
            raise ValueError("outbox binding differs from the retained claim")
        pending = False
        for turn, raw, delivery in db.execute(
                "SELECT turn_id, payload, delivery FROM updates WHERE delivery IS NOT 'accepted'"):
            payload = json.loads(raw)
            if (not isinstance(turn, str) or not turn or payload.get("turn_id") != turn
                    or any(payload.get(key) != value for key, value in local.items())):
                raise ValueError("outbox row belongs to another claim")
            pending |= delivery == "pending"
            if not require_pending:
                raise ValueError("idle checkpoint still has unaccepted updates")
        if require_pending and not pending:
            raise ValueError("original pending update is unavailable")
    if not absent(sidecars) or snapshot != fingerprint():
        raise ValueError("outbox changed during the read")
    return snapshot


def checkpoint_receipt(binding, state, signed_get):
    if (state["status"] not in ("awaiting_review", "held")
            or state["id"] != binding["ticket"] or not TASK_PATH.fullmatch(state["path"])
            or any(state.get(key) is not None for key in ("claimant", "generation", "expires_at"))):
        raise ValueError("checkpoint has no settled detached status")
    route = f"/tasks/{binding['ticket']}/detached-review"
    claim, generation = binding["claim"], binding["generation"]
    witness = signed_get(f"{route}/receipts/by-claim?claim={claim}&generation={generation}")
    operation = witness["operation_id"]
    if not KEY.fullmatch(operation):
        raise ValueError("invalid detached operation")
    receipt = signed_get(f"{route}/receipts/{operation}")
    if (receipt != witness or receipt["released"] is not True
            or (receipt["task_id"], receipt["owner"], receipt["claim_id"], receipt["generation"])
            != (binding["ticket"], binding["signer"], claim, generation)
            or receipt["handoff_operation_id"] != operation or receipt["state"] != state["status"]
            or type(receipt["revision"]) is not int or receipt["revision"] < 1):
        raise ValueError("immutable receipt differs from the checkpoint")
    view = signed_get(route)
    if (view["protocol"] != "detached-review-v1" or view["supported"] is not True
            or any(view[key] != receipt[key] for key in (
                "task_id", "owner", "claim_id", "generation", "handoff_operation_id", "state", "revision",
            ))):
        raise ValueError("current detached view differs from the checkpoint receipt")
    return receipt, view


def observe(guardian, destination_number, ticket, task_path, turn_sequence, historical_generation,
            *, clock=time.monotonic, target_required=True, resuming=False, enrolled=False):
    reason = "invalid_target"
    try:
        if (not ID.fullmatch(ticket) or not TASK_PATH.fullmatch(task_path)
                or type(turn_sequence) is not int or turn_sequence < 1
                or not KEY.fullmatch(historical_generation)
                or type(destination_number) is not int or destination_number < 1):
            return blocked(reason)
        reason = "reservation_unverified"
        root = directory(guardian.root)
        slot = directory(root / "slot-2")
        marker = slot / MARKER
        marker_bytes = checked_bytes(marker, private=True)
        reservation = json.loads(marker_bytes, object_pairs_hook=unique_fields)
        work, loop = (directory(reservation[key]) for key in ("work", "loop"))
        owner = reservation["signer"]
        if (reservation["slot"] != slot.name or not KEY.fullmatch(owner) or work.name != "work"
                or loop != work.parent / "loop" or not disjoint(slot, work.parent)):
            return blocked(reason)

        reason = "workspace_unverified"
        roster = ordinary_slots(guardian)
        if 2 not in roster or destination_number in roster:
            return blocked(reason)
        destination = directory(root / f"slot-{destination_number}")
        identities = (guardian.selected(slot, 2), guardian.selected(destination, destination_number))

        reason = "signer_unverified"
        started = clock()
        for identity in identities:
            if identity["public_key"] != owner or guardian.signed_command(identity, "pubkey") != owner:
                return blocked(reason)
        original, isolated = identities

        def signed(*args):
            return guardian.signed_command(isolated, *args)

        def status(task):
            return guardian.signed_status(isolated, task)

        reason = "ready_unverified"
        ready = ready_ticket(signed, ticket, task_path, owner) if target_required else None
        if target_required and ready is None:
            return blocked("no_eligible_ticket")
        reason = "status_unverified"
        target = status(ticket) if target_required else None
        if target_required and ((target["id"], target["path"], target["status"]) != (ticket, task_path, "open")
                or any(target.get(key) is not None for key in ("claimant", "generation", "expires_at"))):
            return blocked(reason)

        reason = "coordinator_turn_unverified"
        proposer = directory(root / "review") / "repository-proposer"
        coordinator = checked_bytes(proposer, private=False).decode().strip()
        if not KEY.fullmatch(coordinator) or coordinator == owner:
            return blocked(reason)
        turn = coordinator_turn(signed, ticket, turn_sequence, coordinator)

        reason = "workspace_unverified"
        def workspace_snapshot():
            work_path, state, metadata, original_state, retained_git = workspace(
                guardian, slot, work.parent, destination, identities, resuming=resuming, enrolled=enrolled)
            paths = (slot, work.parent, destination, work_path, state, original_state, *metadata, *retained_git)
            return [(str(path), info.st_dev, info.st_ino) for path in paths for info in (path.stat(),)]

        paths = workspace_snapshot()
        reason = "historical_binding_unverified"
        old_path, old = binding_at(loop, owner)
        if old["generation"] != historical_generation or old["ticket"] == ticket:
            return blocked(reason)
        reason = "quiescence_unverified"
        processes = quiescent(guardian, slot, work.parent, old_path, old)
        reason = "outbox_unverified"
        pending = outbox(old_path, old, require_pending=True)

        reason = "checkpoint_unverified"
        idle_path, idle = binding_at(slot / "loop", owner)
        if idle["generation"] == old["generation"] or idle["ticket"] in (old["ticket"], ticket):
            return blocked(reason)
        settled_journal = outbox(idle_path, idle, require_pending=False)

        def receipt():
            state = guardian.signed_status(original, idle["ticket"])
            return state, checkpoint_receipt(idle, state, lambda route: guardian.signed_command(
                original, "request", "GET", route))

        def old_status():
            state = guardian.signed_status(original, old["ticket"])
            if (state["id"] != old["ticket"] or not TASK_PATH.fullmatch(state["path"])
                    or state["status"] not in ("open", "held", "completed", "awaiting_review", "reviewing")
                    or any(state.get(key) is not None for key in ("claimant", "generation", "expires_at"))):
                raise ValueError("retained claim status is unsettled")
            return state

        checkpoint = receipt()
        retained_status = old_status()
        reason = "readback_unverified"
        if ((target_required and (ready_ticket(signed, ticket, task_path, owner) != ready
                                 or status(ticket) != target))
                or coordinator_turn(signed, ticket, turn_sequence, coordinator) != turn
                or receipt() != checkpoint or old_status() != retained_status
                or checked_bytes(marker, private=True) != marker_bytes
                or checked_bytes(proposer, private=False).decode().strip() != coordinator
                or ordinary_slots(guardian) != roster
                or (guardian.selected(slot, 2), guardian.selected(destination, destination_number)) != identities
                or any(guardian.signed_command(identity, "pubkey") != owner for identity in identities)
                or workspace_snapshot() != paths
                or binding_at(loop, owner) != (old_path, old)
                or binding_at(slot / "loop", owner) != (idle_path, idle)
                or outbox(old_path, old, require_pending=True) != pending
                or outbox(idle_path, idle, require_pending=False) != settled_journal
                or quiescent(guardian, slot, work.parent, old_path, old) != processes
                or not 0 <= clock() - started <= SAMPLE_MAX_AGE):
            return blocked(reason)
    except READ_ERRORS:
        return blocked(reason)
    fence = digest({
        "reservation": sha256(marker_bytes).hexdigest(), "roster": roster, "paths": paths,
        "coordinator": coordinator, "dry_turn": turn,
        "historical": [str(old_path), old, processes, pending, retained_status],
        "checkpoint": [str(idle_path), idle, settled_journal, checkpoint],
    })
    return {"mode": "dry", "status": "qualified", "fence": fence, "ready": ready, "target": target,
            "owner": owner, "coordinator": coordinator}


def dry_proof(*args, **kwargs):
    result = observe(*args, **kwargs, enrolled=True)
    if result["status"] != "qualified":
        return result
    version = result["ready"][3]
    if type(version) is not int or not 1 <= version <= 9_007_199_254_740_991:
        return blocked("ready_version_unverified")
    return {**result, "version": version, "digest": digest(result)}


def qualification(*args, **kwargs):
    result = observe(*args, **kwargs)
    return blocked("exact_start_unsupported") if result["status"] == "qualified" else result


def installed_guardian():
    from importlib.util import module_from_spec, spec_from_file_location

    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    root = directory(home / ".local/state/tixology/native-pool")
    for path in (root, root.parent, root.parent.parent, root.parent.parent.parent):
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("unsafe guardian installation directory")
    source = root / "guardian.py"
    with checked_file(source, private=False):
        pass
    sys.path.insert(0, str(root))
    try:
        spec = spec_from_file_location("guardian", source)
        module = module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    if module.root != root:
        raise ValueError("guardian did not select the enrolled pool")
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination_slot", type=int)
    parser.add_argument("ticket")
    parser.add_argument("task_path")
    parser.add_argument("coordinator_sequence", type=int)
    parser.add_argument("historical_generation")
    parser.add_argument("--proof", action="store_true")
    args = parser.parse_args()
    try:
        guardian = installed_guardian()
    except READ_ERRORS:
        result = blocked("guardian_unavailable")
    else:
        check = dry_proof if args.proof else qualification
        result = check(guardian, args.destination_slot, args.ticket, args.task_path,
                       args.coordinator_sequence, args.historical_generation)
        if args.proof and result["status"] == "qualified":
            result = {key: result[key] for key in ("mode", "status", "digest", "version")}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
