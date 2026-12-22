"""Read slot capacity without modifying the pool or its signing scope."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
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


MANAGED_FENCES = (RESERVATION, "detached-reassignment-reservation.json",
                  "held-provider-supervisor.json", "held-provider-authorization.json",
                  "supervisor.pid", "supervisor.next.pid", "active.json")
ADMISSION_FENCES = (".pool-taint", ".pool-drained", ".pool-claiming", ".pool-admitted")


def require_absent(directory, names):
    for name in names:
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        raise ValueError("conflicting managed slot evidence")


def directory_stamp(path, *, private=False):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise ValueError("unprotected managed slot directory")
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def managed_wait(slot):
    # Admission modifies the loop directory even when the marker is removed
    # after an empty claim response. Check the empty attempt directory too.
    loop = slot / "loop"
    slot_stamp = directory_stamp(slot)
    loop_stamp = directory_stamp(loop, private=True)
    require_absent(slot, MANAGED_FENCES)
    require_absent(loop, ADMISSION_FENCES)
    attempts = list(loop.glob("claim-*"))
    if len(attempts) != 1:
        raise ValueError("no unique managed claim attempt")
    attempt, = attempts
    attempt_stamp = directory_stamp(attempt, private=True)
    if any(attempt.iterdir()):
        raise ValueError("managed claim attempt has activity")
    return slot_stamp, loop_stamp, attempt, attempt_stamp


def managed_process(slot, guardian, identity):
    from native_pool import DEV, private_json, process_arguments, process_checkout, process_info

    owner = identity["public_key"]
    if not re.fullmatch(r"[a-f0-9]{64}", owner):
        raise ValueError("invalid enrolled signer")
    _, env = guardian.runtime(identity)
    base = next((Path(env[key]) for key in ("XDG_STATE_HOME", "XDG_CONFIG_HOME")
                 if key in env and Path(env[key]).is_absolute()), None)
    if base is None:
        base = Path(env["HOME"]) / ".local/state"
    if not base.is_absolute():
        raise ValueError("invalid credential inventory directory")
    namespace = sha256(os.fsencode(env.get("TIXOLOGY_KEYCHAIN", ""))).hexdigest()
    inventory = private_json(base / "tixology" / "credentials" / (namespace + ".json"))
    workers = [(profile, worker) for profile, worker in inventory["workers"].items()
               if worker["public_key"] == owner]
    if len(workers) != 1:
        raise ValueError("no unique managed enrollment")
    profile, worker = workers[0]
    if (worker["origin"], worker["project"]) != DEV or any(
        lease["owner"] == owner for lease in inventory["leases"].values()
    ):
        raise ValueError("managed credential scope or lease differs")
    selector, value = guardian.scoped_selector(identity)
    if (selector, value) != ("--identity-file", identity["pointer"]) or profile != identity["profile"]:
        raise ValueError("managed identity selector differs")
    selectors = {"--identity-file": "TIXOLOGY_IDENTITY_FILE", "--profile": "TIXOLOGY_PROFILE"}
    identity_env = selectors[selector]
    required = {"TIXOLOGY_ORIGIN": DEV[0], "TIXOLOGY_PROJECT": DEV[1], identity_env: value,
                "TIXOLOGY_SESSION_INVENTORY": namespace, "TIXOLOGY_POOL_LOOP": str(slot / "loop")}
    generation_key = "TIXOLOGY_POOL_GENERATION"
    forbidden = {"TIXOLOGY_TURN_BINDING", "TIXOLOGY_CLAIM_CONTEXT",
                 "TIXOLOGY_NATIVE_HELD_LAUNCH_FD", *selectors.values()} - {identity_env}
    matches = []
    for raw_pid, recorded in worker["processes"].items():
        if not re.fullmatch(r"[1-9][0-9]*", raw_pid) or int(raw_pid) < 2:
            raise ValueError("invalid managed process ID")
        pid = int(raw_pid)
        stamp = process_start(pid, inventory_stamp=True)
        if stamp == "":
            continue
        if not stamp or not isinstance(recorded, str) or not recorded:
            raise ValueError("managed process birth unavailable")
        if stamp != recorded:
            continue
        process = process_info(pid)
        if not process or process["uid"] != os.getuid():
            raise ValueError("managed process changed")
        args, raw_env = process_arguments(pid)
        if len(args) < 4 or Path(args[1]).name != "agent-launch.py" or args[2] != "--supervised-loop":
            continue
        options = args[3:args.index("--", 3)]
        for flag, expected in (("--loop", str(slot / "loop")), ("--expected-signer", owner)):
            if options.count(flag) != 1 or options[options.index(flag) + 1:][:1] != [expected]:
                raise ValueError("managed launcher differs")
        if (process["group"] != pid or process_checkout(pid) != slot / "work"
                or {"--recover-review-handoff", "--reconcile-stop"} & set(options)):
            raise ValueError("managed launcher scope differs")
        actual = {}
        for field in raw_env:
            name, delimiter, value = field.partition(b"=")
            key = os.fsdecode(name)
            if delimiter and (key in required or key == generation_key or key in forbidden):
                if key in actual or key in forbidden:
                    raise ValueError("ambiguous or bound managed process")
                actual[key] = os.fsdecode(value)
        if any(actual.get(key) != expected for key, expected in required.items()):
            raise ValueError("managed process scope differs")
        generation = actual[generation_key]
        if not re.fullmatch(r"[a-f0-9]{32}:[a-f0-9]{64}", generation):
            raise ValueError("invalid managed generation")
        if process_info(pid) != process:
            raise ValueError("managed process changed during inspection")
        matches.append((process, stamp, generation))
    if len(matches) != 1:
        raise ValueError("no unique managed waiting process")
    return profile, matches[0]


def managed_identity(slot):
    from native_pool import private_json

    require_absent(slot, ("guardian-identity-selection.json", "guardian-runtime.json"))
    if any(slot.glob("identity-*.json")):
        raise ValueError("ambiguous managed enrollment")
    pointer = slot / "identity.json"
    identity = private_json(pointer)
    if (set(identity) != {"profile", "public_key"} or not isinstance(identity["profile"], str)
            or not identity["profile"] or private_json(slot / "receipt.json")["identity"] != identity):
        raise ValueError("managed enrollment differs")
    # The guardian's detached selector passes the exact pointer to the CLI.
    return dict(identity, pointer=str(pointer), detached=True)


def observe_managed_slot(slot, guardian, read_ready, clock):
    def local():
        waiting = managed_wait(slot)
        identity = managed_identity(slot)
        process = managed_process(slot, guardian, identity)
        if managed_wait(slot) != waiting:
            raise ValueError("managed admission changed during inspection")
        return dict(identity), process, waiting

    try:
        started = clock()
        before = local()
        identity = before[0]
        owner = identity["public_key"]
        if guardian.signed_command(identity, "pubkey") != owner:
            return {"state": "unknown"}
        ready = sorted(read_ready(identity, started + SAMPLE_MAX_AGE))
        if guardian.signed_command(identity, "pubkey") == owner and local() == before:
            if 0 <= clock() - started <= SAMPLE_MAX_AGE:
                return {"state": "idle", "sampled_at": started, "ready": ready}
    except OBSERVATION_ERRORS + (AttributeError, UnicodeError):
        pass
    return {"state": "unknown"}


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

        try:
            (slot / "supervisor.pid").lstat()
        except FileNotFoundError:
            row = observe_managed_slot(slot, guardian, ready, clock)
        except OSError:
            row = {"state": "unknown"}
        else:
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
